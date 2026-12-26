//! Explain and rejected-route reads share the encode and replay checkpoints.
//! They may answer before owned work finishes, but never pass a mutation or close.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use super::import_decision_cache::{
    AllPathMatchLimitExceeded, CachedOutcome, ImportExplainReply, LookupResult,
};
use super::rejected_routes::{DEFAULT_REJECT_RETENTION_CAPACITY, RejectedRoutesReply};
use super::shared_group_encode::{shared_fairness_member, shared_fairness_routes};
use super::*;

#[derive(Clone, Copy, Debug)]
enum ReadKind {
    Explain,
    Rejected,
}

enum Reply {
    Explain(oneshot::Receiver<Result<ImportExplainReply, AllPathMatchLimitExceeded>>),
    Rejected(oneshot::Receiver<RejectedRoutesReply>),
}

enum Answer {
    Explain(ImportExplainReply),
    Rejected(RejectedRoutesReply),
}

impl Reply {
    fn take(&mut self) -> Option<Answer> {
        match self {
            Self::Explain(response) => match response.try_recv() {
                Ok(Ok(reply)) => Some(Answer::Explain(reply)),
                Ok(Err(error)) => panic!("explain read rejected: {error:?}"),
                Err(_) => None,
            },
            Self::Rejected(response) => match response.try_recv() {
                Ok(reply) => Some(Answer::Rejected(reply)),
                Err(_) => None,
            },
        }
    }

    fn expect(&mut self, kind: ReadKind, generation: u64, prefix: Ipv4Prefix, seam: &str) {
        match self
            .take()
            .unwrap_or_else(|| panic!("{kind:?}: not served at {seam}"))
        {
            Answer::Explain(reply) => assert_explain(&reply, generation),
            Answer::Rejected(reply) => assert_rejected(&reply, prefix),
        }
    }

    fn assert_held(&mut self, kind: ReadKind, seam: &str) {
        assert!(self.take().is_none(), "{kind:?}: a read passed {seam}");
    }
}

fn read_command(kind: ReadKind, prefix: Ipv4Prefix) -> (PeerCommand, Reply) {
    match kind {
        ReadKind::Explain => {
            let (reply, response) = oneshot::channel();
            (
                PeerCommand::ExplainImportPolicy {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    prefix: Prefix::V4(prefix),
                    path_id: None,
                    reply,
                },
                Reply::Explain(response),
            )
        }
        ReadKind::Rejected => {
            let (reply, response) = oneshot::channel();
            (
                PeerCommand::ListRejectedRoutes {
                    after: None,
                    page_size: None,
                    reply,
                },
                Reply::Rejected(response),
            )
        }
    }
}

/// Deny-all chain: the recorded UPDATE is both a retained rejection and a
/// cached deny decision, so both reads have real values to report.
async fn seed_denied_route(session: &mut PeerSession) -> (u64, Ipv4Prefix) {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    session.import_explain_enabled = true;
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])));
    let generation = session.import_policy_generation;
    session
        .process_update(retention_update(&[prefix], &[]))
        .await;
    (generation, prefix)
}

fn assert_explain(reply: &ImportExplainReply, generation: u64) {
    assert!(reply.cache_enabled);
    assert_eq!(reply.current_generation, generation);
    assert_eq!(reply.matches.len(), 1, "one cached path: {reply:?}");
    assert_eq!(reply.matches[0].path_id, 0);
    match &reply.matches[0].result {
        LookupResult::Hit(decision) => {
            assert_eq!(decision.outcome, CachedOutcome::Deny);
            assert_eq!(decision.policy_generation, generation);
        }
        other => panic!("expected a current-generation hit, got {other:?}"),
    }
}

fn assert_rejected(reply: &RejectedRoutesReply, prefix: Ipv4Prefix) {
    assert!(reply.enabled);
    assert_eq!(reply.capacity, DEFAULT_REJECT_RETENTION_CAPACITY);
    assert_eq!(reply.evictions_since_reset, 0);
    let keys: Vec<_> = reply.entries.iter().map(|(key, _)| key.clone()).collect();
    assert_eq!(keys, vec![retention_key(prefix)]);
}

fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    future.as_mut().poll(&mut cx)
}

fn shared_envelope(member: &PeerSession) -> OutboundRouteUpdate {
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = Arc::new(shared_fairness_routes());
    shared_group_envelope(member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes)
}

/// A live read queued before the first slice is answered at that slice's
/// checkpoint, not after the whole inventory; an abandoned snapshot ahead of
/// it must not hold it, and the replay drain answers both immediately.
#[tokio::test]
async fn operator_reads_answer_at_owned_checkpoints() {
    for kind in [ReadKind::Explain, ReadKind::Rejected] {
        let (mut member, commands, _frames) = shared_fairness_member();
        let (generation, prefix) = seed_denied_route(&mut member).await;
        let (command, mut read) = read_command(kind, prefix);
        commands.try_send(command).unwrap();
        let update = shared_envelope(&member);
        let mut delivery = Box::pin(member.handle_outbound_route_update(update));
        assert!(
            poll_once(delivery.as_mut()).is_pending(),
            "{kind:?}: the elected encode must yield mid-stream"
        );
        read.expect(kind, generation, prefix, "the encode checkpoint");
        drop(delivery);

        let (mut member, _commands, _frames) = shared_fairness_member();
        let (generation, prefix) = seed_denied_route(&mut member).await;
        let (command, mut read) = read_command(kind, prefix);
        member.handle_read_during_wait(command);
        read.expect(kind, generation, prefix, "the replay seam");

        let (mut member, commands, _frames) = shared_fairness_member();
        let (generation, prefix) = seed_denied_route(&mut member).await;
        let (reply, abandoned) = oneshot::channel();
        drop(abandoned);
        commands
            .try_send(PeerCommand::ListRejectedRoutes {
                after: None,
                page_size: None,
                reply,
            })
            .unwrap();
        let (command, mut read) = read_command(kind, prefix);
        commands.try_send(command).unwrap();
        let update = shared_envelope(&member);
        let mut delivery = Box::pin(member.handle_outbound_route_update(update));
        assert!(poll_once(delivery.as_mut()).is_pending());
        read.expect(kind, generation, prefix, "the canceled encode checkpoint");
        drop(delivery);
    }
}

/// Register the oneshot observers before the encoder runs. Their wakes give
/// the reply order even when all three commands finish in one actor poll.
#[tokio::test]
async fn encode_checkpoint_answers_state_after_both_operator_reads() {
    use std::sync::{Arc, Mutex};
    use std::task::Wake;

    struct Notice(usize, Arc<Mutex<Vec<usize>>>);
    impl Wake for Notice {
        fn wake(self: Arc<Self>) {
            self.1.lock().unwrap().push(self.0);
        }
    }
    fn observe<T>(rx: &mut oneshot::Receiver<T>, index: usize, order: &Arc<Mutex<Vec<usize>>>) {
        let waker = Waker::from(Arc::new(Notice(index, Arc::clone(order))));
        assert!(
            Pin::new(rx)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }

    let (mut member, commands, _frames) = shared_fairness_member();
    let (generation, prefix) = seed_denied_route(&mut member).await;
    let order = Arc::new(Mutex::new(Vec::new()));
    let (command, mut explain) = read_command(ReadKind::Explain, prefix);
    let Reply::Explain(rx) = &mut explain else {
        unreachable!()
    };
    observe(rx, 0, &order);
    commands.try_send(command).unwrap();
    let (command, mut rejected) = read_command(ReadKind::Rejected, prefix);
    let Reply::Rejected(rx) = &mut rejected else {
        unreachable!()
    };
    observe(rx, 1, &order);
    commands.try_send(command).unwrap();
    let (reply, mut state) = oneshot::channel();
    observe(&mut state, 2, &order);
    commands
        .try_send(PeerCommand::QueryState { reply })
        .unwrap();

    let update = shared_envelope(&member);
    let mut delivery = std::pin::pin!(member.handle_outbound_route_update(update));
    assert!(poll_once(delivery.as_mut()).is_pending());
    assert_eq!(*order.lock().unwrap(), [0, 1, 2]);
    explain.expect(
        ReadKind::Explain,
        generation,
        prefix,
        "the encode checkpoint",
    );
    rejected.expect(
        ReadKind::Rejected,
        generation,
        prefix,
        "the encode checkpoint",
    );
    state
        .try_recv()
        .expect("state answered before encode completion");
}

/// One read kind suffices for the barrier: the head operation is shared.
#[tokio::test]
async fn operator_reads_hold_behind_a_mutation_or_close_at_the_seam() {
    let kind = ReadKind::Explain;
    let (mut member, _commands, _frames) = shared_fairness_member();
    let (generation, prefix) = seed_denied_route(&mut member).await;
    let (reply, mut ack) = oneshot::channel();
    member.handle_read_during_wait(PeerCommand::UpdateImportPolicy {
        limits: None,
        policy: None,
        install: crate::handle::ImportPolicyInstall::Restore,
        ticket: crate::CommandTicket::default(),
        reply,
    });
    let (command, mut read) = read_command(kind, prefix);
    member.handle_read_during_wait(command);
    read.assert_held(kind, "a mutation");
    assert!(matches!(
        ack.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(member.import_policy_generation, generation);

    let (mut member, _commands, _frames) = shared_fairness_member();
    let (_, prefix) = seed_denied_route(&mut member).await;
    member.handle_read_during_wait(PeerCommand::Stop { reason: None });
    let (command, mut read) = read_command(kind, prefix);
    member.handle_read_during_wait(command);
    read.assert_held(kind, "a close");
    assert!(member.deferred_commands_stop().is_some());
}
