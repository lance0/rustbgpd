//! Bounded control service after a completed outbound step.
//!
//! Positive tests drive the real actor with manual polls and observe only
//! externally visible outcomes: a reply ready while the actor is parked at the
//! step's yield, real writer frames, and a follower's wire terminal. A
//! `#[cfg(test)]` gate pauses the actor after the bounded step, so a command
//! can be staged at that exact boundary without depending on Tokio's random
//! `select!` order.

use super::shared_group::ControlCheckpointGate;
use super::*;
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

type RunFuture<'a> = Pin<Box<dyn Future<Output = Result<(), crate::TransportError>> + 'a>>;

fn actor(member: &mut PeerSession) -> RunFuture<'_> {
    Box::pin(member.run())
}

fn poll(actor: &mut RunFuture<'_>) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    actor.as_mut().poll(&mut cx).is_pending()
}

fn control_member() -> (PeerSession, mpsc::Sender<PeerCommand>) {
    let (member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    (member, commands)
}

/// The follower half of a progressive shared-group envelope: the stream cell
/// holds published slices while the member only consumes them.
fn follower_update(
    member: &PeerSession,
    announce: &[Route],
) -> (
    Arc<shared_group::ProgressiveGroupEncode>,
    OutboundRouteUpdate,
    Vec<shared_group::SharedAnnounceChunk>,
) {
    let profile = (*member.publish_export_profile()).clone();
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = Arc::new(announce.to_vec());
    let update = shared_group_envelope(member, &shared, Ipv4Addr::new(10, 43, 0, 254), &announce);
    let typed = Arc::new(shared_group::ProgressiveGroupEncode::test_new(
        profile.clone(),
        &update,
    ));
    assert!(
        shared
            .cell
            .set(Arc::clone(&typed) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok()
    );
    // Publish enough independent chunks to keep the one-slot writer and
    // command FIFO simultaneously ready through a burst of reads.
    let chunk_len = announce.len().div_ceil(16);
    let mut cache = super::export::PreparedAttrCache::default();
    let overrides = vec![None; announce.len()];
    let mut chunks = Vec::new();
    for start in (0..announce.len()).step_by(chunk_len) {
        let indices = start..(start + chunk_len).min(announce.len());
        chunks.extend(
            shared_group::encode_shared_unicast_slice(
                &profile,
                &mut cache,
                &announce[..],
                &overrides,
                &[],
                &indices.collect::<Vec<_>>(),
            )
            .expect("control inventory encodes"),
        );
    }
    assert!(chunks.len() >= 2, "the follower must have several chunks");
    (typed, update, chunks)
}

#[derive(Clone, Copy)]
enum GateSlot {
    Pre,
    Post,
    Next,
}

fn arm_control_gate(
    member: &mut PeerSession,
    slot: GateSlot,
) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (arrived, arrived_rx) = oneshot::channel();
    let (resume_tx, resume) = oneshot::channel();
    let gate = ControlCheckpointGate { arrived, resume };
    match slot {
        GateSlot::Pre => member.checkpoint_gate = Some(gate),
        GateSlot::Post => member.postcheck_gate = Some(gate),
        GateSlot::Next => member.next_step_gate = Some(gate),
    }
    (arrived_rx, resume_tx)
}

/// A shared-group follower whose stream was published before the member sees
/// the envelope. A one-slot writer leaves the first chunk as the next bounded
/// step; later chunks stay available behind it.
pub(super) async fn blocked_follower_member() -> (
    PeerSession,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<Bytes>,
) {
    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    install_test_negotiated_session(&mut member, negotiated_session(65002, false));
    enter_test_fsm_established(&mut member);
    let (bulk, frames) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(&[0])).unwrap();
    member.writer_bulk_tx = Some(bulk);
    let announce: Vec<Route> = (0..=super::shared_group::PROGRESSIVE_SLICE_ROUTES)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            make_sourced_route(
                Ipv4Addr::new(10, 52, 0, 1),
                Ipv4Prefix::new(Ipv4Addr::from(0xCB00_9000 + index * 0x100), 24),
                64_601,
            )
        })
        .collect();
    let (typed, update, chunks) = follower_update(&member, &announce);
    assert!(
        chunks.len() >= 2,
        "the follower must have a later chunk ready"
    );
    typed.test_publish(chunks);
    typed.test_finish(super::shared_group::StreamTerminal::Complete);
    member.handle_outbound_route_update(update).await;
    assert!(
        member.pending_outbound.is_some(),
        "the follower still owns unsent chunks"
    );
    (member, commands, frames)
}

fn query(commands: &mpsc::Sender<PeerCommand>) -> oneshot::Receiver<PeerSessionState> {
    let (reply, response) = oneshot::channel();
    commands
        .try_send(PeerCommand::QueryState { reply })
        .unwrap();
    response
}

/// A live mutation stays with the ordinary dispatcher. The checkpoint must
/// not fetch its successor, even after resuming from the yield.
#[tokio::test]
async fn live_policy_change_precedes_the_read_behind_it() {
    let (mut member, commands) = control_member();
    let (reply, mut installed) = oneshot::channel();
    commands
        .try_send(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: Some(Box::new(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }]))),
            install: crate::handle::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .unwrap();
    let mut state = query(&commands);
    member.after_outbound_step().await;
    assert_eq!(member.commands.len(), 1, "successor still in live FIFO");
    assert_eq!(
        installed.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    assert!(matches!(
        state.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    commands.try_send(PeerCommand::Shutdown).unwrap();
    member.run().await.unwrap();
    assert_eq!(installed.await.unwrap(), Ok(()));
    assert!(member.import_policy.is_some());
    assert_eq!(state.await.unwrap().fsm_state, SessionState::Idle);
}

#[tokio::test]
async fn live_shutdown_leaves_its_successor_unanswered() {
    let (mut member, commands) = control_member();
    commands.try_send(PeerCommand::Shutdown).unwrap();
    let mut state = query(&commands);
    member.after_outbound_step().await;
    assert_eq!(member.commands.len(), 1);
    assert!(matches!(
        state.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    member.run().await.unwrap();
    assert!(member.stop_requested);
    drop(member);
    assert!(
        state.await.is_err(),
        "shutdown must not answer a later read"
    );
}

#[tokio::test]
async fn abandoned_live_read_spends_only_its_own_control_turn() {
    let (mut member, commands) = control_member();
    drop(query(&commands));
    let mut live = query(&commands);
    member.after_outbound_step().await;
    assert_eq!(member.commands.len(), 1);
    assert!(matches!(
        live.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    member.after_outbound_step().await;
    assert_eq!(live.try_recv().unwrap().fsm_state, SessionState::Idle);
}

/// A shared checkpoint stops at the first mutation and never fetches its
/// successor; the ordinary loop runs the mutation, then the read.
#[tokio::test]
async fn checkpoint_holds_a_mutation_and_never_fetches_its_successor() {
    let (mut member, _commands) = control_member();
    let (replay_reply, mut replay_ack) = oneshot::channel();
    member.handle_read_during_wait(PeerCommand::ReplayOutbound {
        reply: replay_reply,
    });
    let (reply, mut state) = oneshot::channel();
    member.handle_read_during_wait(PeerCommand::QueryState { reply });

    assert_eq!(member.deferred_commands.len(), 2);
    member.serve_deferred_reads();
    assert!(
        state.try_recv().is_err(),
        "the query did not pass the mutation"
    );
    assert_eq!(
        member.deferred_commands.len(),
        2,
        "a held head never fetches its successor"
    );

    let mutation = member.deferred_commands.pop_front().unwrap();
    assert!(matches!(mutation, PeerCommand::ReplayOutbound { .. }));
    assert_eq!(
        member.handle_command(mutation).await,
        ControlFlow::Continue(())
    );
    assert!(
        replay_ack.try_recv().is_ok(),
        "the ordinary loop runs the mutation first"
    );

    member.serve_deferred_reads();
    assert_eq!(
        state
            .try_recv()
            .expect("query after the mutation")
            .fsm_state,
        SessionState::Idle
    );
    assert!(member.deferred_commands.is_empty());
}

#[tokio::test]
async fn checkpoint_close_preempts_a_later_read() {
    let (mut member, _commands) = control_member();
    member.handle_read_during_wait(PeerCommand::disable(None));
    let (reply, mut state) = oneshot::channel();
    member.handle_read_during_wait(PeerCommand::QueryState { reply });

    member.serve_deferred_reads();
    assert!(state.try_recv().is_err(), "the read did not pass the close");
    assert_eq!(member.deferred_commands.len(), 2);

    let close = member.deferred_commands.pop_front().unwrap();
    assert!(matches!(close, PeerCommand::Stop { .. }));
    assert_eq!(
        member.handle_command(close).await,
        ControlFlow::Continue(())
    );
    assert!(member.stop_requested, "the close ran before the read");
    assert!(
        state.try_recv().is_err(),
        "a closing session answers no read"
    );
}

/// A caller that left before dispatch is dropped; a live read behind it is
/// still answered. Cancellation never becomes a reason to stay blocked.
#[tokio::test]
async fn canceled_snapshot_does_not_obstruct_a_live_read() {
    let (mut member, _commands) = control_member();

    let (reply, canceled) = oneshot::channel();
    drop(canceled);
    member.handle_read_during_wait(PeerCommand::QueryState { reply });
    assert!(
        member.deferred_commands.is_empty(),
        "a canceled live read takes no queue slot"
    );

    let (reply, canceled) = oneshot::channel();
    member
        .deferred_commands
        .push_back(PeerCommand::QueryState { reply });
    drop(canceled);
    let (reply, mut live) = oneshot::channel();
    member
        .deferred_commands
        .push_back(PeerCommand::QueryState { reply });
    member.serve_deferred_reads();
    assert_eq!(
        live.try_recv().expect("live read answered").fsm_state,
        SessionState::Idle
    );
    assert!(member.deferred_commands.is_empty());
}

#[tokio::test]
async fn route_refresh_is_one_priority_frame_and_keeps_errors() {
    let (mut member, _commands, _frames) = make_test_session_with_channels(65001, 65002, 64);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut member, negotiated);
    enter_test_fsm_established(&mut member);
    let (bulk, _frames) = mpsc::channel(16);
    member.writer_bulk_tx = Some(bulk);
    let (priority, mut priority_frames) = mpsc::unbounded_channel();
    member.writer_priority_tx = Some(priority);
    member.writer_refresh_pending = Some(super::writer::RefreshPending::default());

    let (reply, mut response) = oneshot::channel();
    let _ = member
        .handle_command(PeerCommand::SendRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            replay_retained: false,
            only_if_owed: false,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::RefreshAnswer::Requested)
    );
    let frame = priority_frames.try_recv().expect("request queued");
    assert_eq!(route_refresh_kind(frame), "refresh:0");

    // The writer still claims the family, so a second request is acknowledged
    // without a second frame.
    let (reply, mut response) = oneshot::channel();
    let _ = member
        .handle_command(PeerCommand::SendRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            replay_retained: false,
            only_if_owed: false,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::RefreshAnswer::Requested)
    );
    assert!(priority_frames.try_recv().is_err(), "coalesced request");

    let (reply, mut response) = oneshot::channel();
    let _ = member
        .handle_command(PeerCommand::SendRouteRefresh {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            replay_retained: false,
            only_if_owed: false,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(
        response.try_recv().unwrap(),
        Err(PeerCommandError::FamilyNotNegotiated {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        })
    );

    // A held mutation keeps a later refresh out of the priority channel.
    member.writer_refresh_pending = Some(super::writer::RefreshPending::default());
    let (mutation_reply, _mutation_ack) = oneshot::channel();
    member.handle_read_during_wait(PeerCommand::ReplayOutbound {
        reply: mutation_reply,
    });
    let (reply, mut response) = oneshot::channel();
    member.handle_read_during_wait(PeerCommand::SendRouteRefresh {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        replay_retained: false,
        only_if_owed: false,
        ticket: crate::CommandTicket::default(),
        reply,
    });
    member.serve_deferred_reads();
    assert!(response.try_recv().is_err());
    assert!(
        priority_frames.try_recv().is_err(),
        "not sent past the mutation"
    );
    assert_eq!(member.deferred_commands.len(), 2);
}

/// Shared follower at the pre-yield boundary: the reply lands before the
/// next prepublished chunk, with the next-step gate holding the actor so no
/// select order can decide.
#[tokio::test]
async fn follower_reply_precedes_the_next_chunk_at_the_step_boundary() {
    let (mut member, commands, mut frames) = blocked_follower_member().await;
    let (mut arrived, resume) = arm_control_gate(&mut member, GateSlot::Pre);
    let (mut next_arrived, next_resume) = arm_control_gate(&mut member, GateSlot::Next);
    let mut state;
    let mut second;

    {
        let mut actor = actor(&mut member);
        assert!(poll(&mut actor));
        assert!(frames.try_recv().is_ok(), "release the one-slot writer");
        assert!(poll(&mut actor));
        arrived
            .try_recv()
            .expect("paused before the control attempt");
        assert!(frames.try_recv().is_ok(), "first chunk admitted");

        state = query(&commands);
        second = query(&commands);
        drop(resume);
        assert!(poll(&mut actor), "the step still yields");
        assert_eq!(
            state.try_recv().expect("reply before the yield").fsm_state,
            SessionState::Established
        );
        assert!(
            second.try_recv().is_err(),
            "the step's quota is one command, pinned at the yield"
        );
        assert!(frames.try_recv().is_err(), "no chunk before the reply");

        assert!(poll(&mut actor));
        next_arrived
            .try_recv()
            .expect("paused before choosing another outbound step");
        assert!(
            second.try_recv().is_err(),
            "the successor is still queued behind the step"
        );
        assert!(frames.try_recv().is_err(), "no chunk before the reply");

        drop(next_resume);
        assert!(poll(&mut actor));
        assert!(
            frames.try_recv().is_ok(),
            "the next chunk follows the reply"
        );
        assert!(
            second.try_recv().is_ok(),
            "the queued successor runs after the step"
        );
    }
}

/// Shared follower with the command admitted during the yield: the postcheck
/// answers it before the next chunk. Deleting the postcheck also removes the
/// gate, so the handshake fails here rather than depending on select order.
#[tokio::test]
async fn follower_reply_precedes_the_next_chunk_after_the_yield() {
    let (mut member, commands, mut frames) = blocked_follower_member().await;
    let (mut arrived, resume) = arm_control_gate(&mut member, GateSlot::Post);
    let (mut next_arrived, next_resume) = arm_control_gate(&mut member, GateSlot::Next);
    let mut state;

    {
        let mut actor = actor(&mut member);
        assert!(poll(&mut actor));
        assert!(frames.try_recv().is_ok(), "release the one-slot writer");
        // Step admits the first chunk and parks at the yield.
        assert!(poll(&mut actor));
        // Resume reaches the postcheck gate.
        assert!(poll(&mut actor));
        arrived.try_recv().expect("paused at the postcheck");
        assert!(frames.try_recv().is_ok(), "first chunk admitted");

        state = query(&commands);
        drop(resume);
        assert!(poll(&mut actor));
        next_arrived
            .try_recv()
            .expect("paused before choosing another outbound step");
        assert_eq!(
            state
                .try_recv()
                .expect("reply before the next chunk")
                .fsm_state,
            SessionState::Established
        );
        assert!(frames.try_recv().is_err(), "no chunk before the reply");

        drop(next_resume);
        assert!(poll(&mut actor));
        assert!(
            frames.try_recv().is_ok(),
            "the next chunk follows the reply"
        );
    }
}

pub(super) fn queued_announcement() -> (
    PeerSession,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<Bytes>,
) {
    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    install_test_negotiated_session(&mut member, negotiated_session(65002, false));
    enter_test_fsm_established(&mut member);
    let (bulk, frames) = mpsc::channel(16);
    member.writer_bulk_tx = Some(bulk);
    let announce: Vec<Route> = (0..2)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            make_sourced_route(
                Ipv4Addr::new(10, 53, 0, 1),
                Ipv4Prefix::new(Ipv4Addr::from(0xCB00_A000 + index * 0x100), 24),
                64_601,
            )
        })
        .collect();
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(member.publish_export_profile());
    update.next_hop_override = vec![None; announce.len()].into();
    update.announce = Arc::new(announce);
    member.outbound_tx.try_send(update).unwrap();
    (member, commands, frames)
}

/// An envelope received on the ordinary select arm also earns a checkpoint.
#[tokio::test]
async fn received_envelope_serves_control_before_yield() {
    let (mut member, commands, mut frames) = queued_announcement();

    let (mut arrived, resume) = arm_control_gate(&mut member, GateSlot::Pre);
    let mut state;
    {
        let mut actor = actor(&mut member);
        assert!(poll(&mut actor));
        arrived
            .try_recv()
            .expect("paused after the newly received envelope");
        state = query(&commands);
        drop(resume);
        assert!(poll(&mut actor), "the envelope arm still yields");
    }
    assert_eq!(
        state.try_recv().expect("reply before the yield").fsm_state,
        SessionState::Established
    );
    assert!(frames.try_recv().is_ok(), "the envelope reached the writer");
}

/// Both arms remain ready whichever one wins the select. Each poll ends at
/// an actual yield; the one-slot writer counts admissions, not wakeups.
#[tokio::test]
async fn ready_follower_admits_a_frame_per_two_control_replies() {
    const READS: usize = 8;
    let (mut member, commands, mut frames) = blocked_follower_member().await;
    let mut replies: std::collections::VecDeque<_> = (0..READS).map(|_| query(&commands)).collect();
    frames.try_recv().expect("release the writer");
    let mut actor = actor(&mut member);
    let mut admitted = 0;
    for _ in 0..=READS {
        assert!(poll(&mut actor));
        if let Ok(mut frame) = frames.try_recv() {
            assert!(matches!(
                rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap(),
                Message::Update(_)
            ));
            admitted += 1;
        }
        while let Some(head) = replies.front_mut() {
            match head.try_recv() {
                Ok(state) => assert_eq!(state.fsm_state, SessionState::Established),
                Err(oneshot::error::TryRecvError::Empty) => break,
                Err(e) => panic!("session dropped a query: {e}"),
            }
            replies.pop_front();
        }
        let served = READS - replies.len();
        assert!(
            admitted >= served.div_ceil(2),
            "{served} replies but only {admitted} frames admitted"
        );
        if replies.is_empty() {
            return;
        }
    }
    panic!("ready follower did not finish the queued reads");
}

/// Continuously ready commands must not stop a follower from putting every
/// announced prefix on the wire and reaching its stream terminal.
#[tokio::test]
async fn continuously_ready_commands_reach_the_follower_wire_terminal() {
    use super::shared_group::StreamTerminal;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc::error::TrySendError;

    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, mut wire) = connected_stream_pair().await;
    member.test_install_stream(client);
    member.config.route_server_client = true;
    member.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    establish_test_session(&mut member, 65002).await;
    read_single_bgp_message(&mut wire).await;
    read_single_bgp_message(&mut wire).await;

    let announce: Vec<Route> = (0..2 * super::shared_group::PROGRESSIVE_SLICE_ROUTES + 5)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            make_sourced_route(
                Ipv4Addr::new(10, 51, 0, 1),
                Ipv4Prefix::new(Ipv4Addr::from(0xCB00_8000 + index * 0x100), 24),
                64_601,
            )
        })
        .collect();
    let (typed, update, chunks) = follower_update(&member, &announce);
    let published = chunks.len();
    assert!(published > 1, "the follower must cross several slices");
    typed.test_publish(chunks);
    typed.test_finish(StreamTerminal::Complete);
    member.outbound_tx.try_send(update).unwrap();

    let mailer = commands.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let producer_stop = Arc::clone(&stop);
    let producer = tokio::spawn(async move {
        let mut answers = Vec::new();
        loop {
            if producer_stop.load(Ordering::Relaxed) || answers.len() >= 512 {
                break;
            }
            let (reply, response) = oneshot::channel();
            match mailer.try_send(PeerCommand::QueryState { reply }) {
                Ok(()) => answers.push(response),
                Err(TrySendError::Full(_)) => tokio::task::yield_now().await,
                Err(TrySendError::Closed(_)) => break,
            }
        }
        answers
    });

    let actor = tokio::spawn(async move {
        let result = member.run().await;
        (member, result)
    });
    let map = tokio::time::timeout(
        Duration::from_secs(5),
        shared_group_read_prefix_attr_map(&mut wire, announce.len()),
    )
    .await
    .expect("ready commands must not starve the follower's wire output");
    let expected: BTreeSet<String> = announce
        .iter()
        .map(|route| match &route.prefix {
            Prefix::V4(prefix) => prefix.to_string(),
            Prefix::V6(_) => unreachable!("the fixture is unicast IPv4"),
        })
        .collect();
    assert_eq!(
        map.keys().cloned().collect::<BTreeSet<_>>(),
        expected,
        "every announced prefix reaches the wire"
    );
    assert_eq!(
        typed.test_snapshot(),
        (published, Some(StreamTerminal::Complete))
    );

    stop.store(true, Ordering::Relaxed);
    let answers = tokio::time::timeout(Duration::from_secs(5), producer)
        .await
        .expect("the producer stops on request")
        .unwrap();
    assert!(!answers.is_empty(), "the command channel was kept ready");
    for mut answer in answers {
        let state = tokio::time::timeout(Duration::from_secs(5), &mut answer)
            .await
            .expect("every admitted command is answered");
        assert_eq!(state.unwrap().fsm_state, SessionState::Established);
    }

    // The command channel is drained, so the real shutdown is admitted now.
    commands.send(PeerCommand::Shutdown).await.unwrap();
    let (member, result) = actor.await.unwrap();
    result.unwrap();
    assert!(member.pending_outbound.is_none());
    assert!(member.deferred_commands.is_empty());
}

fn route_refresh_kind(mut frame: Bytes) -> String {
    match rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap() {
        Message::RouteRefresh(refresh) => format!("refresh:{}", refresh.subtype_raw),
        other => panic!("unexpected priority frame: {other:?}"),
    }
}

/// Commands queued behind a close wait for it, even when its drain elects this
/// member to encode for its group: a read reports the closed session and a
/// refresh is refused, exactly as behind a drain without a shared encode. The
/// group still gets its complete stream. Paused time keeps the drain's budget
/// from expiring on a slow host.
#[tokio::test(start_paused = true)]
async fn a_close_drain_that_encodes_for_its_group_serves_no_later_command() {
    for shared_encode in [false, true] {
        let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        let (client, _wire) = connected_stream_pair().await;
        member.test_install_stream(client);
        establish_test_session(&mut member, 65002).await;
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let routes = Arc::new(shared_group_encode::shared_fairness_routes());
        let mut update =
            shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
        if !shared_encode {
            update.shared_group_encode = None;
        }
        member.outbound_tx.try_send(update).unwrap();
        // Already deferred, so the Stop runs before the select can take the
        // envelope and leaves it to the drain.
        member
            .deferred_commands
            .push_back(PeerCommand::disable(None));
        let state = query(&commands);
        let (reply, refresh) = oneshot::channel();
        commands
            .try_send(PeerCommand::SendRouteRefresh {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                replay_retained: false,
                only_if_owed: false,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .unwrap();
        commands.try_send(PeerCommand::Shutdown).unwrap();
        member.run().await.unwrap();
        assert_eq!(
            state.await.unwrap().fsm_state,
            SessionState::Idle,
            "shared_encode={shared_encode}: the read passed the Stop ahead of it"
        );
        assert_eq!(
            refresh.await.unwrap(),
            Err(PeerCommandError::NotEstablished),
            "shared_encode={shared_encode}: the refresh passed the Stop ahead of it"
        );
        if shared_encode {
            let stream = shared
                .cell
                .get()
                .expect("the drain elected this member")
                .downcast_ref::<shared_group::ProgressiveGroupEncode>()
                .unwrap();
            assert_eq!(
                stream.test_snapshot().1,
                Some(shared_group::StreamTerminal::Complete)
            );
        }
    }
}

/// A drain cut off in the middle of its group encode stops at the close flush
/// budget and fails the stream, so the other members encode for themselves. A
/// second close queued behind the first adds no budget of its own.
#[tokio::test(start_paused = true)]
async fn a_close_drain_cut_off_mid_encode_frees_its_group_within_the_budget() {
    for second in [PeerCommand::disable(None), PeerCommand::Shutdown] {
        let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        let (client, _wire) = connected_stream_pair().await;
        member.test_install_stream(client);
        establish_test_session(&mut member, 65002).await;
        let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
        let routes = Arc::new(shared_group_encode::shared_fairness_routes());
        let update = shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 44, 0, 2), &routes);
        member.outbound_tx.try_send(update).unwrap();
        member
            .deferred_commands
            .push_back(PeerCommand::disable(None));
        commands.try_send(second).unwrap();
        // Ends the run after a second Stop, too.
        commands.try_send(PeerCommand::Shutdown).unwrap();
        let state = query(&commands);
        let started = tokio::time::Instant::now();
        let mut actor = actor(&mut member);
        assert!(poll(&mut actor), "the elected encode yields mid-stream");
        let stream = shared
            .cell
            .get()
            .expect("the drain elected this member")
            .downcast_ref::<shared_group::ProgressiveGroupEncode>()
            .unwrap();
        assert_eq!(stream.test_snapshot().1, None, "the encode is under way");
        tokio::time::advance(super::writer::CLOSE_FLUSH_BUDGET).await;
        actor.as_mut().await.unwrap();
        drop(actor);
        assert_eq!(
            stream.test_snapshot().1,
            Some(shared_group::StreamTerminal::Failed)
        );
        assert_eq!(
            started.elapsed(),
            super::writer::CLOSE_FLUSH_BUDGET,
            "the second close waits for nothing more"
        );
        drop(member);
        assert!(state.await.is_err(), "the actor ended before the read");
    }
}
