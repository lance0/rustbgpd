//! A session whose message waits for a full RIB mailbox refuses an import
//! policy or limit update before it changes anything. That refusal proves the
//! prior state, so it must settle as a rejection; only a reply that proves
//! nothing, or a failed restore of a session already changed, may fence the
//! daemon. An export policy update is never refused.

use super::*;

mod busy_session;
mod full_mailbox;

use std::collections::VecDeque;

use rustbgpd_api::peer_types::{
    OwnedCatalogMutationOutcome, OwnedHotUpdatePeerOutcome, PolicySnapshotApplyError,
};
use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;
use rustbgpd_rib::ingest_budget::FleetIngest;
use rustbgpd_transport::{CommandTicket, PeerCommandError};

/// Sent to prove the session handled everything before it.
const MARKER: [u8; 4] = [192, 0, 2, 0];
/// The first prefix of the UPDATE the session holds.
const HELD: [u8; 4] = [203, 0, 113, 0];
/// Sent after the mailbox drains, under whatever import chain is installed.
const LATER: [u8; 4] = [192, 0, 3, 0];
/// A second member of the same chains, which accepts every update.
const MEMBER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));

fn network(addr: [u8; 4]) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(addr.into(), 24))
}

/// `count` /24 announcements starting at `first`.
pub(super) fn announce(first: [u8; 4], count: u8) -> Message {
    let Message::Update(one) = peer_update(first, None) else {
        unreachable!("peer_update builds an UPDATE")
    };
    let attributes = one.parse(true, false, &[]).unwrap().attributes;
    let nlri: Vec<_> = (0..count)
        .map(|i| rustbgpd_wire::Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(first[0], first[1], first[2] + i, 0), 24),
        })
        .collect();
    Message::Update(UpdateMessage::build(
        &nlri,
        &[],
        &attributes,
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

fn holds(mgr: &PeerManager, cause: &str) -> f64 {
    holds_in(&mgr.metrics, cause)
}

fn holds_in(metrics: &BgpMetrics, cause: &str) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .filter(|family| family.name() == "bgp_inbound_rib_backpressure_total")
        .flat_map(prometheus::proto::MetricFamily::get_metric)
        .filter(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "cause" && label.value() == cause)
        })
        .map(|metric| metric.get_counter().get_value())
        .sum()
}

/// The session counts a route message it could not deliver as it parks, so
/// the count proves the hold. An uncounted message, such as the fixture's
/// End-of-RIB, would hold the session without it: hence the marker.
pub(super) async fn until_held(mgr: &PeerManager, cause: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while holds(mgr, cause) < 1.0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the session holds its UPDATE");
}

async fn live_source(
    mgr: PeerManager,
    rib: &mpsc::Sender<RibUpdate>,
    task: tokio::task::JoinHandle<()>,
    config: PeerManagerNeighborConfig,
) -> (Retained, TcpStream) {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    if config.families.contains(&(Afi::Ipv6, Safi::Unicast)) {
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
    }
    let (mut f, mut source) =
        Box::pin(established_source_on(mgr, rib.clone(), task, config, open)).await;
    send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
    f.observer.await_advertised(network(MARKER)).await;
    (f, source)
}

async fn rib_export_chain(
    rib: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> Option<Arc<rustbgpd_policy::ir::CompiledChain>> {
    let (reply, installed) = oneshot::channel();
    rib.send(RibUpdate::QueryInstalledExportChain { peer, reply })
        .await
        .unwrap();
    installed.await.unwrap().expect("registered").chain
}

/// Which update the held session receives.
#[derive(Clone, Copy, Debug)]
enum Edit {
    /// A one-peer export change, as a policy command or transaction applies it.
    Export,
    /// An import change on two peers that share their export move.
    CohortImport,
    GroupPolicy,
    GroupLimit,
    NeighborPolicy,
    NeighborLimit,
}

/// The settlement class of a reply: what decides whether the daemon fences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Applied,
    NoEffect,
    Compensated,
    Fences,
}

fn class_of<T: std::fmt::Debug>(result: &Result<T, PolicySnapshotApplyError>) -> Class {
    match result {
        Ok(_) => Class::Applied,
        Err(PolicySnapshotApplyError::NoEffect { .. }) => Class::NoEffect,
        Err(PolicySnapshotApplyError::FullyCompensated(_)) => Class::Compensated,
        Err(PolicySnapshotApplyError::CompensationAmbiguous(_)) => Class::Fences,
    }
}

fn hot_class(outcome: &OwnedHotUpdatePeerOutcome) -> Class {
    match outcome {
        OwnedHotUpdatePeerOutcome::Success { .. } => Class::Applied,
        OwnedHotUpdatePeerOutcome::RejectedNoEffect(_) => Class::NoEffect,
        OwnedHotUpdatePeerOutcome::KnownDivergence(_) => Class::Fences,
    }
}

fn policy(
    address: IpAddr,
    import: Option<PolicyChain>,
    export: Option<PolicyChain>,
) -> ResolvedPeerPolicy {
    ResolvedPeerPolicy {
        address,
        interface: None,
        vrf: None,
        import_policy: import,
        export_policy: export,
    }
}

async fn apply_snapshot(
    mgr: &mut PeerManager,
    targets: Vec<ResolvedPeerPolicy>,
) -> (Class, String) {
    let (reply, result) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: targets,
            dynamic_ranges: Vec::new(),
            reply,
        }),
    )
    .await;
    let result = result.await.unwrap();
    (class_of(&result), format!("{result:?}"))
}

/// Edit the `edge` group's import chain, or its prefix limit, on `members`.
async fn group_edit(mgr: &mut PeerManager, limit: bool, members: Vec<PeerKey>) -> (Class, String) {
    let mut event = edge_deny_all_event(mgr);
    if limit
        && let rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup { definition, .. } = &mut event
    {
        definition.import_policy_chain.clear();
        definition.max_prefixes = Some(5_000);
    }
    let outcome = Box::pin(mgr.apply_peer_group_change_owned(event, members)).await;
    let class = match &outcome {
        OwnedCatalogMutationOutcome::Success => Class::Applied,
        OwnedCatalogMutationOutcome::RejectedNoEffect(_) => Class::NoEffect,
        OwnedCatalogMutationOutcome::FullyCompensated(_) => Class::Compensated,
        OwnedCatalogMutationOutcome::CompensationAmbiguous(_) => Class::Fences,
    };
    (class, format!("{outcome:?}"))
}

async fn edit(mgr: &mut PeerManager, edit: Edit) -> (Class, String) {
    match edit {
        Edit::Export => {
            apply_snapshot(mgr, vec![policy(SOURCE, None, Some(deny_policy_chain()))]).await
        }
        Edit::CohortImport => {
            let target = |address| {
                policy(
                    address,
                    Some(deny_policy_chain()),
                    Some(deny_policy_chain()),
                )
            };
            apply_snapshot(mgr, vec![target(SOURCE), target(MEMBER)]).await
        }
        Edit::GroupPolicy | Edit::GroupLimit => {
            let limit = matches!(edit, Edit::GroupLimit);
            group_edit(mgr, limit, keys([SOURCE])).await
        }
        Edit::NeighborPolicy | Edit::NeighborLimit => {
            let mut config = make_config(SOURCE, SOURCE_ASN);
            if matches!(edit, Edit::NeighborPolicy) {
                config.import_policy = Some(deny_policy_chain());
            } else {
                config.max_prefixes = Some(5_000);
            }
            let (reply, result) = oneshot::channel();
            let _ =
                Box::pin(mgr.dispatch_command(PeerManagerCommand::HotUpdatePeer { config, reply }))
                    .await;
            let outcome = result.await.unwrap();
            (hot_class(&outcome), format!("{outcome:?}"))
        }
    }
}

/// Apply `change` to a real Established session that holds an UPDATE for a
/// full RIB mailbox. Nothing may move, in the manager, the session or the
/// RIB, and the same change must apply once the mailbox has drained.
async fn a_held_session_rejects(change: Edit) {
    let (mgr, rib, task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let mut config = make_config(SOURCE, SOURCE_ASN);
    if matches!(change, Edit::GroupPolicy | Edit::GroupLimit) {
        config.peer_group = Some("edge".to_string());
    }
    // A per-client-best cohort sends the RIB nothing before its first install,
    // so its setup does not wait out the full mailbox first.
    config.per_client_best = matches!(change, Edit::CohortImport);
    let (mut f, mut source) = live_source(mgr, &rib, task, config).await;
    if matches!(change, Edit::CohortImport) {
        let _ = install_import_recording_peer_at(&mut f.mgr, &key(MEMBER), true, 0, None);
    }
    let saved = f.mgr.current_config.clone();

    let slots = rib.reserve_many(rib.max_capacity()).await.unwrap();
    send_bgp_message(&mut source, &peer_update(HELD, None)).await;
    until_held(&f.mgr, "channel_full").await;

    let (class, reply) = edit(&mut f.mgr, change).await;
    assert_eq!(
        class,
        Class::NoEffect,
        "{change:?}: a refusal that changed nothing must not fence: {reply}"
    );
    // An export change is refused before it reaches the session.
    let cause = if matches!(change, Edit::Export | Edit::CohortImport) {
        "queue had no room"
    } else {
        "pending RIB admission"
    };
    assert!(reply.contains(cause), "{reply}");
    assert_eq!(holds(&f.mgr, "channel_full"), 1.0, "still the same hold");
    for peer in [SOURCE, MEMBER] {
        let Some(managed) = f.mgr.peers.get(&key(peer)) else {
            continue;
        };
        assert!(managed.policy_settled(None, None), "{peer} owes nothing");
        assert_eq!(managed.max_prefixes, None);
        assert_eq!(managed.transport_config.max_prefixes, None);
    }
    assert_eq!(f.mgr.current_config, saved, "the saved config never moved");

    // Both the held UPDATE and a later one pass the prior import chain, and
    // the RIB still holds the prior export chain.
    drop(slots);
    f.observer.await_advertised(network(HELD)).await;
    send_bgp_message(&mut source, &peer_update(LATER, None)).await;
    f.observer.await_advertised(network(LATER)).await;
    assert!(rib_export_chain(&rib, f.source_peer).await.is_none());

    if matches!(change, Edit::Export) {
        let (class, reply) = edit(&mut f.mgr, change).await;
        assert_eq!(class, Class::Applied, "the retry applies: {reply}");
        assert_eq!(
            rib_export_chain(&rib, f.source_peer).await,
            Some(deny_policy_chain().compiled_shared())
        );
    }
    f.rib_task.abort();
}

#[tokio::test]
async fn a_held_session_rejects_an_export_change_without_a_fence() {
    Box::pin(a_held_session_rejects(Edit::Export)).await;
}

#[tokio::test]
async fn a_held_session_rejects_a_shared_import_change_without_a_fence() {
    Box::pin(a_held_session_rejects(Edit::CohortImport)).await;
}

#[tokio::test]
async fn a_held_session_rejects_a_group_policy_edit_without_a_fence() {
    Box::pin(a_held_session_rejects(Edit::GroupPolicy)).await;
}

#[tokio::test]
async fn a_held_session_rejects_a_group_limit_edit_without_a_fence() {
    Box::pin(a_held_session_rejects(Edit::GroupLimit)).await;
}

#[tokio::test]
async fn a_held_session_rejects_a_neighbor_policy_edit_without_a_fence() {
    Box::pin(a_held_session_rejects(Edit::NeighborPolicy)).await;
}

#[tokio::test]
async fn a_held_session_rejects_a_neighbor_limit_edit_without_a_fence() {
    Box::pin(a_held_session_rejects(Edit::NeighborLimit)).await;
}

/// Input held only for the fleet-wide bound is ordinary pacing: the session
/// still takes the change.
#[tokio::test]
async fn a_session_held_only_by_fleet_pacing_takes_the_change() {
    let (mgr, rib, task) = manager_with_rib();
    let fleet = FleetIngest::with_rows(32);
    let mgr = mgr.with_fleet_ingest(fleet.clone());
    let (mut f, mut source) = live_source(mgr, &rib, task, make_config(SOURCE, SOURCE_ASN)).await;

    let rows = fleet.acquire(32).await;
    // More than the 16 routes a session may send without fleet units.
    send_bgp_message(&mut source, &announce(HELD, 17)).await;
    until_held(&f.mgr, "fleet_budget").await;
    let (class, reply) = edit(&mut f.mgr, Edit::Export).await;
    assert_eq!(class, Class::Applied, "{reply}");
    assert_eq!(holds(&f.mgr, "channel_full"), 0.0);
    assert!(
        !f.observer.routes.contains(&network(HELD)),
        "the session was held throughout"
    );
    assert_eq!(
        rib_export_chain(&rib, f.source_peer).await,
        Some(deny_policy_chain().compiled_shared())
    );
    drop(rows);
    f.observer.await_advertised(network(HELD)).await;
    f.rib_task.abort();
}

/// How a scripted session answers one policy or limit update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Accept,
    /// Refused before any change: a message waits for the full RIB mailbox.
    /// Only an import or limit change gets this answer.
    Refuse,
    /// Installed, but the reply is lost.
    Lose,
    /// Not taken before the caller's deadline, which withdraws it.
    Stall,
    /// Taken at once and installed, but answered after the caller's deadline.
    Late,
}
use Answer::{Accept, Late, Lose, Refuse, Stall};

/// When a `Late` session answers.
const LATE_ANSWER: Duration = Duration::from_secs(3);

/// The updates a scripted session received, in order, and what it did.
type Updates = Arc<Mutex<Vec<(&'static str, Answer)>>>;
type Reply = oneshot::Sender<Result<(), PeerCommandError>>;

/// An Established session that answers its next updates from `imports` and
/// `exports`, then accepts. Limit updates take their answers from `exports`.
fn scripted(
    mgr: &mut PeerManager,
    address: IpAddr,
    imports: &[Answer],
    exports: &[Answer],
) -> Updates {
    let updates = Updates::default();
    let seen = Arc::clone(&updates);
    let mut imports = VecDeque::from(imports.to_vec());
    let mut exports = VecDeque::from(exports.to_vec());
    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut stalled = Vec::new();
        let mut settle = |leg, answer, ticket: CommandTicket, reply: Reply| {
            seen.lock().unwrap().push((leg, answer));
            match answer {
                Accept => drop(reply.send(Ok(()))),
                Refuse => drop(reply.send(Err(PeerCommandError::PendingRibAdmission))),
                Lose => drop(reply),
                Stall => stalled.push(reply),
                Late => {
                    assert!(ticket.claim());
                    tokio::spawn(async move {
                        tokio::time::sleep(LATE_ANSWER).await;
                        let _ = reply.send(Ok(()));
                    });
                }
            }
        };
        while let Some(command) = rx.recv().await {
            match crate::peer_manager::test_support::acknowledge_test_shutdown(command) {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(address, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { ticket, reply, .. } => {
                    settle(
                        "import",
                        imports.pop_front().unwrap_or(Accept),
                        ticket,
                        reply,
                    );
                }
                PeerCommand::UpdateExportPolicy { ticket, reply, .. } => {
                    settle(
                        "export",
                        exports.pop_front().unwrap_or(Accept),
                        ticket,
                        reply,
                    );
                }
                PeerCommand::UpdateRuntimeConfig {
                    refusable,
                    ticket,
                    reply,
                    ..
                } => {
                    let (result, limit) = oneshot::channel();
                    let leg = if refusable {
                        "limit"
                    } else {
                        "completing limit"
                    };
                    settle(leg, exports.pop_front().unwrap_or(Accept), ticket, result);
                    if let Ok(result) = limit.await {
                        let _ = reply.send(result.map(|()| false));
                    }
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::CheckLinks => {
                    seen.lock().unwrap().push(("link check", Accept));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(mgr, address, PeerHandle::from_parts(tx, task), false);
    updates
}

const FIRST: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 46, 0, 1));
const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 46, 0, 2));

/// Whether the manager must treat the peer's live export chain as unknown.
fn export_unknown(mgr: &PeerManager, peer: IpAddr) -> bool {
    mgr.peers[&key(peer)].export_install_unknown
}

/// A backlog that clears right after the refusal changes nothing: the old
/// chain is still installed, so there is no second update to send, and the
/// export step never starts.
#[tokio::test(start_paused = true)]
async fn a_refused_import_change_is_not_followed_by_a_restore() {
    for refusal in [Refuse, Stall] {
        let (mut mgr, _rib, rib_task) = manager_with_rib();
        let updates = scripted(&mut mgr, FIRST, &[refusal, Accept], &[]);
        let change = vec![policy(
            FIRST,
            Some(deny_policy_chain()),
            Some(deny_policy_chain()),
        )];
        let (class, reply) = apply_snapshot(&mut mgr, change).await;
        assert_eq!(class, Class::NoEffect, "{reply}");
        assert_eq!(*updates.lock().unwrap(), [("import", refusal)]);
        assert!(mgr.peers[&key(FIRST)].policy_settled(None, None));
        rib_task.abort();
    }
}

/// The first of several members to refuse ends the change with no effect: the
/// members after it were never sent anything.
#[tokio::test(start_paused = true)]
async fn the_first_members_refused_change_had_no_effect() {
    for cohort in [true, false] {
        for (leg, refusal) in [("import", Refuse), ("import", Stall), ("export", Stall)] {
            let shape = format!("cohort={cohort} {leg} {refusal:?}");
            let (mut mgr, _rib, rib_task) = manager_with_rib();
            let first = scripted(&mut mgr, FIRST, &[refusal], &[refusal]);
            let second = scripted(&mut mgr, SECOND, &[], &[]);
            let targets = two_members(cohort, leg == "import");
            let (class, reply) = Box::pin(apply_snapshot(&mut mgr, targets)).await;
            assert_eq!(class, Class::NoEffect, "{shape}: {reply}");
            assert_eq!(*first.lock().unwrap(), [(leg, refusal)], "{shape}");
            assert!(second.lock().unwrap().is_empty(), "{shape}");
            for peer in [FIRST, SECOND] {
                assert!(mgr.peers[&key(peer)].policy_settled(None, None), "{shape}");
            }
            rib_task.abort();
        }
    }
}

/// A chain the session took before the deadline is never withdrawn: the change
/// waits for the real answer.
#[tokio::test(start_paused = true)]
async fn a_chain_taken_in_time_settles_with_its_late_answer() {
    for cohort in [true, false] {
        for (imports, exports) in [([Late], [Accept]), ([Accept], [Late])] {
            let shape = format!("cohort={cohort} {imports:?} {exports:?}");
            let (mut mgr, _rib, rib_task) = manager_with_rib();
            let first = scripted(&mut mgr, FIRST, &imports, &exports);
            let _ = scripted(&mut mgr, SECOND, &[], &[]);
            let (class, reply) =
                Box::pin(apply_snapshot(&mut mgr, two_members(cohort, true))).await;
            assert_eq!(class, Class::Applied, "{shape}: {reply}");
            assert_eq!(first.lock().unwrap().len(), 2, "{shape}: sent once each");
            rib_task.abort();
        }
    }
}

/// While the manager waits past the deadline for a session that took the
/// chain, it still answers readiness and passes on a link change. An operator
/// read waits until that session has answered: until then nothing proves which
/// chain it runs.
#[tokio::test(start_paused = true)]
async fn a_late_answer_does_not_hold_readiness_or_link_changes() {
    for cohort in [true, false] {
        for (imports, exports) in [([Late], [Accept]), ([Accept], [Late])] {
            let shape = format!("cohort={cohort} {imports:?} {exports:?}");
            let (mgr, _rib, rib_task) = manager_with_rib();
            let (readiness, readiness_rx) = mpsc::channel(4);
            let (operator, operator_rx) = mpsc::channel(4);
            let (links, links_rx) = tokio::sync::watch::channel(Arc::default());
            let mut mgr = mgr
                .with_readiness_queries(readiness_rx)
                .with_operator_queries(operator_rx)
                .with_link_failover(links_rx);
            let first = scripted(&mut mgr, FIRST, &imports, &exports);
            let second = scripted(&mut mgr, SECOND, &[], &[]);
            let managed = mgr.peers.get_mut(&key(SECOND)).unwrap();
            managed.transport_config.fast_external_failover = true;

            let started = tokio::time::Instant::now();
            let seen = Arc::clone(&second);
            let probe = tokio::spawn(async move {
                // The 500 ms deadline has passed; the answer is 2 s away.
                tokio::time::sleep(Duration::from_secs(1)).await;
                let (reply, read) = oneshot::channel();
                let query = PeerManagerOperatorQuery::ListPeers { reply };
                operator.send(query.into()).await.unwrap();
                let (reply, ready) = oneshot::channel();
                readiness
                    .send(PeerManagerReadinessQuery::Ping { reply })
                    .await
                    .unwrap();
                ready.await.unwrap();
                let (reply, active) = oneshot::channel();
                readiness
                    .send(PeerManagerReadinessQuery::ActivePeers { reply })
                    .await
                    .unwrap();
                active.await.unwrap();
                let ready_at = started.elapsed();
                links.send_replace(Arc::default());
                while !seen.lock().unwrap().contains(&("link check", Accept)) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let checked_at = started.elapsed();
                read.await.unwrap();
                (ready_at, checked_at, started.elapsed())
            });
            let (class, reply) =
                Box::pin(apply_snapshot(&mut mgr, two_members(cohort, true))).await;
            assert_eq!(class, Class::Applied, "{shape}: {reply}");
            let mut updates = first.lock().unwrap().clone();
            updates.retain(|(leg, _)| *leg != "link check");
            assert_eq!(updates.len(), 2, "{shape}: sent once each: {updates:?}");
            // A read still queued after the change is served by the run loop.
            mgr.drain_operator_queries(OperatorReadAdmission::Served)
                .await;
            let (ready_at, checked_at, snapshot_at) = probe.await.unwrap();
            let soon = Duration::from_millis(1_100);
            assert!(ready_at < soon, "{shape}: readiness at {ready_at:?}");
            assert!(checked_at < soon, "{shape}: link check at {checked_at:?}");
            assert!(
                snapshot_at >= LATE_ANSWER,
                "{shape}: read at {snapshot_at:?}"
            );
            rib_task.abort();
        }
    }
}

/// A lost reply proves nothing about the install. When the session does not
/// take the old chain back either, it may run the new one: fence.
#[tokio::test(start_paused = true)]
async fn an_export_reply_that_proves_nothing_still_fences() {
    for exports in [[Lose, Lose], [Lose, Stall]] {
        let (mut mgr, _rib, rib_task) = manager_with_rib();
        let updates = scripted(&mut mgr, FIRST, &[], &exports);
        let change = vec![policy(FIRST, None, Some(deny_policy_chain()))];
        let (class, reply) = apply_snapshot(&mut mgr, change).await;
        assert_eq!(class, Class::Fences, "{exports:?}: {reply}");
        assert_eq!(
            *updates.lock().unwrap(),
            exports.map(|answer| ("export", answer)),
            "the old chain was offered back"
        );
        assert!(export_unknown(&mgr, FIRST), "{exports:?}");
        rib_task.abort();
    }
}

/// A refusal says nothing about an install that was already unknown, so the
/// next edit still has to resend it.
#[tokio::test]
async fn a_refusal_keeps_an_earlier_unknown_install() {
    let (mut mgr, _rib, rib_task) = manager_with_rib();
    let _ = scripted(&mut mgr, FIRST, &[Refuse], &[]);
    let managed = mgr.peers.get_mut(&key(FIRST)).unwrap();
    managed.export_install_unknown = true;
    managed.pending_export_apply = true;
    let change = vec![policy(FIRST, Some(deny_policy_chain()), None)];
    let (class, reply) = apply_snapshot(&mut mgr, change).await;
    assert_eq!(class, Class::NoEffect, "{reply}");
    assert!(export_unknown(&mgr, FIRST));
    assert!(mgr.peers[&key(FIRST)].pending_export_apply);
    rib_task.abort();
}

/// The two members of one change, as a shared cohort or as a per-peer walk
/// (distinct export chains).
fn two_members(cohort: bool, import: bool) -> Vec<ResolvedPeerPolicy> {
    let import = import.then(deny_policy_chain);
    let second = if cohort {
        deny_policy_chain()
    } else {
        distinct_deny_policy_chain(2)
    };
    vec![
        policy(FIRST, import.clone(), Some(deny_policy_chain())),
        policy(SECOND, import, Some(second)),
    ]
}

/// How a member fails its step, and all it must have been sent. It refuses the
/// import chain, or does not take a chain in time: that proves its old chains.
/// Or it loses the reply for the export chain, then takes the old one back.
const MEMBER_FAILURES: [&[(&str, Answer)]; 4] = [
    &[("import", Refuse)],
    &[("import", Stall)],
    &[("export", Stall)],
    &[("export", Lose), ("export", Accept)],
];

/// A member that fails its step as one of [`MEMBER_FAILURES`], and whether that
/// is at the import chain.
fn failing_member(
    mgr: &mut PeerManager,
    address: IpAddr,
    failure: &[(&str, Answer)],
) -> (Updates, bool) {
    let import = failure[0].0 == "import";
    let answers: Vec<_> = failure.iter().map(|(_, answer)| *answer).collect();
    let imports = if import { &answers[..] } else { &[] };
    (scripted(mgr, address, imports, &answers), import)
}

/// A later member's failure, of either chain, restores the members already
/// changed. If a member that runs the new chain does not answer for the old
/// one, the daemon must still fence.
#[tokio::test(start_paused = true)]
async fn a_later_members_failure_is_compensated_unless_a_restore_is_lost() {
    for cohort in [true, false] {
        for failure in MEMBER_FAILURES {
            for restore in [Accept, Lose, Stall] {
                let shape = format!("cohort={cohort} {failure:?} restore={restore:?}");
                let (mut mgr, _rib, rib_task) = manager_with_rib();
                let first = scripted(&mut mgr, FIRST, &[], &[Accept, restore]);
                let (second, import) = failing_member(&mut mgr, SECOND, failure);
                let (class, reply) =
                    Box::pin(apply_snapshot(&mut mgr, two_members(cohort, import))).await;
                assert_eq!(*second.lock().unwrap(), failure, "{shape}");
                let exports: Vec<_> = first
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(leg, _)| *leg == "export")
                    .map(|(_, answer)| *answer)
                    .collect();
                assert_eq!(exports, [Accept, restore], "{shape}");
                if restore == Accept {
                    assert_eq!(class, Class::Compensated, "{shape}: {reply}");
                    for peer in [FIRST, SECOND] {
                        assert!(mgr.peers[&key(peer)].policy_settled(None, None), "{shape}");
                    }
                } else {
                    assert_eq!(class, Class::Fences, "{shape}: {reply}");
                    assert!(export_unknown(&mgr, FIRST), "{shape}");
                    assert!(
                        mgr.peers[&key(SECOND)].policy_settled(None, None),
                        "{shape}"
                    );
                }
                rib_task.abort();
            }
        }
    }
}

/// A session can take the import chain and then not the export chain. Each old
/// chain it may no longer run is offered back; only a failed restore may fence.
#[tokio::test(start_paused = true)]
async fn an_accepted_import_is_restored_after_a_failed_export() {
    for (cohort, export) in [(true, Lose), (false, Lose), (true, Stall), (false, Stall)] {
        for restore in [Accept, Lose, Stall] {
            let shape = format!("cohort={cohort} export={export:?} restore={restore:?}");
            let (mut mgr, _rib, rib_task) = manager_with_rib();
            let first = scripted(&mut mgr, FIRST, &[Accept, restore], &[export]);
            let _ = scripted(&mut mgr, SECOND, &[], &[]);
            let (class, reply) =
                Box::pin(apply_snapshot(&mut mgr, two_members(cohort, true))).await;
            let mut expected = vec![("import", Accept), ("export", export), ("import", restore)];
            if export == Lose {
                expected.push(("export", Accept));
            }
            assert_eq!(*first.lock().unwrap(), expected, "{shape}");
            assert!(!export_unknown(&mgr, FIRST), "{shape}");
            let managed = &mgr.peers[&key(FIRST)];
            if restore == Accept {
                assert_eq!(class, Class::Compensated, "{shape}: {reply}");
                assert!(managed.policy_settled(None, None), "{shape}");
            } else {
                assert_eq!(class, Class::Fences, "{shape}: {reply}");
                assert!(managed.import_install_unknown, "{shape}");
            }
            rib_task.abort();
        }
    }
}

/// A transaction rollback finds the candidate chains live. A session that does
/// not take the old ones may keep them live, so the rollback must fence.
#[tokio::test(start_paused = true)]
async fn a_failed_rollback_of_a_live_candidate_still_fences() {
    for cohort in [true, false] {
        for (import, failure) in [(false, Lose), (true, Lose), (false, Stall), (true, Stall)] {
            let shape = format!("cohort={cohort} import={import} {failure:?}");
            let (mut mgr, _rib, rib_task) = manager_with_rib();
            let (imports, exports) = if import {
                ([Accept, failure], [Accept, Accept])
            } else {
                ([Accept, Accept], [Accept, failure])
            };
            let _ = scripted(&mut mgr, FIRST, &imports, &exports);
            let _ = scripted(&mut mgr, SECOND, &[], &[]);
            let (class, reply) =
                Box::pin(apply_snapshot(&mut mgr, two_members(cohort, true))).await;
            assert_eq!(class, Class::Applied, "{shape}: {reply}");
            let (reply, result) = oneshot::channel();
            let _ = Box::pin(mgr.dispatch_command(
                PeerManagerCommand::RestoreResolvedPolicySnapshot {
                    priors: vec![policy(FIRST, None, None), policy(SECOND, None, None)],
                    dynamic_ranges: Vec::new(),
                    reply,
                },
            ))
            .await;
            let result = result.await.unwrap();
            assert_eq!(class_of(&result), Class::Fences, "{shape}: {result:?}");
            rib_task.abort();
        }
    }
}

/// One neighbor edit that changes policy and a limit: once the policy step
/// has taken effect, a refused limit would leave the update half applied, so
/// the manager tells the session not to refuse it. If it fails all the same,
/// the outcome stays unknown.
#[tokio::test]
async fn a_limit_refused_after_the_policy_step_still_fences() {
    for (policy_changes, class) in [(true, Class::Fences), (false, Class::NoEffect)] {
        let (mut mgr, _rib, rib_task) = manager_with_rib();
        let exports: &[Answer] = if policy_changes {
            &[Accept, Refuse]
        } else {
            &[Refuse]
        };
        let updates = scripted(&mut mgr, FIRST, &[], exports);
        let mut config = make_config(FIRST, 65002);
        config.export_policy = policy_changes.then(deny_policy_chain);
        config.max_prefixes = Some(5_000);
        let outcome = mgr.hot_update_peer_owned(config).await;
        assert_eq!(hot_class(&outcome), class, "{outcome:?}");
        let expected: &[_] = if policy_changes {
            &[("export", Accept), ("completing limit", Refuse)]
        } else {
            &[("limit", Refuse)]
        };
        assert_eq!(*updates.lock().unwrap(), expected);
        rib_task.abort();
    }
}

/// A limit step that times out changed nothing itself, but after an accepted
/// policy step the neighbor is half updated, so the edit still fences.
#[tokio::test]
async fn a_limit_timed_out_after_the_policy_step_still_fences() {
    for (policy_changes, class) in [(true, Class::Fences), (false, Class::NoEffect)] {
        let (mut mgr, _rib, rib_task) = manager_with_rib();
        let exports: &[Answer] = if policy_changes {
            &[Accept, Stall]
        } else {
            &[Stall]
        };
        let _ = scripted(&mut mgr, FIRST, &[], exports);
        let mut config = make_config(FIRST, 65002);
        config.export_policy = policy_changes.then(deny_policy_chain);
        config.max_prefixes = Some(5_000);
        let outcome = mgr.hot_update_peer_owned(config).await;
        assert_eq!(hot_class(&outcome), class, "{outcome:?}");
        rib_task.abort();
    }
}

/// The same for a peer-group edit: a later member's refusal puts the earlier
/// members back, unless one that took the edit never answers for that.
#[tokio::test(start_paused = true)]
async fn a_refused_group_member_is_compensated_unless_a_restore_is_lost() {
    // The `edge` members of the test config.
    let second = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    for (limit, refusal) in [
        (false, Refuse),
        (true, Refuse),
        (false, Stall),
        (true, Stall),
    ] {
        for restore in [Accept, Lose, Stall] {
            let shape = format!("limit={limit} {refusal:?} restore={restore:?}");
            let (mgr, _rib, rib_task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
            let mut mgr = mgr;
            for (member, answers) in [(SOURCE, [Accept, restore]), (second, [refusal, Accept])] {
                // The edit moves one chain or one limit, so one list is used.
                let _ = scripted(&mut mgr, member, &answers, &answers);
                let managed = mgr.peers.get_mut(&key(member)).unwrap();
                managed.peer_group = Some("edge".to_string());
            }
            let (class, reply) = group_edit(&mut mgr, limit, keys([SOURCE, second])).await;
            let expected = if restore == Accept {
                Class::Compensated
            } else {
                Class::Fences
            };
            assert_eq!(class, expected, "{shape}: {reply}");
            assert!(
                mgr.peers[&key(second)].policy_settled(None, None),
                "{shape}"
            );
            rib_task.abort();
        }
    }
}

/// A hot update compensates nothing, so an import chain taken before an
/// export update that is never answered fences.
#[tokio::test]
async fn a_hot_update_that_took_only_the_import_chain_still_fences() {
    let (mut mgr, _rib, rib_task) = manager_with_rib();
    let updates = scripted(&mut mgr, FIRST, &[Accept], &[Lose]);
    let mut config = make_config(FIRST, 65002);
    config.import_policy = Some(deny_policy_chain());
    config.export_policy = Some(deny_policy_chain());
    let outcome = mgr.hot_update_peer_owned(config).await;
    assert!(
        matches!(outcome, OwnedHotUpdatePeerOutcome::KnownDivergence(_)),
        "{outcome:?}"
    );
    assert_eq!(
        *updates.lock().unwrap(),
        [("import", Accept), ("export", Lose)]
    );
    assert!(export_unknown(&mgr, FIRST));
    rib_task.abort();
}

/// A cohort and a per-peer walk report a later member's failure, of either
/// chain, with the same code.
#[tokio::test(start_paused = true)]
async fn a_compensated_failure_has_one_code_on_every_path() {
    for cohort in [true, false] {
        for failure in MEMBER_FAILURES {
            let (mut mgr, _rib, rib_task) = manager_with_rib();
            let _ = scripted(&mut mgr, FIRST, &[], &[]);
            let (_, import) = failing_member(&mut mgr, SECOND, failure);
            let code = if failure[0].1 == Lose {
                RuntimeConfigPolicyFailureCode::SessionApplyRejected
            } else {
                RuntimeConfigPolicyFailureCode::PreflightBusy
            };
            let targets = two_members(cohort, import);
            let error = Box::pin(mgr.apply_resolved_policy_snapshot_classified(targets, true))
                .await
                .unwrap_err();
            assert_eq!(
                (error.kind, error.code),
                (PolicySnapshotFailureKind::FullyCompensated, code),
                "cohort={cohort} {failure:?}: {error:?}"
            );
            rib_task.abort();
        }
    }
}

/// A withdrawn export update settles nothing the neighbor owed before it, and
/// an export chain that was unknown before stays unknown.
#[tokio::test(start_paused = true)]
async fn a_withdrawn_export_update_keeps_what_was_owed_before() {
    for import in [None, Some(deny_policy_chain())] {
        for unknown in [false, true] {
            let shape = format!("import={} unknown={unknown}", import.is_some());
            let (mut mgr, _rib, rib_task) = manager_with_rib();
            let _ = scripted(&mut mgr, FIRST, &[], &[Stall]);
            let managed = mgr.peers.get_mut(&key(FIRST)).unwrap();
            managed.pending_refresh = true;
            managed.pending_export_apply = true;
            managed.export_install_unknown = unknown;
            mgr.update_runtime_policies(FIRST, import.clone(), Some(deny_policy_chain()))
                .await
                .expect_err("the session does not take the export chain");
            let managed = &mgr.peers[&key(FIRST)];
            assert!(managed.pending_refresh, "{shape}");
            assert!(managed.pending_export_apply, "{shape}");
            assert_eq!(managed.export_install_unknown, unknown, "{shape}");
            assert_eq!(managed.import_policy, import, "{shape}");
            assert_eq!(managed.export_policy, None, "{shape}");
            rib_task.abort();
        }
    }
}

/// A cohort commits, then the one-peer remainder fails its first step.
#[tokio::test(start_paused = true)]
async fn a_remainder_failure_restores_the_committed_cohort() {
    let third = IpAddr::V4(Ipv4Addr::new(10, 46, 0, 3));
    for failure in MEMBER_FAILURES {
        for restore in [Accept, Lose] {
            let shape = format!("{failure:?} restore={restore:?}");
            let (mut mgr, _rib, rib_task) = manager_with_rib();
            let first = scripted(&mut mgr, FIRST, &[], &[Accept, restore]);
            let second = scripted(&mut mgr, SECOND, &[], &[]);
            let (failing, import) = failing_member(&mut mgr, third, failure);
            let mut targets = two_members(true, false);
            targets.push(policy(
                third,
                import.then(deny_policy_chain),
                Some(distinct_deny_policy_chain(2)),
            ));
            let (class, reply) = Box::pin(apply_snapshot(&mut mgr, targets)).await;
            assert_eq!(*failing.lock().unwrap(), failure, "{shape}");
            assert_eq!(first.lock().unwrap().len(), 2, "{shape}: there and back");
            assert_eq!(second.lock().unwrap().len(), 2, "{shape}: there and back");
            let expected = if restore == Accept {
                Class::Compensated
            } else {
                Class::Fences
            };
            assert_eq!(class, expected, "{shape}: {reply}");
            assert!(mgr.peers[&key(third)].policy_settled(None, None), "{shape}");
            assert_eq!(export_unknown(&mgr, FIRST), restore == Lose, "{shape}");
            // Every restored member is back on its old policies; a lost
            // restore leaves that member unsettled and no other.
            assert!(
                mgr.peers[&key(SECOND)].policy_settled(None, None),
                "{shape}"
            );
            assert_eq!(
                mgr.peers[&key(FIRST)].policy_settled(None, None),
                restore == Accept,
                "{shape}"
            );
            rib_task.abort();
        }
    }
}

/// A refused change keeps every older debt on the peer, for either chain.
#[tokio::test]
async fn a_refusal_keeps_older_debts_for_either_chain() {
    let (mut mgr, _rib, rib_task) = manager_with_rib();
    let _ = scripted(&mut mgr, FIRST, &[Refuse], &[]);
    let managed = mgr.peers.get_mut(&key(FIRST)).unwrap();
    managed.pending_refresh = true;
    managed.pending_export_apply = true;
    let mut config = make_config(FIRST, 65002);
    config.import_policy = Some(deny_policy_chain());
    let outcome = mgr.hot_update_peer_owned(config).await;
    assert!(
        matches!(outcome, OwnedHotUpdatePeerOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    let managed = &mgr.peers[&key(FIRST)];
    assert!(managed.pending_refresh);
    assert!(managed.pending_export_apply);
    rib_task.abort();
}
