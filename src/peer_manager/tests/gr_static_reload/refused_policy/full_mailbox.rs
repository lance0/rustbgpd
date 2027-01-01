//! The RIB mailbox is full when a change reaches a session that holds
//! nothing, or when a later failure has to undo a change the session took.
//! A change is refused before any session is touched; an undo completes
//! once there is room. Every case here frees the mailbox again.

use super::*;

mod prefix_filters;
mod rolled_back_limit;

use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::PeerManagerOperatorQuery;
use crate::peer_manager::generation::ReloadGenerationOutcome;
use rustbgpd_wire::{AsPath, Ipv6Prefix, Origin, PathAttribute};

/// Longer than the 500 ms a change waits for room, or a session has to
/// answer.
const PAST_THE_ANSWER: Duration = Duration::from_millis(600);
/// Longer than the 5 s a shared batch first waits for the RIB, plus that.
const PAST_THE_BATCH_SETUP: Duration = Duration::from_secs(6);
/// The second member of the `edge` group in the test config.
const SIBLING: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));

type PeerUpFamilies = Arc<Mutex<Vec<Vec<(Afi, Safi)>>>>;

/// One real Established session whose manager and session send through a
/// mailbox of their own, in front of the RIB's. The test fills that one and
/// can still ask the RIB what it holds.
struct Front {
    f: Retained,
    source: TcpStream,
    mailbox: mpsc::Sender<RibUpdate>,
    rib: mpsc::Sender<RibUpdate>,
    /// Each export policy the session gave the RIB, oldest first.
    reported: Arc<Mutex<Vec<Option<PolicyChain>>>>,
    /// `sendable_families` of every `PeerUp` the session sent, oldest first.
    peer_up_families: PeerUpFamilies,
    /// How often the session told the RIB that a family can now be sent.
    unlocks: Arc<AtomicUsize>,
    /// While false, nothing leaves `mailbox` for the RIB.
    relaying: tokio::sync::watch::Sender<bool>,
}

/// What is left once the mailbox has drained: the settlement class, and
/// whether each owner holds the new policy.
#[derive(Debug, PartialEq, Eq)]
struct Left {
    class: Class,
    /// The manager knows what the session and the RIB run.
    known: bool,
    manager: (bool, bool),
    session: (bool, bool),
    rib_export: bool,
}

fn undone(class: Class) -> Left {
    Left {
        class,
        known: true,
        manager: (false, false),
        session: (false, false),
        rib_export: false,
    }
}

impl Front {
    async fn new(config: PeerManagerNeighborConfig) -> Self {
        let (mut mgr, rib, task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
        let (mailbox, mut queued) = mpsc::channel(64);
        mgr.rib_tx = mailbox.clone();
        let reported = Arc::new(Mutex::new(Vec::new()));
        let (seen, next) = (Arc::clone(&reported), rib.clone());
        let peer_up_families = Arc::new(Mutex::new(Vec::new()));
        let up_families = Arc::clone(&peer_up_families);
        let unlocks = Arc::new(AtomicUsize::new(0));
        let unlocked = Arc::clone(&unlocks);
        let (relaying, mut relay) = tokio::sync::watch::channel(true);
        tokio::spawn(async move {
            while relay.wait_for(|relaying| *relaying).await.is_ok() {
                let update = tokio::select! {
                    biased;
                    Ok(()) = relay.changed() => continue,
                    update = queued.recv() => update,
                };
                let Some(update) = update else { break };
                if let RibUpdate::PeerUp {
                    sendable_families, ..
                } = &update
                {
                    up_families.lock().unwrap().push(sendable_families.clone());
                }
                if let RibUpdate::PeerUp { export_policy, .. }
                | RibUpdate::SetPeerSessionExportPolicy { export_policy, .. } = &update
                {
                    seen.lock().unwrap().push(export_policy.clone());
                }
                if matches!(update, RibUpdate::PeerFamilySendable { .. }) {
                    unlocked.fetch_add(1, Ordering::SeqCst);
                }
                if next.send(update).await.is_err() {
                    break;
                }
            }
        });
        let (mut f, mut source) = live_source(mgr, &rib, task, config).await;
        f.rib_tx = rib.clone();
        // Nothing the fixture sent is still on its way to the RIB.
        until(|| mailbox.capacity() == mailbox.max_capacity()).await;
        send_bgp_message(&mut source, &peer_update(HELD, None)).await;
        f.observer.await_advertised(network(HELD)).await;
        Self {
            f,
            source,
            mailbox,
            rib,
            reported,
            peer_up_families,
            unlocks,
            relaying,
        }
    }

    fn metrics(&self) -> BgpMetrics {
        self.f.mgr.metrics.clone()
    }

    /// Settle everything queued, then read the policies back. An import
    /// policy does not filter withdrawals, so one proves that the session
    /// and the RIB handled all that came before it.
    async fn left(&mut self, class: Class) -> Left {
        send_bgp_message(&mut self.source, &peer_update(LATER, None)).await;
        send_bgp_message(&mut self.source, &withdraw(MARKER)).await;
        if !self.f.observer.withdrawn.contains(&network(MARKER)) {
            self.f.observer.await_withdrawn(network(MARKER)).await;
        }
        let managed = &self.f.mgr.peers[&key(SOURCE)];
        let changed = |policy: &Option<PolicyChain>| policy.is_some();
        let import_is_new = !self.f.observer.routes.contains(&network(LATER));
        let session_export_is_new =
            changed(self.reported.lock().unwrap().last().expect("registered"));
        let left = Left {
            class,
            known: !managed.export_install_unknown && !managed.import_install_unknown,
            manager: (
                changed(&managed.import_policy),
                changed(&managed.export_policy),
            ),
            session: (import_is_new, session_export_is_new),
            rib_export: rib_export_chain(&self.rib, self.f.source_peer)
                .await
                .is_some(),
        };
        self.f.rib_task.abort();
        left
    }
}

fn withdraw(addr: [u8; 4]) -> Message {
    let entry = rustbgpd_wire::Ipv4NlriEntry {
        path_id: 0,
        prefix: Ipv4Prefix::new(addr.into(), 24),
    };
    Message::Update(UpdateMessage::build(
        &[],
        &[entry],
        &[],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// Wait for `ready` without ever going idle, so paused time stands still.
async fn until(mut ready: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !ready() {
        assert!(started.elapsed() < Duration::from_secs(10), "never ready");
        tokio::task::yield_now().await;
    }
}

/// Run `change` over a mailbox that stays full for `full_for`. Time is
/// paused, so it moves only while every task waits.
async fn over_a_full_mailbox<T>(
    mailbox: &mpsc::Sender<RibUpdate>,
    full_for: Duration,
    change: impl Future<Output = T>,
) -> T {
    let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
    tokio::time::pause();
    let (outcome, ()) = tokio::join!(change, async {
        tokio::time::sleep(full_for).await;
        drop(slots);
    });
    tokio::time::resume();
    outcome
}

fn plain() -> PeerManagerNeighborConfig {
    make_config(SOURCE, SOURCE_ASN)
}

/// A shared batch sends the RIB nothing for this session before its first
/// install, so its setup does not wait out the full mailbox first.
fn without_batch_setup() -> PeerManagerNeighborConfig {
    let mut config = plain();
    config.per_client_best = true;
    config
}

#[tokio::test]
async fn an_export_change_over_a_full_mailbox_has_no_effect() {
    let mut front = Box::pin(Front::new(plain())).await;
    let mailbox = front.mailbox.clone();
    let change = edit(&mut front.f.mgr, Edit::Export);
    let (class, reply) = Box::pin(over_a_full_mailbox(&mailbox, PAST_THE_ANSWER, change)).await;
    assert_eq!(front.left(class).await, undone(Class::NoEffect), "{reply}");
}

async fn a_shared_change_has_no_effect(config: PeerManagerNeighborConfig, full_for: Duration) {
    let mut front = Box::pin(Front::new(config)).await;
    let _ = install_import_recording_peer_at(&mut front.f.mgr, &key(MEMBER), true, 0, None);
    let mailbox = front.mailbox.clone();
    let change = edit(&mut front.f.mgr, Edit::CohortImport);
    let (class, reply) = Box::pin(over_a_full_mailbox(&mailbox, full_for, change)).await;
    assert_eq!(front.left(class).await, undone(Class::NoEffect), "{reply}");
}

#[tokio::test]
async fn a_shared_change_over_a_full_mailbox_has_no_effect() {
    Box::pin(a_shared_change_has_no_effect(
        without_batch_setup(),
        PAST_THE_ANSWER,
    ))
    .await;
}

#[tokio::test]
async fn a_shared_change_with_batch_setup_over_a_full_mailbox_has_no_effect() {
    Box::pin(a_shared_change_has_no_effect(plain(), PAST_THE_BATCH_SETUP)).await;
}

#[tokio::test]
async fn a_neighbor_export_edit_over_a_full_mailbox_has_no_effect() {
    let mut front = Box::pin(Front::new(plain())).await;
    let mut config = plain();
    config.export_policy = Some(deny_policy_chain());
    let mailbox = front.mailbox.clone();
    let change = front.f.mgr.hot_update_peer_owned(config);
    let outcome = Box::pin(over_a_full_mailbox(&mailbox, PAST_THE_ANSWER, change)).await;
    let class = hot_class(&outcome);
    assert_eq!(
        front.left(class).await,
        undone(Class::NoEffect),
        "{outcome:?}"
    );
}

/// A busy mailbox that still moves is no reason to refuse: room that comes
/// within the wait is enough.
#[tokio::test]
async fn a_change_applies_when_room_comes_in_time() {
    let mut front = Box::pin(Front::new(plain())).await;
    let mailbox = front.mailbox.clone();
    let change = edit(&mut front.f.mgr, Edit::Export);
    let briefly = Duration::from_millis(100);
    let (class, reply) = Box::pin(over_a_full_mailbox(&mailbox, briefly, change)).await;
    let applied = Left {
        class: Class::Applied,
        known: true,
        manager: (false, true),
        session: (false, true),
        rib_export: true,
    };
    assert_eq!(front.left(class).await, applied, "{reply}");
}

/// An import or limit change needs nothing from the RIB mailbox, so a full
/// one is no reason to refuse it either.
#[tokio::test]
async fn a_change_that_needs_no_room_applies_over_a_full_mailbox() {
    for change in [
        Edit::NeighborPolicy,
        Edit::NeighborLimit,
        Edit::GroupPolicy,
        Edit::GroupLimit,
    ] {
        let mut config = plain();
        if matches!(change, Edit::GroupPolicy | Edit::GroupLimit) {
            config.peer_group = Some("edge".to_string());
        }
        let mut front = Box::pin(Front::new(config)).await;
        let mailbox = front.mailbox.clone();
        let applying = edit(&mut front.f.mgr, change);
        let (class, reply) =
            Box::pin(over_a_full_mailbox(&mailbox, PAST_THE_ANSWER, applying)).await;
        let import = matches!(change, Edit::NeighborPolicy | Edit::GroupPolicy);
        let applied = Left {
            manager: (import, false),
            session: (import, false),
            ..undone(Class::Applied)
        };
        assert_eq!(front.left(class).await, applied, "{change:?}: {reply}");
    }
}

/// Move the `edge` group's export chain, and nothing else, onto deny-all.
fn export_edit(mgr: &PeerManager) -> rustbgpd_api::peer_types::ConfigEvent {
    let mut event = edge_deny_all_event(mgr);
    let rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup { definition, .. } = &mut event else {
        unreachable!("the helper builds a group edit")
    };
    definition.export_policy_chain = std::mem::take(&mut definition.import_policy_chain);
    event
}

/// Fail an edit that would wait for room as long as the mailbox stays full.
async fn bounded<T>(edit: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(600), edit)
        .await
        .expect("the edit waits for room without a bound")
}

/// Two members or neighbors, one edit: it waits for room once, and before
/// its first session, whether or not room comes.
#[tokio::test(start_paused = true)]
async fn a_group_edit_waits_for_room_once() {
    let (mut mgr, rib, rib_task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let sessions = [SOURCE, SIBLING].map(|member| {
        let updates = scripted(&mut mgr, member, &[], &[]);
        let managed = mgr.peers.get_mut(&key(member)).unwrap();
        managed.peer_group = Some("edge".to_string());
        updates
    });
    let slots = rib.reserve_many(rib.max_capacity()).await.unwrap();
    let members = keys([SOURCE, SIBLING]);
    let event = export_edit(&mgr);
    let edit = mgr.apply_peer_group_change_owned(event, members.clone());
    let refused = Box::pin(bounded(edit)).await;
    assert!(
        matches!(refused, OwnedCatalogMutationOutcome::RejectedNoEffect(_)),
        "{refused:?}"
    );
    assert_eq!(mgr.rib_room_checks, 1);
    assert!(sessions.iter().all(|seen| seen.lock().unwrap().is_empty()));

    drop(slots);
    let event = export_edit(&mgr);
    let applied = Box::pin(mgr.apply_peer_group_change_owned(event, members)).await;
    assert!(
        matches!(applied, OwnedCatalogMutationOutcome::Success),
        "{applied:?}"
    );
    assert_eq!(mgr.rib_room_checks, 2, "once more for the second edit");
    for seen in sessions {
        assert_eq!(*seen.lock().unwrap(), [("export", Accept)]);
    }
    rib_task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_reload_of_several_neighbors_waits_for_room_once() {
    let (mut mgr, rib, rib_task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let sessions = [SOURCE, SIBLING].map(|peer| scripted(&mut mgr, peer, &[], &[]));
    let mut candidate = mgr.current_config.clone();
    for neighbor in candidate.neighbors.all_mut() {
        neighbor.export_policy_chain = vec!["deny-all".to_string()];
    }
    let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    let slots = rib.reserve_many(rib.max_capacity()).await.unwrap();
    let reload = mgr.apply_reload_generation(
        candidate.clone(),
        actions.clone(),
        PreparedDatasetGeneration::default(),
    );
    let refused = Box::pin(bounded(reload)).await;
    assert!(
        matches!(refused, ReloadGenerationOutcome::RejectedNoEffect(_)),
        "{refused:?}"
    );
    assert_eq!(mgr.rib_room_checks, 1);
    assert!(sessions.iter().all(|seen| seen.lock().unwrap().is_empty()));

    drop(slots);
    let applied = Box::pin(mgr.apply_reload_generation(
        candidate,
        actions,
        PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(applied, ReloadGenerationOutcome::Applied(_)),
        "{applied:?}"
    );
    assert_eq!(mgr.rib_room_checks, 2, "once more for the second reload");
    for seen in sessions {
        assert_eq!(*seen.lock().unwrap(), [("export", Accept)]);
    }
    rib_task.abort();
}

/// A catalog edit installs its conditional advertisements ahead of its
/// chains. Room that comes only after the wait finds neither sent.
#[tokio::test]
async fn a_catalog_edit_checks_for_room_before_its_conditional_install() {
    let (mut mgr, rib, rib_task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let seen = scripted(&mut mgr, SOURCE, &[], &[]);
    // The RIB holds a gate the candidate does not attach, so the edit installs.
    mgr.conditional_advertisements
        .attachments
        .insert(SOURCE.into(), vec![Arc::from("backup")]);
    let installed = mgr.conditional_advertisements.clone();
    let saved = mgr.current_config.clone();
    let change = mgr.apply_policy_change_owned(
        rustbgpd_api::peer_types::ConfigEvent::SetNeighborExportChain {
            address: SOURCE,
            policy_names: vec!["deny-all".to_string()],
            interface: None,
            ack: None,
        },
        Some(keys([SOURCE])),
    );
    let outcome = Box::pin(over_a_full_mailbox(&rib, PAST_THE_ANSWER, change)).await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert_eq!(mgr.conditional_advertisements, installed);
    assert_eq!(mgr.current_config, saved);
    assert!(seen.lock().unwrap().is_empty());
    rib_task.abort();
}

/// A reload generation installs its conditional advertisements first too.
#[tokio::test]
async fn a_reload_checks_for_room_before_its_conditional_install() {
    let (mut mgr, rib, rib_task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
    let seen = [SOURCE, SIBLING].map(|peer| scripted(&mut mgr, peer, &[], &[]));
    mgr.conditional_advertisements
        .attachments
        .insert(SOURCE.into(), vec![Arc::from("backup")]);
    let installed = mgr.conditional_advertisements.clone();
    let mut candidate = mgr.current_config.clone();
    for neighbor in candidate.neighbors.all_mut() {
        neighbor.export_policy_chain = vec!["deny-all".to_string()];
    }
    let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    let reload =
        mgr.apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default());
    let outcome = Box::pin(over_a_full_mailbox(&rib, PAST_THE_ANSWER, reload)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert_eq!(mgr.conditional_advertisements, installed);
    assert!(seen.iter().all(|seen| seen.lock().unwrap().is_empty()));
    rib_task.abort();
}

/// An unconfirmed install or an owed RIB command is resent by the next edit
/// even when that edit names the recorded policy, so it needs room too.
#[tokio::test]
async fn an_owed_export_step_needs_room_for_an_unchanged_policy() {
    for unknown in [true, false] {
        let (mut mgr, rib, rib_task) = manager_with_rib();
        let seen = scripted(&mut mgr, FIRST, &[], &[]);
        let managed = mgr.peers.get_mut(&key(FIRST)).unwrap();
        managed.export_install_unknown = unknown;
        managed.pending_export_apply = !unknown;
        let same = vec![policy(FIRST, None, None)];
        let change = apply_snapshot(&mut mgr, same);
        let (class, reply) = Box::pin(over_a_full_mailbox(&rib, PAST_THE_ANSWER, change)).await;
        assert_eq!(class, Class::NoEffect, "unknown={unknown}: {reply}");
        assert!(seen.lock().unwrap().is_empty(), "unknown={unknown}");
        let managed = &mgr.peers[&key(FIRST)];
        assert_eq!(managed.export_install_unknown, unknown);
        assert_eq!(managed.pending_export_apply, !unknown);
        rib_task.abort();
    }
}

/// The honor knobs make no such check: a neighbor whose owed export command
/// finds no room within the fan-out's budget is named in a partial result,
/// and the daemon runs on.
#[tokio::test(start_paused = true)]
async fn an_honor_change_over_a_full_mailbox_is_partial() {
    for blackhole in [false, true] {
        let (mut mgr, rib, rib_task) = manager_with_rib_for(load_test_config(GROUP_RELOAD_TOML));
        for peer in [SOURCE, SIBLING] {
            let _ = scripted(&mut mgr, peer, &[], &[]);
            mgr.peers.get_mut(&key(peer)).unwrap().pending_export_apply = true;
        }
        let slots = rib.reserve_many(rib.max_capacity()).await.unwrap();
        let (reply, result) = oneshot::channel();
        let command = if blackhole {
            PeerManagerCommand::SetHonorBlackhole {
                enabled: true,
                reply,
            }
        } else {
            PeerManagerCommand::SetHonorGracefulShutdown {
                enabled: true,
                reply,
            }
        };
        let started = tokio::time::Instant::now();
        assert!(Box::pin(mgr.dispatch_command(command)).await.is_continue());
        assert!(
            started.elapsed() <= Duration::from_secs(130),
            "one budget for both neighbors: {:?}",
            started.elapsed()
        );
        let partial = result.await.unwrap().unwrap_err();
        assert_eq!(partial.targeted, 2, "{partial}");
        assert_eq!(partial.failed.len(), 2, "{partial}");
        assert_eq!(mgr.rib_room_checks, 0);
        for peer in [SOURCE, SIBLING] {
            assert!(mgr.peers[&key(peer)].pending_export_apply, "still owed");
        }
        drop(slots);
        rib_task.abort();
    }
}

/// A session stopped at one update until the test lets it go on.
struct Gate {
    reached: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

/// A session that takes import changes and stops at its first export or limit
/// update. Once released it refuses the limit, or drops the export update
/// without an answer; after that it accepts everything.
fn fails_when_released(mgr: &mut PeerManager, address: IpAddr) -> Gate {
    let (tx, mut rx) = mpsc::channel(8);
    let (arrived, reached) = oneshot::channel();
    let (release, released) = oneshot::channel::<()>();
    let mut gate = Some((arrived, released));
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match crate::peer_manager::test_support::acknowledge_test_shutdown(command) {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(address, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    if pass(&mut gate).await.is_ok() {
                        let _ = reply.send(Ok(()));
                    }
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(pass(&mut gate).await.map(|()| false));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(mgr, address, PeerHandle::from_parts(tx, task), false);
    Gate { reached, release }
}

async fn pass(
    gate: &mut Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
) -> Result<(), PeerCommandError> {
    let Some((arrived, released)) = gate.take() else {
        return Ok(());
    };
    arrived.send(()).unwrap();
    released.await.unwrap();
    Err(PeerCommandError::PendingRibAdmission)
}

/// What the real session is doing when its change has to be undone.
#[derive(Clone, Copy, Debug)]
enum Busy {
    /// A withdrawal, which passes either import policy, waits for the full
    /// mailbox.
    HoldsRoutes,
    /// It holds nothing, but the mailbox is full.
    Quiet,
}

/// Run `change`, in which the real session takes its new policy before
/// `gate` is reached. Fill the mailbox there, let the gated session answer,
/// and free the mailbox only after a later step has run out of answer time.
/// The real session may itself be the gated one.
async fn with_the_first_session_busy<T>(
    front: (&mpsc::Sender<RibUpdate>, &mut TcpStream, &BgpMetrics),
    gate: Gate,
    busy: Busy,
    change: impl Future<Output = T>,
) -> T {
    let (mailbox, source, metrics) = front;
    tokio::time::pause();
    let (outcome, ()) = tokio::join!(change, async {
        gate.reached.await.unwrap();
        // Never idle from here to the refusal, so no deadline can pass.
        until(|| mailbox.capacity() == mailbox.max_capacity()).await;
        let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
        if matches!(busy, Busy::HoldsRoutes) {
            send_bgp_message(source, &withdraw(HELD)).await;
            until(|| holds_in(metrics, "channel_full") >= 1.0).await;
        }
        gate.release.send(()).unwrap();
        tokio::time::sleep(PAST_THE_ANSWER).await;
        drop(slots);
    });
    tokio::time::resume();
    outcome
}

/// The first client accepts, the second never answers for its export policy:
/// the first must go back.
async fn a_later_failure_is_compensated(busy: Busy, cohort: bool, import: bool) {
    let mut front = Box::pin(Front::new(without_batch_setup())).await;
    let gate = fails_when_released(&mut front.f.mgr, MEMBER);
    let metrics = front.metrics();
    let import = import.then(deny_policy_chain);
    let second = if cohort {
        deny_policy_chain()
    } else {
        distinct_deny_policy_chain(2)
    };
    let targets = vec![
        policy(SOURCE, import.clone(), Some(deny_policy_chain())),
        policy(MEMBER, import, Some(second)),
    ];
    let (class, reply) = Box::pin(with_the_first_session_busy(
        (&front.mailbox, &mut front.source, &metrics),
        gate,
        busy,
        apply_snapshot(&mut front.f.mgr, targets),
    ))
    .await;
    assert_eq!(
        front.left(class).await,
        undone(Class::Compensated),
        "{busy:?} cohort={cohort}: {reply}"
    );
    assert_eq!(front.f.mgr.rib_room_checks, 1, "the undo never waits");
}

#[tokio::test]
async fn a_shared_batch_is_undone_while_its_first_session_holds_routes() {
    Box::pin(a_later_failure_is_compensated(
        Busy::HoldsRoutes,
        true,
        false,
    ))
    .await;
}

#[tokio::test]
async fn a_shared_import_batch_is_undone_while_its_first_session_holds_routes() {
    Box::pin(a_later_failure_is_compensated(
        Busy::HoldsRoutes,
        true,
        true,
    ))
    .await;
}

#[tokio::test]
async fn a_per_peer_walk_is_undone_while_its_first_session_holds_routes() {
    Box::pin(a_later_failure_is_compensated(
        Busy::HoldsRoutes,
        false,
        false,
    ))
    .await;
}

#[tokio::test]
async fn a_shared_batch_is_undone_over_a_full_mailbox() {
    Box::pin(a_later_failure_is_compensated(Busy::Quiet, true, false)).await;
}

#[tokio::test]
async fn a_per_peer_walk_is_undone_over_a_full_mailbox() {
    Box::pin(a_later_failure_is_compensated(Busy::Quiet, false, false)).await;
}

/// Stop the real session's commands at the first one `at` names.
fn stop_at(mgr: &mut PeerManager, at: fn(&PeerCommand) -> bool) -> Gate {
    stop_peer_at(mgr, SOURCE, at)
}

fn stop_peer_at(mgr: &mut PeerManager, address: IpAddr, at: fn(&PeerCommand) -> bool) -> Gate {
    let real = mgr.peers[&key(address)].handle().commands_sender();
    let (relay, mut commands) = mpsc::channel(8);
    let (arrived, reached) = oneshot::channel();
    let (release, released) = oneshot::channel::<()>();
    let relayed = tokio::spawn(async move {
        let mut gate = Some((arrived, released));
        while let Some(command) = commands.recv().await {
            if at(&command)
                && let Some((arrived, released)) = gate.take()
            {
                arrived.send(()).unwrap();
                released.await.unwrap();
            }
            if real.send(command).await.is_err() {
                break;
            }
        }
        Ok(())
    });
    let session = mgr.peers[&key(address)].session_id();
    let _real = mgr.peers.replace_handle(
        &key(address),
        PeerHandle::from_parts(relay, relayed),
        session,
    );
    Gate { reached, release }
}

/// One edit changes both policies of a neighbor. Routes the session has to
/// hold between the two steps must not leave the edit half applied: an
/// export change is taken whatever the session holds.
async fn an_export_applies_when_routes_become_held_after_the_import(group: bool) {
    let mut config = plain();
    config.peer_group = group.then(|| "edge".to_string());
    let mut front = Box::pin(Front::new(config.clone())).await;
    let metrics = front.metrics();
    let gate = stop_at(&mut front.f.mgr, |command| {
        matches!(command, PeerCommand::UpdateExportPolicy { .. })
    });
    let mgr = &mut front.f.mgr;
    let change = async {
        if group {
            let mut event = edge_deny_all_event(mgr);
            if let rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup { definition, .. } =
                &mut event
            {
                definition.export_policy_chain = definition.import_policy_chain.clone();
            }
            let outcome = mgr
                .apply_peer_group_change_owned(event, keys([SOURCE]))
                .await;
            let applied = matches!(outcome, OwnedCatalogMutationOutcome::Success);
            (applied, format!("{outcome:?}"))
        } else {
            config.import_policy = Some(deny_policy_chain());
            config.export_policy = Some(deny_policy_chain());
            let outcome = mgr.hot_update_peer_owned(config).await;
            let applied = matches!(outcome, OwnedHotUpdatePeerOutcome::Success { .. });
            (applied, format!("{outcome:?}"))
        }
    };
    let (applied, outcome) = Box::pin(with_the_first_session_busy(
        (&front.mailbox, &mut front.source, &metrics),
        gate,
        Busy::HoldsRoutes,
        change,
    ))
    .await;
    assert!(applied, "{outcome}");
    let left = Left {
        manager: (true, true),
        session: (true, true),
        rib_export: true,
        ..undone(Class::Applied)
    };
    assert_eq!(front.left(Class::Applied).await, left, "{outcome}");
}

#[tokio::test]
async fn a_neighbor_edit_applies_when_routes_become_held_after_its_import_step() {
    Box::pin(an_export_applies_when_routes_become_held_after_the_import(
        false,
    ))
    .await;
}

#[tokio::test]
async fn a_group_edit_applies_when_routes_become_held_after_its_import_step() {
    Box::pin(an_export_applies_when_routes_become_held_after_the_import(
        true,
    ))
    .await;
}

/// Held routes after the joint import and limit install must not prevent
/// the remaining runtime settings from taking effect.
#[tokio::test]
async fn a_timer_applies_when_routes_become_held_after_the_policy_and_limit() {
    let mut front = Box::pin(Front::new(plain())).await;
    let metrics = front.metrics();
    let gate = stop_at(&mut front.f.mgr, |command| {
        matches!(command, PeerCommand::UpdateRuntimeConfig { .. })
    });
    let mut config = plain();
    config.import_policy = Some(deny_policy_chain());
    config.max_prefixes = Some(5_000);
    config.gr_stale_routes_time += 1;
    let stale_time = config.gr_stale_routes_time;
    let outcome = Box::pin(with_the_first_session_busy(
        (&front.mailbox, &mut front.source, &metrics),
        gate,
        Busy::HoldsRoutes,
        front.f.mgr.hot_update_peer_owned(config),
    ))
    .await;
    let applied = Left {
        manager: (true, false),
        session: (true, false),
        ..undone(Class::Applied)
    };
    let class = hot_class(&outcome);
    assert_eq!(front.left(class).await, applied, "{outcome:?}");
    let managed = &front.f.mgr.peers[&key(SOURCE)];
    assert_eq!(managed.max_prefixes, Some(5_000));
    assert_eq!(managed.transport_config.gr_stale_routes_time, stale_time);
}

/// A reload applies a neighbor's export policy and its limits in separate steps.
/// Routes the session has to hold between the two must not undo the reload once
/// the session took its policy; a limit that is its first step is still refused.
async fn a_generation_limit_when_routes_become_held_before_it(policy: bool) {
    let mut config = plain();
    config.peer_group = Some("edge".to_string());
    let mut front = Box::pin(Front::new(config)).await;
    let metrics = front.metrics();
    let gate = stop_at(&mut front.f.mgr, |command| {
        matches!(command, PeerCommand::UpdateRuntimeConfig { .. })
    });
    let mut candidate = front.f.mgr.current_config.clone();
    for neighbor in candidate.neighbors.all_mut() {
        if neighbor.address == SOURCE.to_string() {
            neighbor.max_prefixes = Some(5_000);
            if policy {
                neighbor.export_policy_chain = vec!["deny-all".to_string()];
            }
        }
    }
    let actions = plan_reload_peer_actions(&front.f.mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(with_the_first_session_busy(
        (&front.mailbox, &mut front.source, &metrics),
        gate,
        Busy::HoldsRoutes,
        front.f.mgr.apply_reload_generation(
            candidate,
            actions,
            PreparedDatasetGeneration::default(),
        ),
    ))
    .await;
    let class = match &outcome {
        ReloadGenerationOutcome::Applied(_) => Class::Applied,
        ReloadGenerationOutcome::RejectedNoEffect(_) => Class::NoEffect,
        ReloadGenerationOutcome::FullyCompensated(_) => Class::Compensated,
        ReloadGenerationOutcome::CompensationAmbiguous(_) => Class::Fences,
    };
    let expected = if policy {
        Left {
            manager: (false, true),
            session: (false, true),
            rib_export: true,
            ..undone(Class::Applied)
        }
    } else {
        undone(Class::Compensated)
    };
    assert_eq!(front.left(class).await, expected, "{outcome:?}");
    assert_eq!(
        front.f.mgr.peers[&key(SOURCE)].max_prefixes,
        policy.then_some(5_000)
    );
    assert_eq!(
        metrics::peer_counter_labeled_value(
            &metrics,
            "bgp_max_prefix_exceeded_total",
            "127.0.0.7",
            "aggregate",
            "accepted",
        ),
        policy.then_some(0.0),
        "only an installed limit should create a series"
    );
}

#[tokio::test]
async fn a_generation_applies_when_routes_become_held_after_its_policy_step() {
    Box::pin(a_generation_limit_when_routes_become_held_before_it(true)).await;
}

#[tokio::test]
async fn a_generation_limit_without_a_policy_step_is_refused_while_routes_are_held() {
    Box::pin(a_generation_limit_when_routes_become_held_before_it(false)).await;
}

/// What a generation changed on the real session before a later step failed.
#[derive(Clone, Copy, Debug)]
enum Step {
    Policy,
    Limit,
}

/// A reload generation whose later limit step is refused puts back what its
/// earlier steps changed.
async fn a_failed_generation_is_undone(busy: Busy, step: Step) {
    let mut config = plain();
    config.peer_group = Some("edge".to_string());
    let mut front = Box::pin(Front::new(config)).await;
    let gate = fails_when_released(&mut front.f.mgr, SIBLING);
    let metrics = front.metrics();
    let mut candidate = front.f.mgr.current_config.clone();
    for neighbor in candidate.neighbors.all_mut() {
        if matches!(step, Step::Policy) && neighbor.address == SOURCE.to_string() {
            neighbor.export_policy_chain = vec!["deny-all".to_string()];
        } else {
            neighbor.max_prefixes = Some(1_000);
        }
    }
    let actions = plan_reload_peer_actions(&front.f.mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(with_the_first_session_busy(
        (&front.mailbox, &mut front.source, &metrics),
        gate,
        busy,
        front.f.mgr.apply_reload_generation(
            candidate,
            actions,
            PreparedDatasetGeneration::default(),
        ),
    ))
    .await;
    let class = match &outcome {
        ReloadGenerationOutcome::Applied(_) => Class::Applied,
        ReloadGenerationOutcome::RejectedNoEffect(_) => Class::NoEffect,
        ReloadGenerationOutcome::FullyCompensated(_) => Class::Compensated,
        ReloadGenerationOutcome::CompensationAmbiguous(_) => Class::Fences,
    };
    assert_eq!(
        front.left(class).await,
        undone(Class::Compensated),
        "{busy:?} {step:?}: {outcome:?}"
    );
    assert_eq!(front.f.mgr.peers[&key(SOURCE)].max_prefixes, None);
}

#[tokio::test]
async fn a_failed_generation_is_undone_while_a_session_holds_routes() {
    Box::pin(a_failed_generation_is_undone(
        Busy::HoldsRoutes,
        Step::Policy,
    ))
    .await;
}

#[tokio::test]
async fn a_failed_generation_is_undone_over_a_full_mailbox() {
    Box::pin(a_failed_generation_is_undone(Busy::Quiet, Step::Policy)).await;
}

#[tokio::test]
async fn a_failed_generation_restores_a_limit_while_a_session_holds_routes() {
    Box::pin(a_failed_generation_is_undone(
        Busy::HoldsRoutes,
        Step::Limit,
    ))
    .await;
}

/// A confirmed-commit abort, timeout or failed publication restores the
/// policies a committed change replaced.
async fn an_aborted_commit_is_undone(busy: Busy, peers: &[IpAddr], import: bool) {
    let mut front = Box::pin(Front::new(without_batch_setup())).await;
    let _ = install_import_recording_peer_at(&mut front.f.mgr, &key(MEMBER), true, 0, None);
    let next = import.then(deny_policy_chain);
    let change = peers
        .iter()
        .map(|&peer| policy(peer, next.clone(), Some(deny_policy_chain())))
        .collect();
    let (class, reply) = apply_snapshot(&mut front.f.mgr, change).await;
    assert_eq!(class, Class::Applied, "{reply}");
    until(|| front.mailbox.capacity() == front.mailbox.max_capacity()).await;

    let slots = front
        .mailbox
        .reserve_many(front.mailbox.max_capacity())
        .await
        .unwrap();
    if matches!(busy, Busy::HoldsRoutes) {
        send_bgp_message(&mut front.source, &withdraw(HELD)).await;
        let metrics = front.metrics();
        until(|| holds_in(&metrics, "channel_full") >= 1.0).await;
    }
    let waits = front.f.mgr.rib_room_checks;
    let (reply, result) = oneshot::channel();
    tokio::time::pause();
    let ((), ()) = tokio::join!(
        async {
            let _ = Box::pin(front.f.mgr.dispatch_command(
                PeerManagerCommand::RestoreResolvedPolicySnapshot {
                    priors: peers.iter().map(|&peer| policy(peer, None, None)).collect(),
                    dynamic_ranges: Vec::new(),
                    reply,
                },
            ))
            .await;
        },
        async {
            tokio::time::sleep(PAST_THE_ANSWER).await;
            drop(slots);
        }
    );
    tokio::time::resume();
    let result = result.await.unwrap();
    assert_eq!(front.f.mgr.rib_room_checks, waits, "a restore never waits");
    assert_eq!(
        front.left(class_of(&result)).await,
        undone(Class::Applied),
        "{busy:?}: {result:?}"
    );
}

#[tokio::test]
async fn an_aborted_commit_is_undone_while_a_session_holds_routes() {
    Box::pin(an_aborted_commit_is_undone(
        Busy::HoldsRoutes,
        &[SOURCE],
        false,
    ))
    .await;
}

#[tokio::test]
async fn an_aborted_import_commit_is_undone_while_a_session_holds_routes() {
    Box::pin(an_aborted_commit_is_undone(
        Busy::HoldsRoutes,
        &[SOURCE],
        true,
    ))
    .await;
}

#[tokio::test]
async fn an_aborted_commit_is_undone_over_a_full_mailbox() {
    Box::pin(an_aborted_commit_is_undone(Busy::Quiet, &[SOURCE], false)).await;
}

#[tokio::test]
async fn an_aborted_shared_commit_is_undone_while_a_session_holds_routes() {
    Box::pin(an_aborted_commit_is_undone(
        Busy::HoldsRoutes,
        &[SOURCE, MEMBER],
        false,
    ))
    .await;
}

/// A neighbor edit that gives an eBGP session over IPv4 its first IPv6 next
/// hop queues the family's resync, which needs mailbox room as well.
#[tokio::test]
async fn an_ipv6_next_hop_edit_waits_out_a_full_mailbox() {
    let mut config = plain();
    config.families.push((Afi::Ipv6, Safi::Unicast));
    let mut front = Box::pin(Front::new(config.clone())).await;
    config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    let (mailbox, next_hop) = (front.mailbox.clone(), config.local_ipv6_nexthop);
    let change = front.f.mgr.hot_update_peer_owned(config);
    let outcome = Box::pin(over_a_full_mailbox(&mailbox, PAST_THE_ANSWER, change)).await;
    let class = hot_class(&outcome);
    assert_eq!(
        front.left(class).await,
        undone(Class::Applied),
        "{outcome:?}"
    );
    let managed = &front.f.mgr.peers[&key(SOURCE)];
    assert_eq!(managed.transport_config.local_ipv6_nexthop, next_hop);
    assert_eq!(front.unlocks.load(Ordering::SeqCst), 1);
}

fn test_v6_prefix() -> Ipv6Prefix {
    Ipv6Prefix::new("2001:db8:feed::".parse().unwrap(), 48)
}

async fn inject_local_v6(rib: &mpsc::Sender<RibUpdate>, prefix: Ipv6Prefix) {
    let route = rustbgpd_rib::Route {
        prefix: Prefix::V6(prefix),
        next_hop: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        attributes: rustbgpd_rib::AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    let (reply, response) = oneshot::channel();
    rib.send(RibUpdate::InjectRoute { route, reply })
        .await
        .unwrap();
    response.await.unwrap().unwrap();
}

/// Extract `(prefix, next_hop)` pairs for IPv6 unicast announcements from a BGP message.
fn extract_v6_announcements(msg: &Message) -> Vec<(Ipv6Prefix, IpAddr)> {
    let Message::Update(update) = msg else {
        return Vec::new();
    };
    let Ok(parsed) = update.parse(true, false, &[]) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for attr in parsed.attributes {
        if let PathAttribute::MpReachNlri(mp) = attr
            && mp.afi == Afi::Ipv6
            && mp.safi == Safi::Unicast
        {
            for entry in mp.announced {
                if let Prefix::V6(v6) = entry.prefix {
                    out.push((v6, mp.next_hop));
                }
            }
        }
    }
    out
}

/// Drain all IPv6 unicast announcements arriving on `stream` until `quiet` elapses
/// with no new BGP messages.
async fn collect_v6_wire(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    quiet: Duration,
) -> Vec<(Ipv6Prefix, IpAddr)> {
    let mut seen = Vec::new();
    while let Ok(msg) = tokio::time::timeout(
        quiet,
        crate::peer_manager::tests::collision::read_bgp_message(stream, buf),
    )
    .await
    {
        seen.extend(extract_v6_announcements(&msg));
    }
    seen
}

/// Wait until at least `want` IPv6 announcements arrive, then keep reading for
/// `quiet` to catch any duplicate re-emission.
async fn await_v6_wire(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    want: usize,
    quiet: Duration,
) -> Vec<(Ipv6Prefix, IpAddr)> {
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while seen.len() < want {
            let msg = crate::peer_manager::tests::collision::read_bgp_message(stream, buf).await;
            seen.extend(extract_v6_announcements(&msg));
        }
    })
    .await
    .expect("expected IPv6 announcement on the wire");
    seen.extend(collect_v6_wire(stream, buf, quiet).await);
    seen
}

fn dual_stack_open() -> OpenMessage {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    open.capabilities.push(Capability::MultiProtocol {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    open
}

/// Real session + real RIB: while the RIB mailbox is full, giving an eBGP
/// neighbor its first `local_ipv6_nexthop` succeeds immediately, emits no IPv6
/// routes while the unlock is held, and exports IPv6 once after RIB admission.
#[tokio::test]
async fn ipv6_unlock_over_full_mailbox_exports_once_only_after_rib_admission() {
    let mut config = plain();
    config.families.push((Afi::Ipv6, Safi::Unicast));
    let mut front = Box::pin(Front::new(config.clone())).await;
    let v6 = test_v6_prefix();
    let nh: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    inject_local_v6(&front.rib, v6).await;

    let mut buf = BytesMut::new();
    assert!(
        collect_v6_wire(&mut front.source, &mut buf, Duration::from_millis(80))
            .await
            .is_empty(),
        "withheld IPv6 family must not export before local_ipv6_nexthop is set"
    );

    // Fill the mailbox and keep it full past the session answer deadline.
    let slots = front
        .mailbox
        .reserve_many(front.mailbox.max_capacity())
        .await
        .unwrap();
    config.local_ipv6_nexthop = Some(nh);
    let outcome = Box::pin(front.f.mgr.hot_update_peer_owned(config)).await;
    assert_eq!(hot_class(&outcome), Class::Applied, "{outcome:?}");
    assert_eq!(
        front.unlocks.load(Ordering::SeqCst),
        0,
        "unlock must remain held while the RIB mailbox is full"
    );
    assert!(
        collect_v6_wire(&mut front.source, &mut buf, Duration::from_millis(80))
            .await
            .is_empty(),
        "IPv6 routes must not start before the RIB receives PeerFamilySendable"
    );

    tokio::time::pause();
    tokio::time::sleep(PAST_THE_ANSWER).await;
    tokio::time::resume();
    drop(slots);

    let announced = await_v6_wire(&mut front.source, &mut buf, 1, Duration::from_millis(120)).await;
    assert_eq!(
        announced,
        vec![(v6, IpAddr::V6(nh))],
        "IPv6 must be exported exactly once with the configured next hop"
    );
    assert_eq!(front.unlocks.load(Ordering::SeqCst), 1);
    assert_eq!(front.left(Class::Applied).await, undone(Class::Applied));
}

/// Real session + real RIB: the edit's unlock takes the mailbox's last free
/// slot, and nothing leaves the mailbox until the edit is done. The edit needs
/// neither more room nor an answer from the RIB, and IPv6 goes out exactly
/// once after the queue drains.
#[tokio::test]
async fn ipv6_unlock_when_queue_fills_right_after_acceptance() {
    let mut config = plain();
    config.families.push((Afi::Ipv6, Safi::Unicast));
    let mut front = Box::pin(Front::new(config.clone())).await;
    let v6 = test_v6_prefix();
    let nh: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    inject_local_v6(&front.rib, v6).await;

    let mut buf = BytesMut::new();
    let _ = collect_v6_wire(&mut front.source, &mut buf, Duration::from_millis(50)).await;

    front.relaying.send_replace(false);
    let slots = front
        .mailbox
        .reserve_many(front.mailbox.max_capacity() - 1)
        .await
        .unwrap();
    config.local_ipv6_nexthop = Some(nh);
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let edit = front.f.mgr.hot_update_peer_owned(config);
    let outcome = Box::pin(bounded(edit)).await;
    let waited = started.elapsed();
    tokio::time::resume();
    assert_eq!(hot_class(&outcome), Class::Applied, "{outcome:?}");
    assert!(
        waited < crate::peer_manager::PEER_POLICY_UPDATE_TIMEOUT,
        "{waited:?}"
    );
    assert_eq!(front.mailbox.capacity(), 0, "the unlock took the last slot");
    assert_eq!(front.unlocks.load(Ordering::SeqCst), 0);

    drop(slots);
    front.relaying.send_replace(true);

    let announced = await_v6_wire(&mut front.source, &mut buf, 1, Duration::from_millis(120)).await;
    assert_eq!(
        announced,
        vec![(v6, IpAddr::V6(nh))],
        "IPv6 must be exported exactly once without a follow-up refresh"
    );
    assert_eq!(front.unlocks.load(Ordering::SeqCst), 1);
    assert_eq!(front.left(Class::Applied).await, undone(Class::Applied));
}

/// Real session + real RIB: undoing `local_ipv6_nexthop` while the RIB mailbox
/// is still full and the first unlock is still held succeeds immediately,
/// exports zero IPv6 routes when the queue drains, and does not block a later
/// re-enable.
#[tokio::test]
async fn ipv6_unlock_can_be_undone_while_mailbox_is_full() {
    let mut config = plain();
    config.families.push((Afi::Ipv6, Safi::Unicast));
    let mut front = Box::pin(Front::new(config.clone())).await;
    let v6 = test_v6_prefix();
    inject_local_v6(&front.rib, v6).await;

    let mut buf = BytesMut::new();
    let _ = collect_v6_wire(&mut front.source, &mut buf, Duration::from_millis(50)).await;

    let slots = front
        .mailbox
        .reserve_many(front.mailbox.max_capacity())
        .await
        .unwrap();

    // Edit 1: set first local_ipv6_nexthop while mailbox is full.
    config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    let first = Box::pin(front.f.mgr.hot_update_peer_owned(config.clone())).await;
    assert_eq!(hot_class(&first), Class::Applied, "{first:?}");
    assert_eq!(front.unlocks.load(Ordering::SeqCst), 0);

    // Edit 2: undo while the mailbox is still full and PeerFamilySendable is held.
    config.local_ipv6_nexthop = None;
    let undo = Box::pin(front.f.mgr.hot_update_peer_owned(config.clone())).await;
    assert_eq!(
        hot_class(&undo),
        Class::Applied,
        "undo while unlock is held must succeed: {undo:?}"
    );
    assert_eq!(
        front.f.mgr.peers[&key(SOURCE)]
            .transport_config
            .local_ipv6_nexthop,
        None
    );

    tokio::time::pause();
    tokio::time::sleep(PAST_THE_ANSWER).await;
    tokio::time::resume();
    drop(slots);

    until(|| front.unlocks.load(Ordering::SeqCst) == 1).await;
    assert!(
        collect_v6_wire(&mut front.source, &mut buf, Duration::from_millis(120))
            .await
            .is_empty(),
        "undone unlock must not leak any IPv6 route onto the wire"
    );

    // Edit 3: setting a new next hop later still exports IPv6 cleanly.
    let nh2: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    config.local_ipv6_nexthop = Some(nh2);
    let reapply = Box::pin(front.f.mgr.hot_update_peer_owned(config)).await;
    assert_eq!(hot_class(&reapply), Class::Applied, "{reapply:?}");
    let announced = await_v6_wire(&mut front.source, &mut buf, 1, Duration::from_millis(120)).await;
    assert_eq!(announced, vec![(v6, IpAddr::V6(nh2))]);
    assert_eq!(front.left(Class::Applied).await, undone(Class::Applied));
}

/// Real session + real RIB: if the session resets while `PeerFamilySendable` is
/// still held in the session's backlog, the held unlock drains ahead of the
/// session end, and the reconnected `PeerUp` carries IPv6 in `sendable_families`
/// and exports the table with the new next hop.
#[tokio::test]
async fn ipv6_unlock_held_during_session_reset_carries_family_on_next_peer_up() {
    let mut config = plain();
    config.families.push((Afi::Ipv6, Safi::Unicast));
    let mut front = Box::pin(Front::new(config.clone())).await;
    let v6 = test_v6_prefix();
    let nh: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    inject_local_v6(&front.rib, v6).await;

    assert!(
        !front.peer_up_families.lock().unwrap()[0].contains(&(Afi::Ipv6, Safi::Unicast)),
        "initial PeerUp withheld IPv6 unicast"
    );

    let slots = front
        .mailbox
        .reserve_many(front.mailbox.max_capacity())
        .await
        .unwrap();
    config.local_ipv6_nexthop = Some(nh);
    let outcome = Box::pin(front.f.mgr.hot_update_peer_owned(config)).await;
    assert_eq!(hot_class(&outcome), Class::Applied, "{outcome:?}");
    assert_eq!(front.unlocks.load(Ordering::SeqCst), 0);

    // Administratively reset the session while the unlock is still held in rib_backlog.
    let old_session = front.f.mgr.peers[&key(SOURCE)].session_id();
    front.f.mgr.reset_peer(key(SOURCE), None).await.unwrap();
    drop(front.source);
    await_back_to_idle(&mut front.f.mgr, old_session).await;
    assert_eq!(
        front.unlocks.load(Ordering::SeqCst),
        0,
        "unlock is still held in rib_backlog when the session reaches Idle"
    );

    // Release the mailbox so [PeerFamilySendable, PeerDown] drain in order,
    // then reconnect and verify the next PeerUp carries IPv6 in sendable_families.
    drop(slots);
    let (mut reconnected, _new_session) =
        establish_source_with(&mut front.f.mgr, dual_stack_open()).await;

    until(|| front.peer_up_families.lock().unwrap().len() >= 2).await;
    assert!(
        front.peer_up_families.lock().unwrap()[1].contains(&(Afi::Ipv6, Safi::Unicast)),
        "next PeerUp after reset must carry IPv6 unicast in sendable_families"
    );

    // Send EoR on the reconnected session so initial selection/export releases.
    send_bgp_message(
        &mut reconnected,
        &Message::Update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        )),
    )
    .await;
    let mut buf = BytesMut::new();
    let announced = await_v6_wire(&mut reconnected, &mut buf, 1, Duration::from_millis(120)).await;
    assert_eq!(
        announced,
        vec![(v6, IpAddr::V6(nh))],
        "reconnected session must export IPv6 with the configured next hop"
    );
    front.f.rib_task.abort();
}

/// Real session + real RIB: changing `local_ipv6_nexthop` to a second address
/// while the first unlock is still held in `rib_backlog` succeeds immediately
/// and exports IPv6 with the second next hop, never the superseded first one.
#[tokio::test]
async fn ipv6_unlock_then_address_change_while_held_sends_new_next_hop() {
    let mut config = plain();
    config.families.push((Afi::Ipv6, Safi::Unicast));
    let mut front = Box::pin(Front::new(config.clone())).await;
    let v6 = test_v6_prefix();
    let nh1: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let nh2: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    inject_local_v6(&front.rib, v6).await;

    let mut buf = BytesMut::new();
    let _ = collect_v6_wire(&mut front.source, &mut buf, Duration::from_millis(50)).await;

    let slots = front
        .mailbox
        .reserve_many(front.mailbox.max_capacity())
        .await
        .unwrap();

    config.local_ipv6_nexthop = Some(nh1);
    let first = Box::pin(front.f.mgr.hot_update_peer_owned(config.clone())).await;
    assert_eq!(hot_class(&first), Class::Applied, "{first:?}");

    config.local_ipv6_nexthop = Some(nh2);
    let second = Box::pin(front.f.mgr.hot_update_peer_owned(config)).await;
    assert_eq!(hot_class(&second), Class::Applied, "{second:?}");
    assert_eq!(front.unlocks.load(Ordering::SeqCst), 0);

    drop(slots);

    let announced = await_v6_wire(&mut front.source, &mut buf, 1, Duration::from_millis(120)).await;
    assert!(
        !announced.is_empty()
            && announced
                .iter()
                .all(|&(p, nh)| p == v6 && nh == IpAddr::V6(nh2)),
        "expected only {nh2}, never superseded {nh1}: {announced:?}"
    );
    assert_eq!(front.left(Class::Applied).await, undone(Class::Applied));
}

/// An Established session of group `edge` that withheld IPv6 and unlocks it
/// when the edit brings a next hop. Returns whether each update was refusable.
fn unlocking(mgr: &mut PeerManager, address: IpAddr) -> Arc<Mutex<Vec<bool>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (updates, rib_tx) = (Arc::clone(&seen), mgr.rib_tx.clone());
    let (commands, mut command_rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            if let PeerCommand::UpdateRuntimeConfig {
                refusable, reply, ..
            } = command
            {
                updates.lock().unwrap().push(refusable);
                let unlock = RibUpdate::PeerFamilySendable {
                    peer: PeerId::from_addr(address),
                    session_id: 0,
                    family: (Afi::Ipv6, Safi::Unicast),
                    add_path_send_limit: None,
                };
                rib_tx.send(unlock).await.unwrap();
                let _ = reply.send(Ok(true));
            }
        }
        Ok(())
    });
    insert_test_managed_peer(mgr, address, PeerHandle::from_parts(commands, task), false);
    mgr.peers.get_mut(&key(address)).unwrap().peer_group = Some("edge".to_string());
    seen
}

/// `edge` gets its first IPv6 next hop: the manager, its RIB queue, the edit,
/// and the members in the order the edit reaches them.
fn group_unlock_edit() -> (
    PeerManager,
    mpsc::Receiver<RibUpdate>,
    rustbgpd_api::peer_types::ConfigEvent,
    [IpAddr; 3],
) {
    let third = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 11));
    let config = load_test_config(&format!(
        "{GROUP_RELOAD_TOML}\n[[neighbors]]\naddress = \"{third}\"\nremote_asn = 65002\npeer_group = \"edge\"\n"
    ));
    let (mut mgr, _, rib_task) = manager_with_rib_for(config);
    rib_task.abort();
    let (rib_tx, rib_rx) = mpsc::channel(64);
    mgr.rib_tx = rib_tx;
    let mut event = edge_deny_all_event(&mgr);
    let rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup { definition, .. } = &mut event else {
        unreachable!("the helper builds a group edit")
    };
    definition.import_policy_chain.clear();
    definition.local_ipv6_nexthop = Some("2001:db8::1".to_string());
    (mgr, rib_rx, event, [SOURCE, SIBLING, third])
}

/// Each member's whole IPv6 table is one RIB turn. The edit queues them one at
/// a time, so another session's message waits behind at most one, whether the
/// RIB answers the pacing query or drops it.
#[tokio::test(start_paused = true)]
async fn another_session_gets_in_between_two_members_ipv6_tables() {
    let (mut mgr, mut rib_rx, event, members) = group_unlock_edit();
    let seen = members.map(|member| unlocking(&mut mgr, member));
    let other = mgr.rib_tx.clone();
    let order = async {
        let mut order = Vec::new();
        while order.len() < 6 {
            match rib_rx.recv().await.unwrap() {
                RibUpdate::PeerFamilySendable { .. } => {
                    // While the RIB sends this table, the edit goes as far as
                    // it can, and then another session sends a message.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    order.push("table");
                    other
                        .send(RibUpdate::BeginClose {
                            reply: tokio::sync::oneshot::channel().0,
                        })
                        .await
                        .unwrap();
                }
                RibUpdate::BeginClose { .. } => order.push("other session"),
                RibUpdate::QueryInstalledExportChain { reply, .. } if order.len() == 1 => {
                    let _ = reply.send(None);
                }
                _ => {}
            }
        }
        order
    };
    let edit = mgr.apply_peer_group_change_owned(event, keys(members));
    let (outcome, order) = tokio::join!(Box::pin(bounded(edit)), order);
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    assert_eq!(order, ["table", "other session"].repeat(3));
    let refusable = seen.map(|updates| updates.lock().unwrap().clone());
    assert_eq!(
        refusable,
        [[true], [false], [false]],
        "routes held since the wait began do not fail the edit"
    );
}

/// A stuck RIB holds the whole edit for one shared limit, not one per member,
/// and the edit still applies. Operator reads answered meanwhile count too,
/// even when there is always another slow one waiting.
#[tokio::test(start_paused = true)]
async fn a_stuck_rib_delays_a_group_ipv6_edit_once() {
    for slow_reads in [false, true] {
        let (mut mgr, _rib_rx, event, members) = group_unlock_edit();
        let _seen = members.map(|member| unlocking(&mut mgr, member));
        let silent = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 13));
        let (commands, _unread) = mpsc::channel(1024);
        let handle = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
        insert_test_managed_peer(&mut mgr, silent, handle, false);
        let (operator, reads) = mpsc::channel(1);
        mgr = mgr.with_operator_queries(reads);
        let answered = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&answered);
        let readers = tokio::spawn(async move {
            if !slow_reads {
                return;
            }
            loop {
                let (reply, row) = oneshot::channel();
                let peer = key(silent);
                let read = PeerManagerOperatorQuery::GetPeerState { peer, reply };
                if operator.send(read.into()).await.is_err() || row.await.is_err() {
                    break;
                }
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let started = tokio::time::Instant::now();
        let edit = mgr.apply_peer_group_change_owned(event, keys(members));
        let outcome = Box::pin(bounded(edit)).await;
        let waited = started.elapsed();
        readers.abort();
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{outcome:?}"
        );
        assert_eq!(answered.load(Ordering::SeqCst) > 10, slow_reads);
        // One read can be under way when the limit comes.
        let limit = crate::peer_manager::RIB_BATCH_REPLY_TIMEOUT;
        assert!(
            waited >= limit && waited < limit + Duration::from_secs(3),
            "slow reads {slow_reads}: {waited:?}"
        );
        for member in members {
            let held = mgr.peers[&key(member)].transport_config.local_ipv6_nexthop;
            assert_eq!(held, Some("2001:db8::1".parse().unwrap()));
        }
    }
}

/// Longer than `RIB_REPLY_TIMEOUT` (5 s) so a conditional-advertisement undo
/// waiting on mailbox admission expires with `NotDispatched`.
const PAST_CONDITIONAL_UNDO: Duration = Duration::from_secs(6);

const CONDITIONAL_BASE_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[policy.definitions.deny-all]
default_action = "deny"

[policy.definitions.backup-routes]
default_action = "permit"

[policy.conditional_advertisements.prior-gate]
advertise_policy = "backup-routes"
advertise_if = "absent"
condition_prefixes = ["198.51.100.0/24"]

[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"
conditional_advertisements = ["prior-gate"]

[[neighbors]]
address = "127.0.0.9"
remote_asn = 65002
peer_group = "edge"
import_policy_chain = ["backup-routes"]
"#;

const CONDITIONAL_CANDIDATE_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.edge]
hold_time = 90

[policy.definitions.deny-all]
default_action = "deny"

[policy.definitions.backup-routes]
default_action = "permit"

[policy.conditional_advertisements.candidate-gate]
advertise_policy = "deny-all"
advertise_if = "absent"
condition_prefixes = ["198.51.100.0/24"]

[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"
conditional_advertisements = ["candidate-gate"]

[[neighbors]]
address = "127.0.0.9"
remote_asn = 65002
peer_group = "edge"
import_policy_chain = ["deny-all"]
"#;

async fn rib_conditional_names(rib: &mpsc::Sender<RibUpdate>) -> Vec<String> {
    let (reply, rx) = oneshot::channel();
    rib.send(RibUpdate::QueryConditionalAdvertisements { reply })
        .await
        .unwrap();
    rx.await
        .unwrap()
        .into_iter()
        .map(|status| status.name.to_string())
        .collect()
}

struct ConditionalFront {
    mgr: PeerManager,
    mailbox: mpsc::Sender<RibUpdate>,
    rib: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    relay_task: tokio::task::JoinHandle<()>,
    gate: Gate,
    restores_forwarded: Arc<std::sync::atomic::AtomicUsize>,
}

/// Real `RibManager` behind a `mailbox` we can fill, with `prior-gate`
/// installed on `SOURCE` and a gated `SIBLING` peer.
async fn conditional_front(drop_restore_reply: bool) -> ConditionalFront {
    let config = load_test_config(CONDITIONAL_BASE_TOML);
    let (mut mgr, rib, rib_task) = manager_with_rib_for(config);
    let (mailbox, mut queued) = mpsc::channel(64);
    mgr.rib_tx = mailbox.clone();
    let next = rib.clone();
    let restores_forwarded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let forwarded = Arc::clone(&restores_forwarded);
    let relay_task = tokio::spawn(async move {
        while let Some(update) = queued.recv().await {
            if matches!(update, RibUpdate::RestoreConditionalAdvertisements { .. }) {
                if drop_restore_reply {
                    // Drop the update (and its reply channel) after admission so
                    // the caller sees `Unacknowledged`, not `NotDispatched`.
                    continue;
                }
                forwarded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            if next.send(update).await.is_err() {
                break;
            }
        }
    });
    // Install the initial `prior-gate` into the real RIB manager.
    mgr.conditional_advertisements = rustbgpd_rib::ConditionalAdvertisementSet::default();
    let prior_set = mgr.conditional_set(&mgr.current_config).unwrap();
    let _ = mgr
        .install_conditional_advertisements(
            prior_set,
            &[],
            crate::peer_manager::conditional::ConditionalReplyWait::Owned,
        )
        .await
        .unwrap();
    assert_eq!(rib_conditional_names(&rib).await, ["prior-gate"]);
    let _source = scripted(&mut mgr, SOURCE, &[], &[]);
    // Refuse cleanly with `PendingRibAdmission` (no session or RIB rollback in
    // step 1) so the entire full-mailbox wait runs inside
    // `restore_conditional_advertisements`.
    let gate = refuses_conditional_sibling(&mut mgr, SIBLING);
    until(|| mailbox.capacity() == mailbox.max_capacity()).await;
    ConditionalFront {
        mgr,
        mailbox,
        rib,
        rib_task,
        relay_task,
        gate,
        restores_forwarded,
    }
}

fn refuses_conditional_sibling(mgr: &mut PeerManager, address: IpAddr) -> Gate {
    let (tx, mut rx) = mpsc::channel(8);
    let (arrived, reached) = oneshot::channel();
    let (release, released) = oneshot::channel::<()>();
    let mut gate = Some((arrived, released));
    let task = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            match crate::peer_manager::test_support::acknowledge_test_shutdown(command) {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(address, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    let result = pass(&mut gate)
                        .await
                        .map_err(|_| PeerCommandError::RouteRefreshUnsupported);
                    let _ = reply.send(result);
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(pass(&mut gate).await.map(|()| false));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(mgr, address, PeerHandle::from_parts(tx, task), false);
    Gate { reached, release }
}

/// Run `change` with a free mailbox at entry (so `require_rib_room_for` and
/// step-0 conditional install succeed), then fill the mailbox when `gate` is
/// reached and hold it full for `PAST_CONDITIONAL_UNDO` (> 5 s) while the
/// undo runs.
async fn fill_mailbox_during_undo<T>(
    mailbox: &mpsc::Sender<RibUpdate>,
    gate: Gate,
    change: impl Future<Output = T>,
) -> T {
    tokio::time::pause();
    let (outcome, ()) = tokio::join!(change, async {
        gate.reached.await.unwrap();
        until(|| mailbox.capacity() == mailbox.max_capacity()).await;
        let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
        gate.release.send(()).unwrap();
        tokio::time::sleep(PAST_CONDITIONAL_UNDO).await;
        drop(slots);
    });
    tokio::time::resume();
    outcome
}

/// Reload step 1 failure: step 0 installs `candidate-gate` in the real RIB,
/// the mailbox stays full > 5 s during the undo, then drains. The undo waits
/// for room without fencing, settles `FullyCompensated`, restores `prior-gate`
/// in both the RIB and `PeerManager`, and leaves `conditional_install_uncertain`
/// equal to what it was before the edit.
#[tokio::test]
async fn reload_step1_conditional_undo_over_full_mailbox_waits_and_compensates() {
    for initial_uncertain in [false, true] {
        let mut front = conditional_front(false).await;
        front.mgr.conditional_install_uncertain = initial_uncertain;
        let candidate = load_test_config(CONDITIONAL_CANDIDATE_TOML);
        let actions = plan_reload_peer_actions(&front.mgr.current_config, &candidate).unwrap();
        let saved_config = front.mgr.current_config.clone();

        let outcome = Box::pin(fill_mailbox_during_undo(
            &front.mailbox,
            front.gate,
            front.mgr.apply_reload_generation(
                candidate,
                actions,
                PreparedDatasetGeneration::default(),
            ),
        ))
        .await;

        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "expected FullyCompensated (uncertain={initial_uncertain}), got {outcome:?}"
        );
        until(|| front.mailbox.capacity() == front.mailbox.max_capacity()).await;
        assert_eq!(rib_conditional_names(&front.rib).await, ["prior-gate"]);
        assert_eq!(
            front
                .mgr
                .conditional_advertisements
                .definitions
                .iter()
                .map(|d| d.name.as_ref())
                .collect::<Vec<_>>(),
            ["prior-gate"]
        );
        assert_eq!(front.mgr.current_config, saved_config);
        assert_eq!(front.mgr.conditional_install_uncertain, initial_uncertain);
        assert_eq!(
            front
                .restores_forwarded
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        front.relay_task.abort();
        front.rib_task.abort();
    }
}

/// Reload later-step unwind (`unwind_reload_generation`): step 0 installs
/// `candidate-gate`, step 1 is a no-op, step 3 fails while the RIB mailbox
/// stays full > 5 s, then drains. The undo completes as `FullyCompensated`
/// with `prior-gate` active again in both the real RIB and `PeerManager`.
#[tokio::test]
async fn reload_unwind_conditional_undo_over_full_mailbox_waits_and_compensates() {
    let mut front = conditional_front(false).await;
    let mut candidate = load_test_config(CONDITIONAL_CANDIDATE_TOML);
    for neighbor in candidate.neighbors.all_mut() {
        neighbor.import_policy_chain.clear();
        neighbor.max_prefixes = Some(1_000);
    }
    let actions = plan_reload_peer_actions(&front.mgr.current_config, &candidate).unwrap();
    let saved_config = front.mgr.current_config.clone();

    let outcome = Box::pin(fill_mailbox_during_undo(
        &front.mailbox,
        front.gate,
        front
            .mgr
            .apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default()),
    ))
    .await;

    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "expected FullyCompensated on unwind conditional undo, got {outcome:?}"
    );
    until(|| front.mailbox.capacity() == front.mailbox.max_capacity()).await;
    assert_eq!(rib_conditional_names(&front.rib).await, ["prior-gate"]);
    assert_eq!(
        front
            .mgr
            .conditional_advertisements
            .definitions
            .iter()
            .map(|d| d.name.as_ref())
            .collect::<Vec<_>>(),
        ["prior-gate"]
    );
    assert_eq!(front.mgr.current_config, saved_config);
    assert!(!front.mgr.conditional_install_uncertain);
    assert_eq!(
        front
            .restores_forwarded
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    front.relay_task.abort();
    front.rib_task.abort();
}

/// Policy catalog edit (`apply_policy_snapshot_with_conditional_install`):
/// editing `backup-routes` installs the candidate conditional set, `SIBLING`
/// refuses while the RIB mailbox stays full > 5 s, then the mailbox drains.
/// The undo waits for room, settles `FullyCompensated`, and restores `permit`
/// in both the RIB and `PeerManager`.
#[tokio::test]
async fn catalog_edit_conditional_undo_over_full_mailbox_waits_and_compensates() {
    let mut front = conditional_front(false).await;
    let saved_config = front.mgr.current_config.clone();
    let edit_event = rustbgpd_api::peer_types::ConfigEvent::SetPolicy {
        name: "backup-routes".to_string(),
        definition: rustbgpd_api::peer_types::NamedPolicyDefinition {
            default_action: "deny".to_string(),
            statements: Vec::new(),
        },
        ack: None,
    };

    let outcome = Box::pin(fill_mailbox_during_undo(
        &front.mailbox,
        front.gate,
        front
            .mgr
            .apply_policy_change_owned(edit_event, Some(keys([SOURCE, SIBLING]))),
    ))
    .await;

    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::FullyCompensated(_)),
        "expected FullyCompensated on catalog conditional undo, got {outcome:?}"
    );
    until(|| front.mailbox.capacity() == front.mailbox.max_capacity()).await;
    assert_eq!(rib_conditional_names(&front.rib).await, ["prior-gate"]);
    assert_eq!(
        front
            .restores_forwarded
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        front.mgr.conditional_advertisements.definitions[0]
            .advertise_policy
            .policies[0]
            .policy
            .default_action,
        rustbgpd_policy::PolicyAction::Permit
    );
    assert_eq!(
        front.mgr.current_config.policy.definitions["backup-routes"].default_action,
        "permit"
    );
    assert_eq!(front.mgr.current_config, saved_config);
    assert!(!front.mgr.conditional_install_uncertain);
    front.relay_task.abort();
    front.rib_task.abort();
}

/// Contrast: when the restore IS dispatched into the mailbox but its reply is
/// lost (RIB dropped the acknowledgement), the outcome is genuinely
/// `Unacknowledged`, `conditional_install_uncertain` becomes `true`, and
/// fencing is required.
#[tokio::test]
async fn conditional_undo_lost_reply_marks_uncertain_and_fences() {
    let mut front = conditional_front(true).await;
    let candidate = load_test_config(CONDITIONAL_CANDIDATE_TOML);
    let actions = plan_reload_peer_actions(&front.mgr.current_config, &candidate).unwrap();

    let outcome = tokio::join!(
        front
            .mgr
            .apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default()),
        async {
            front.gate.reached.await.unwrap();
            front.gate.release.send(()).unwrap();
        }
    )
    .0;

    let ReloadGenerationOutcome::CompensationAmbiguous(message) = &outcome else {
        panic!("expected CompensationAmbiguous on dropped restore reply, got {outcome:?}");
    };
    assert!(
        message.contains("dropped conditional-advertisement acknowledgement"),
        "expected Unacknowledged error, got: {message}"
    );
    assert!(front.mgr.conditional_install_uncertain);
    until(|| front.mailbox.capacity() == front.mailbox.max_capacity()).await;
    front.relay_task.abort();
    front.rib_task.abort();
}

/// While a conditional-advertisement undo waits for room in a full RIB
/// mailbox, both health checks (readiness ping) and neighbor queries
/// (`ListPeers`) still get an answer.
#[tokio::test]
async fn conditional_undo_serves_health_and_neighbor_queries_while_waiting_for_queue_room() {
    let mut front = conditional_front(false).await;
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    front.mgr = front
        .mgr
        .with_readiness_queries(readiness_rx)
        .with_operator_queries(operator_rx);

    let candidate = load_test_config(CONDITIONAL_CANDIDATE_TOML);
    let actions = plan_reload_peer_actions(&front.mgr.current_config, &candidate).unwrap();

    tokio::time::pause();
    let (outcome, ()) = tokio::join!(
        front
            .mgr
            .apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default()),
        async {
            front.gate.reached.await.unwrap();
            until(|| front.mailbox.capacity() == front.mailbox.max_capacity()).await;
            let slots = front
                .mailbox
                .reserve_many(front.mailbox.max_capacity())
                .await
                .unwrap();
            front.gate.release.send(()).unwrap();

            // Wait past the old 5 s limit so the undo is definitely parked on
            // the full mailbox send.
            tokio::time::sleep(PAST_CONDITIONAL_UNDO).await;

            // Health check (readiness ping) answers while the undo waits.
            let (ping_tx, ping_rx) = oneshot::channel();
            readiness_tx
                .send(PeerManagerReadinessQuery::Ping { reply: ping_tx })
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(1), ping_rx)
                .await
                .expect("readiness ping must answer while conditional undo waits")
                .unwrap();

            // Neighbor query (`ListPeers`) answers while the undo waits.
            let (list_tx, list_rx) = oneshot::channel();
            operator_tx
                .send(PeerManagerOperatorQuery::ListPeers { reply: list_tx }.into())
                .await
                .unwrap();
            let peers = tokio::time::timeout(Duration::from_secs(1), list_rx)
                .await
                .expect("ListPeers must answer while conditional undo waits")
                .unwrap();
            assert_eq!(peers.len(), 2);

            drop(slots);
        }
    );
    tokio::time::resume();

    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "expected FullyCompensated after draining mailbox, got {outcome:?}"
    );
    assert_eq!(rib_conditional_names(&front.rib).await, ["prior-gate"]);
    front.relay_task.abort();
    front.rib_task.abort();
}

/// If the RIB exits while the conditional-advertisement undo is waiting for
/// queue room, the closed channel returns an error at once (fencing exit 70)
/// instead of waiting forever.
#[tokio::test]
async fn conditional_undo_fails_immediately_when_rib_exits_during_full_queue_wait() {
    let mut front = conditional_front(false).await;
    let candidate = load_test_config(CONDITIONAL_CANDIDATE_TOML);
    let actions = plan_reload_peer_actions(&front.mgr.current_config, &candidate).unwrap();

    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let relay_task = front.relay_task;
    let rib_task = front.rib_task;
    let (outcome, ()) = tokio::join!(
        front
            .mgr
            .apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default()),
        async {
            front.gate.reached.await.unwrap();
            until(|| front.mailbox.capacity() == front.mailbox.max_capacity()).await;
            let slots = front
                .mailbox
                .reserve_many(front.mailbox.max_capacity())
                .await
                .unwrap();
            front.gate.release.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            // Simulate RIB exit while the undo is waiting for mailbox room.
            relay_task.abort();
            rib_task.abort();
            let _ = relay_task.await;
            drop(slots);
        }
    );
    let elapsed = started.elapsed();
    tokio::time::resume();

    let ReloadGenerationOutcome::CompensationAmbiguous(message) = &outcome else {
        panic!("expected CompensationAmbiguous when RIB exits during undo wait, got {outcome:?}");
    };
    assert!(
        message.contains("RIB unavailable"),
        "expected closed-RIB error, got: {message}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "closed RIB must fail immediately, not wait for a timeout (elapsed={elapsed:?})"
    );
}
