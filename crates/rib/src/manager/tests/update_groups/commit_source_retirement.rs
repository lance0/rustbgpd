//! A clean export-policy commit retires the emptied source table in pages
//! after the fence, not inside its terminal commit poll.

use super::*;
use crate::manager::slice_timing::group_work;

pub(super) const RS_ASN: u32 = 64_512;
/// `0:65001`, "do not announce to AS 65001": a suppression form the control
/// index records. It names no member (they are AS 65000).
const SUPPRESS: u32 = 0xFDE9;
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);

/// Changes only `fixture_prefix(0)` and strips the suppression form from
/// every staged row. Other rows are unchanged between two of these chains,
/// so a tagged source route there leaves the rs-control cohort clean, and
/// changing only its tag is a tag-only (source-control) transition.
pub(super) fn one_prefix_chain(community: u32) -> PolicyChain {
    let mut first = deny_statement(fixture_prefix(0));
    first.action = PolicyAction::Permit;
    first.modifications.communities_add.push(community);
    first.modifications.communities_remove.push(SUPPRESS);
    let mut rest = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    rest.prefix = None;
    rest.action = PolicyAction::Permit;
    rest.modifications.communities_remove.push(SUPPRESS);
    PolicyChain::new(vec![Policy {
        entries: vec![first, rest],
        default_action: PolicyAction::Permit,
    }])
}

pub(super) fn source_route(index: u8, local_pref: u32, tagged: bool) -> Route {
    let mut route =
        crate::test_support::make_route_with_lp(fixture_prefix(index), SOURCE, local_pref);
    if tagged {
        let mut attributes: Vec<PathAttribute> = route.attributes.iter().cloned().collect();
        attributes.push(PathAttribute::Communities(vec![SUPPRESS]));
        route.attributes = AttrSet::new(attributes);
    }
    route
}

/// `members` rs-control members on `rows` routes, of which 1 and 2 carry the
/// suppression form.
pub(super) fn rs_fixture(
    members: usize,
    rows: u8,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (mut manager, peers, mut receivers) = direct_clean_transition_fixture(
        &one_prefix_chain(0xFDE8_2101),
        members,
        usize::from(rows),
        None,
        Some(RS_ASN),
    );
    churn_fixture_source(
        &mut manager,
        (0..rows)
            .map(|index| source_route(index, 100, matches!(index, 1 | 2)))
            .collect(),
        vec![],
    );
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    (manager, peers, receivers)
}

fn work_since(before: &BTreeMap<&'static str, usize>, stage: &str) -> usize {
    group_work().get(stage).copied().unwrap_or(0) - before.get(stage).copied().unwrap_or(0)
}

/// Accept the cohort, then run its parked polls to the commit. Returns the
/// physical work the fenced polls did, by stage.
pub(super) fn commit_fenced(
    manager: &mut RibManager,
    peers: &[PeerId],
    policy: &PolicyChain,
) -> BTreeMap<&'static str, usize> {
    let mut response = start_clean_transition(manager, peers, policy);
    let before = group_work();
    loop {
        match step_parked_transition(manager) {
            (_, "continue") => {}
            (_, "committed") => break,
            other => panic!("the clean cohort must commit, got {other:?}"),
        }
    }
    assert_eq!(
        response.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    group_work()
        .into_iter()
        .map(|(stage, units)| (stage, units - before.get(stage).copied().unwrap_or(0)))
        .collect()
}

fn source_retirement_fallbacks(manager: &RibManager, cause: &str) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "source_retirement"), ("cause", cause)],
    )
}

pub(super) fn drain_retirement(manager: &mut RibManager) {
    while manager.optional_destination_retirement_active() {
        assert!(
            manager.advance_optional_destination_retirement()
                <= crate::loc_rib::REGISTRATION_PAGE_SIZE
        );
    }
}

/// The work-count regression: the old source table costs no fenced row at any
/// table size. Its slots retire after the fence instead.
#[test]
fn fenced_commit_retires_no_source_row() {
    for rows in [8_u8, 32] {
        let (mut manager, peers, _receivers) = rs_fixture(2, rows);
        let next = one_prefix_chain(0xFDE8_2102);
        let (source, _) = complete_prestage(&mut manager, peers[0], &next);
        let fenced = commit_fenced(&mut manager, &peers, &next);
        let units = |stage| fenced.get(stage).copied().unwrap_or(0);
        assert_eq!(
            units("group_table_retired_rows"),
            0,
            "{rows} rows: {fenced:?}"
        );
        assert_eq!(
            units("first_group_retired_slots"),
            0,
            "{rows} rows: {fenced:?}"
        );

        assert!(!manager.group_ribs.contains_key(&source));
        assert_eq!(manager.transition_source_retiring(), Some(source));

        let before = group_work();
        drain_retirement(&mut manager);
        assert_eq!(work_since(&before, "retired_rs_index_key"), 2);
        assert!(
            work_since(&before, "first_group_retired_slots") >= usize::from(rows),
            "the old table's slots retire after the fence"
        );
        assert_eq!(source_retirement_fallbacks(&manager, "slot_busy"), 0.0);
        assert_eq!(
            source_retirement_fallbacks(&manager, "ineligible_shape"),
            0.0
        );
    }
}

#[test]
fn partial_commit_clears_control_index_when_the_source_keeps_only_transparent_members() {
    let (mut manager, movers, _receivers) = rs_fixture(2, 8);
    let remaining = peer_v4(Ipv4Addr::new(10, 42, 0, 100));
    let (outbound, _wire) = mpsc::channel(64);
    let mut up = super::super::lifecycle::test_peer_up(remaining, 1, outbound);
    let RibUpdate::PeerUp {
        export_policy,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *export_policy = Some(one_prefix_chain(0xFDE8_2101));
    *is_ebgp = false;
    *route_reflector_client = true;
    manager.handle_update(up);
    while manager.process_next_route_chunk() {}
    let next = one_prefix_chain(0xFDE8_2102);
    let (source, _) = complete_prestage(&mut manager, movers[0], &next);
    assert_eq!(manager.grouped_member_of(remaining), Some(source));
    assert_eq!(manager.group_ribs[&source].rs_index_rows().len(), 2);
    commit_fenced(&mut manager, &movers, &next);
    let source_group = &manager.group_ribs[&source];
    assert_eq!(source_group.members.len(), 1);
    assert_eq!(source_group.rs_index_rows(), vec![]);
    assert_eq!(manager.transition_source_retiring(), None);
}

#[derive(Clone, Copy, Debug)]
enum Next {
    /// The next reload's (or a rollback's) destination preparation.
    Prepare,
    /// A clean cohort sent without a preparation.
    Cohort,
    /// An authoritative batch, which may want the build slot for a paced
    /// reload build.
    Authoritative,
}

/// The next policy transaction finishes a retiring source first, in its own
/// turn, with a counted cause; it is neither refused the build slot nor sent
/// to a one-turn path. A preparation's walk starts only after the drain.
#[test]
fn next_policy_transaction_finishes_source_retirement_first() {
    for next in [Next::Prepare, Next::Cohort, Next::Authoritative] {
        let (mut manager, peers, _receivers) = rs_fixture(2, 8);
        manager.first_group_build_min_routes = 1;
        let old = one_prefix_chain(0xFDE8_2101);
        let new = one_prefix_chain(0xFDE8_2102);
        let (source, _) = complete_prestage(&mut manager, peers[0], &new);
        commit_fenced(&mut manager, &peers, &new);
        assert_eq!(manager.transition_source_retiring(), Some(source));
        match next {
            Next::Prepare => {
                let (reply, mut response) = oneshot::channel();
                manager.begin_destination_prestage(peers[0], Some(&old), reply);
                assert!(
                    manager.pending_destination_prestage.is_some(),
                    "the rollback's preparation started"
                );
                assert!(response.try_recv().is_err(), "and was not refused");
            }
            Next::Cohort => {
                let _response = start_clean_transition(&mut manager, &peers, &old);
            }
            Next::Authoritative => {
                let (reply, _response) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: peers
                        .iter()
                        .map(|&peer| crate::update::PeerExportPolicyReplacement {
                            peer,
                            export_policy: Some(old.clone()),
                        })
                        .collect(),
                    reply,
                });
                assert_eq!(
                    counter_metric_value(
                        &manager.metrics,
                        "bgp_rib_paced_fallback_total",
                        &[("job", "reload_build"), ("cause", "slot_busy")],
                    ),
                    0.0,
                    "the reload build was not refused the slot"
                );
            }
        }
        assert_eq!(manager.transition_source_retiring(), None, "{next:?}");
        assert_eq!(
            source_retirement_fallbacks(&manager, "clean_transition"),
            1.0,
            "{next:?}"
        );
    }
}

/// While the source retires, nothing can reach it: reads and a refresh
/// resolve against the destination, a member's departure leaves the
/// retirement alone, and its return under the policy it left waits for the
/// build slot, then builds a fresh group.
#[test]
fn retiring_source_is_unreachable_by_reads_refresh_and_departures() {
    let (mut manager, peers, _receivers) = rs_fixture(3, 8);
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    let (source, destination) = complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    assert_eq!(manager.transition_source_retiring(), Some(source));

    for &peer in &peers {
        assert_eq!(manager.grouped_member_of(peer), Some(destination));
        assert_eq!(
            manager.grouped_advertised_unicast_lens(peer),
            manager.grouped_advertised_unicast_lens(peers[0])
        );
    }
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: peers[1],
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(AtomicBool::new(true)),
    });
    manager.handle_update(RibUpdate::PeerDown {
        peer: peers[2],
        session_id: 0,
    });
    assert_eq!(manager.transition_source_retiring(), Some(source));
    assert!(!manager.group_ribs.contains_key(&source));

    // The departed member returns under the policy it left. Its cold
    // registration needs the build slot the retirement holds, so it waits.
    manager.first_group_build_min_routes = 1;
    manager.initial_dump_defer_min_routes = 1;
    let (outbound, _returned) = mpsc::channel(64);
    let mut up = super::super::lifecycle::test_peer_up(peers[2], 1, outbound);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(old.clone());
    manager.handle_update(up);
    while manager.process_next_route_chunk() {}
    assert!(
        !manager.outbound_peers.contains_key(&peers[2]),
        "the registration waits for the retirement"
    );
    assert!(!manager.group_ribs.contains_key(&source));

    drain_retirement(&mut manager);
    assert_eq!(manager.transition_source_retiring(), None);
    for _ in 0..64 {
        if manager.outbound_peers.contains_key(&peers[2]) && manager.first_group_build.is_none() {
            break;
        }
        manager.advance_pending_initial_registration();
        if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
    }
    assert!(manager.outbound_peers.contains_key(&peers[2]));
    let returned = manager.grouped_member_of(peers[2]).unwrap();
    assert!(returned != source && returned != destination);
    for &peer in &peers[..2] {
        assert_eq!(manager.grouped_member_of(peer), Some(destination));
    }
}

/// Closing the actor's input with a source still retiring ends the actor.
#[tokio::test]
async fn actor_exits_with_a_source_still_retiring() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 32);
    let new = one_prefix_chain(0xFDE8_2102);
    let (source, _) = complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    assert_eq!(manager.transition_source_retiring(), Some(source));
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let actor = tokio::spawn(manager.run_actor());
    drop(tx);
    let manager = tokio::time::timeout(std::time::Duration::from_secs(10), actor)
        .await
        .expect("the actor exits")
        .unwrap();
    assert!(!manager.group_ribs.contains_key(&source));
}

/// Run `manager` as the actor behind a fresh input channel, with the
/// production flush budget: the fixture's zero budget would owe the
/// retirement a page before any queued message.
fn spawn_actor(
    mut manager: RibManager,
) -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<RibManager>) {
    let (tx, rx) = mpsc::channel(64);
    manager.rx = rx;
    manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
    (tx, tokio::spawn(manager.run_actor()))
}

fn cohort(
    peers: &[PeerId],
    policy: &PolicyChain,
) -> (
    RibUpdate,
    oneshot::Receiver<Result<crate::update::ExportPolicyCohortOutcome, String>>,
) {
    let (reply, response) = oneshot::channel();
    let update = RibUpdate::ReplacePeerExportPolicies {
        replacements: peers
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                peer,
                export_policy: Some(policy.clone()),
            })
            .collect(),
        reply,
    };
    (update, response)
}

#[tokio::test]
async fn clean_policy_source_trace_links_fenced_commit_to_the_original_release() {
    use crate::manager::tests::CaptureSubscriber;
    use std::future::Future;
    use std::task::{Context, Waker};
    let (mut manager, peers, _receivers) = rs_fixture(2, 32);
    let new = one_prefix_chain(0xFDE8_2102);
    let (source, destination) = complete_prestage(&mut manager, peers[0], &new);
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _subscriber = CaptureSubscriber {
        level: tracing::Level::INFO,
        events: Arc::clone(&events),
    }
    .scoped();
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
    let (command, mut reply) = cohort(&peers, &new);
    tx.try_send(command).unwrap();
    let mut actor = Box::pin(manager.run_actor());
    for _ in 0..256 {
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        if events.lock().unwrap().iter().any(|e| {
            e.0.get("message")
                .is_some_and(|s| s == "policy source retirement complete")
        }) {
            break;
        }
    }
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    drop(tx);
    let manager = tokio::time::timeout(std::time::Duration::from_secs(10), actor)
        .await
        .expect("the actor exits");
    assert!(manager.transition_source_retiring().is_none());
    let events = events.lock().unwrap();
    let evidence: Vec<_> = events
        .iter()
        .filter(|e| {
            e.0.get("message")
                .is_some_and(|s| s.starts_with("policy source "))
        })
        .map(|e| &e.0)
        .collect();
    assert_eq!(evidence.len(), 3);
    assert_eq!(evidence[0]["message"], "policy source disposition");
    assert_eq!(evidence[0]["mode"], "paged");
    assert_eq!(evidence[0]["members"], "2");
    assert_eq!(evidence[0]["source_remaining"], "0");
    assert_eq!(evidence[0]["source_group"], source.to_string());
    assert_eq!(evidence[0]["destination_group"], destination.to_string());
    assert_eq!(evidence[1]["message"], "policy source batch complete");
    assert_eq!(evidence[1]["groups"], "1");
    assert_eq!(evidence[1]["outcome"], "committed");
    assert_eq!(evidence[2]["message"], "policy source retirement complete");
    assert_eq!(evidence[2]["source_group"], source.to_string());
    assert!(
        evidence
            .iter()
            .all(|e| e["batch_id"] == manager.metrics.rib_policy_batch().to_string())
    );
}

async fn finish_actor(
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<RibManager>,
) -> RibManager {
    drop(tx);
    tokio::time::timeout(std::time::Duration::from_secs(10), actor)
        .await
        .expect("the actor exits")
        .unwrap()
}

/// Through the actor's input channel: a policy command queued behind the
/// clean cohort (here a rollback's preparation, or an authoritative
/// remainder) is applied in the first turn after the commit, while the
/// source is still retiring. It finishes the retirement in its own turn
/// (`clean_transition`) instead of being retained until the pages end.
#[tokio::test]
async fn policy_command_behind_the_commit_runs_while_the_source_retires() {
    for next in [Next::Prepare, Next::Authoritative] {
        let (mut manager, peers, _receivers) = rs_fixture(2, 8);
        manager.first_group_build_min_routes = 1;
        let old = one_prefix_chain(0xFDE8_2101);
        let new = one_prefix_chain(0xFDE8_2102);
        complete_prestage(&mut manager, peers[0], &new);
        let (tx, actor) = spawn_actor(manager);
        let (update, committed) = cohort(&peers, &new);
        tx.send(update).await.unwrap();
        // Queued during the fence: dequeued only after the commit.
        match next {
            Next::Prepare => {
                let (reply, response) = oneshot::channel();
                tx.send(RibUpdate::PrepareExportPolicyDestination {
                    peer: peers[0],
                    export_policy: Some(old.clone()),
                    reply,
                })
                .await
                .unwrap();
                assert_eq!(
                    committed.await.unwrap().unwrap(),
                    crate::update::ExportPolicyCohortOutcome::Committed
                );
                assert_eq!(response.await.unwrap(), Ok(()), "{next:?}");
            }
            Next::Authoritative => {
                let (reply, response) = oneshot::channel();
                tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: peers
                        .iter()
                        .map(|&peer| crate::update::PeerExportPolicyReplacement {
                            peer,
                            export_policy: Some(old.clone()),
                        })
                        .collect(),
                    reply,
                })
                .await
                .unwrap();
                assert_eq!(
                    committed.await.unwrap().unwrap(),
                    crate::update::ExportPolicyCohortOutcome::Committed
                );
                assert!(response.await.unwrap().is_ok(), "{next:?}");
            }
            Next::Cohort => unreachable!(),
        }
        let manager = finish_actor(tx, actor).await;
        assert_eq!(
            source_retirement_fallbacks(&manager, "clean_transition"),
            1.0,
            "{next:?}: the command reached the source while it was retiring"
        );
        assert_eq!(manager.transition_source_retiring(), None);
        assert_eq!(
            counter_metric_value(
                &manager.metrics,
                "bgp_rib_paced_fallback_total",
                &[("job", "reload_build"), ("cause", "slot_busy")],
            ),
            0.0
        );
    }
}

/// Through the actor's input channel: a member's family unlock and session
/// end, queued behind the cohort, used to be retained while the source
/// retired, sealing the primary queue behind them for every page. Nothing
/// is retained now: the session end applies in order, and a later policy
/// command still meets the retiring source.
#[tokio::test]
async fn session_end_behind_the_commit_does_not_seal_the_queue_for_the_retirement() {
    let (manager, peers, _receivers) = rs_fixture(3, 8);
    let mut manager = manager;
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    let (tx, actor) = spawn_actor(manager);
    let (update, committed) = cohort(&peers, &new);
    tx.send(update).await.unwrap();
    tx.send(RibUpdate::PeerFamilySendable {
        peer: peers[2],
        session_id: 0,
        family: (Afi::Ipv6, Safi::Unicast),
        add_path_send_limit: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::PeerDown {
        peer: peers[2],
        session_id: 0,
    })
    .await
    .unwrap();
    let (reply, prepared) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        peer: peers[0],
        export_policy: Some(old.clone()),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        committed.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    assert_eq!(prepared.await.unwrap(), Ok(()));
    let manager = finish_actor(tx, actor).await;
    assert_eq!(
        source_retirement_fallbacks(&manager, "clean_transition"),
        1.0,
        "the preparation ran while the source was still retiring"
    );
    assert!(!manager.outbound_peers.contains_key(&peers[2]));
    assert!(manager.first_group_deferred_intents.is_empty());
}

/// Through the actor's input channel: two policy commands queued behind the
/// cohort apply in admission order. The discard follows the preparation it
/// cancels, so no prepared destination is left behind.
#[tokio::test]
async fn policy_commands_behind_the_commit_keep_admission_order() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    let (tx, actor) = spawn_actor(manager);
    let (update, committed) = cohort(&peers, &new);
    tx.send(update).await.unwrap();
    let (reply, prepared) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        peer: peers[0],
        export_policy: Some(old.clone()),
        reply,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: peers[0],
        export_policy: Some(old.clone()),
    })
    .await
    .unwrap();
    assert_eq!(
        committed.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    let _ = prepared.await;
    let manager = finish_actor(tx, actor).await;
    assert_eq!(manager.prepared_destination, None);
    assert!(manager.pending_destination_prestage.is_none());
    assert_eq!(
        source_retirement_fallbacks(&manager, "clean_transition"),
        1.0
    );
}

/// The drain a policy command runs keeps the readiness service the fenced
/// retirement had: it owns the readiness lane and checkpoints between
/// pages. Each checkpoint reaches the lane's observer, which only an owned
/// lane installs.
#[test]
fn dispatch_drain_checkpoints_an_owned_readiness_lane_between_pages() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    assert!(manager.transition_source_retiring().is_some());
    let served = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&served);
    manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
        if stage == "source_retirement" {
            observed.fetch_add(1, Ordering::Relaxed);
        }
    }));
    let (reply, _response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&old), reply);
    assert_eq!(manager.transition_source_retiring(), None);
    assert!(
        served.load(Ordering::Relaxed) >= 1,
        "the drain served no owned readiness checkpoint"
    );
}

/// Through the actor's input channel: the drain is work the command owed
/// once, not sustained primary input. After it, the next turn serves the
/// queued primary message instead of a prestage slice. The drain is held
/// past one flush budget so a counted drain would owe the slice.
#[tokio::test]
async fn queued_primary_input_runs_before_a_prestage_slice_after_the_drain() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    let slept = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&slept);
    manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
        if stage == "source_retirement" && !once.swap(true, Ordering::Relaxed) {
            std::thread::sleep(
                crate::manager::FLUSH_POLL_BUDGET + std::time::Duration::from_millis(10),
            );
        }
    }));
    let (tx, actor) = spawn_actor(manager);
    let (update, committed) = cohort(&peers, &new);
    tx.send(update).await.unwrap();
    let (reply, mut prepared) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        peer: peers[0],
        export_policy: Some(old.clone()),
        reply,
    })
    .await
    .unwrap();
    let (reply, mut refreshed) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: peers[1],
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        committed.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    let first = tokio::select! {
        biased;
        refresh = &mut refreshed => { assert!(refresh.unwrap().is_ok()); "refresh" }
        prepare = &mut prepared => { assert_eq!(prepare.unwrap(), Ok(())); "prestage" }
    };
    assert_eq!(
        first, "refresh",
        "a prestage slice ran ahead of the queued primary message"
    );
    assert!(slept.load(Ordering::Relaxed), "premise: the drain ran");
    let _ = prepared.await;
    let manager = finish_actor(tx, actor).await;
    assert_eq!(
        source_retirement_fallbacks(&manager, "clean_transition"),
        1.0
    );
}

/// Through the actor's input channel: commands retained behind a slot
/// retirement that orders intake (here an evicted prepared destination)
/// include the clean cohort and a later preparation. The cohort replays and
/// commits, so its source now retires with the preparation still retained.
/// That preparation replays next, while the source still retires, in
/// admission order and before the pages end.
#[tokio::test]
async fn intents_retained_behind_a_slot_retirement_replay_while_the_source_retires() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    // A cold registration evicts the idle preparation: its memberless table
    // retires through the build slot and orders intake meanwhile.
    manager.first_group_build_min_routes = 1;
    let cold = peer_v4(Ipv4Addr::new(10, 42, 9, 9));
    let (out, _cold_rx) = mpsc::channel(64);
    manager.handle_update(super::super::lifecycle::test_peer_up(cold, 3, out));
    assert!(manager.optional_destination_retirement_active());
    assert_eq!(manager.transition_source_retiring(), None);
    assert!(manager.optional_retirement_orders_intake());

    let (tx, actor) = spawn_actor(manager);
    let (update, committed) = cohort(&peers, &new);
    tx.send(update).await.unwrap();
    let (reply, prepared) = oneshot::channel();
    tx.send(RibUpdate::PrepareExportPolicyDestination {
        peer: peers[0],
        export_policy: Some(old.clone()),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        committed.await.unwrap().unwrap(),
        crate::update::ExportPolicyCohortOutcome::Committed
    );
    assert_eq!(prepared.await.unwrap(), Ok(()));
    let manager = finish_actor(tx, actor).await;
    assert_eq!(source_retirement_fallbacks(&manager, "slot_busy"), 0.0);
    assert_eq!(
        source_retirement_fallbacks(&manager, "clean_transition"),
        1.0,
        "the retained preparation replayed while the source was retiring"
    );
}

/// At a timer's drain-first seam, a session end retained behind earlier
/// work does not seal the primary queue while the only slot owner is a
/// retiring transition source: that seal would hold all primary input for
/// every remaining page.
#[tokio::test]
async fn retained_session_end_does_not_seal_the_queue_behind_a_retiring_source() {
    let (mut manager, peers, _receivers) = rs_fixture(3, 8);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    assert!(manager.transition_source_retiring().is_some());
    // As a writer that just committed would leave it.
    manager
        .first_group_deferred_intents
        .push_back(RibUpdate::PeerDown {
            peer: peers[2],
            session_id: 0,
        });
    assert!(manager.session_end_retained());
    assert!(manager.first_group_replay_due());
    let _ = manager
        .drain_before_expiry(crate::manager::ExpiryTimer::RefreshWindow)
        .await;
    assert_ne!(
        manager.first_group_commit_remaining,
        Some(0),
        "the primary queue was sealed behind the retiring source"
    );
}
