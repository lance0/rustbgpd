//! Drive the registration owner one turn at a time to change a live partial replay.
mod authoritative_regroup;
mod change_overflow;
mod exact_refusal;
mod grouped_resync;
mod per_client_best;
mod reconcile;
mod reservation;
mod session_end;
mod source_departure;

use super::*;
use crate::SelectionDeferralConfig;
use crate::SelectionDeferralWaiterConfig;
use crate::manager::tests::update_groups::community_chain;
use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};
use rustbgpd_policy::PolicyChain;
use rustbgpd_policy::sets::PrefixSetEntry;

const TAG: u32 = 0xfde8_0019;
const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);

const V4_ROWS: u16 = 2300;

fn replay_fixture() -> (RibManager, mpsc::Sender<RibUpdate>, Inventory) {
    let (mut manager, tx, mut expected) = fixture(V4_ROWS);
    manager.initial_member_replays.min_routes = Some(1);
    expected.retain(|key, _| matches!(key, Prefix::V4(_)));
    (manager, tx, expected)
}

fn member(
    manager: &mut RibManager,
    peer: PeerId,
    capacity: usize,
    policy: bool,
    orf_hold: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    member_with(
        manager,
        peer,
        capacity,
        policy.then(|| community_chain(TAG)),
        orf_hold,
    )
}

fn member_with(
    manager: &mut RibManager,
    peer: PeerId,
    capacity: usize,
    policy: Option<rustbgpd_policy::PolicyChain>,
    orf_hold: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out, rx) = mpsc::channel(capacity);
    let mut up = test_peer_up(peer, 7, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        export_policy,
        negotiated_orf_recv,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *export_policy = policy;
    if orf_hold {
        negotiated_orf_recv.push(FAMILY);
    }
    manager.handle_update(up);
    rx
}

fn first_page(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> OutboundRouteUpdate {
    for _ in 0..256 {
        if let Ok(page) = rx.try_recv() {
            assert!(page.end_of_rib.is_empty(), "early End-of-RIB");
            assert!(
                !page.announce.is_empty() && page.announce.len() < usize::from(V4_ROWS),
                "expected a partial initial view"
            );
            return page;
        }
        manager.advance_pending_initial_registration();
    }
    panic!("no first page");
}

#[tokio::test(start_paused = true)]
async fn full_replay_writer_resumes_without_a_whole_table_resync_and_a_sibling_finishes() {
    let (mut manager, tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut slow = member(&mut manager, peer, 1, true, false);
    let first = first_page(&mut manager, &mut slow);
    let mut sibling = member(&mut manager, receiver(2), 64, true, false);
    // Hold the admitted first page's latch. The sibling must finish while this writer is stopped.
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut sibling, &expected, &[FAMILY]).await;
    let mut actual: Inventory = first
        .announce
        .iter()
        .map(|row| {
            assert_eq!(row.communities(), [TAG]);
            (row.prefix, (row.peer, row.local_pref()))
        })
        .collect();
    assert_eq!(first.announce.len(), actual.len());
    drop(first);
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let page = slow.recv().await.unwrap();
            assert_eq!(page.unicast_withdrawals().count(), 0);
            for row in page.announce.iter() {
                assert_eq!(row.communities(), [TAG]);
                assert!(
                    actual
                        .insert(row.prefix, (row.peer, row.local_pref()))
                        .is_none()
                );
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                assert_eq!(actual, expected);
                break;
            }
        }
    })
    .await
    .expect("writer resumed");
    drop(tx);
    let manager = actor.await.unwrap();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(slow.is_empty() && sibling.is_empty());
}

#[tokio::test(start_paused = true)]
async fn replacing_the_sender_with_the_same_session_id_restarts_at_the_first_page() {
    for force in [false, true] {
        replace_sender_during_replay(force).await;
    }
}

async fn replace_sender_during_replay(force: bool) {
    let (mut manager, tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut old = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut old);
    let old_sender = manager.outbound_peers[&peer].clone();
    if force {
        // Hold the first page so the forced reconcile cannot finish before
        // the next PeerUp reuses session 7 with a different writer.
        let (reply, result) = oneshot::channel();
        manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer,
            reply,
            done: None,
        });
        result.await.unwrap().unwrap();
        assert!(manager.initial_member_replay_changes_pending(peer));
        assert!(!manager.force_outbound_peers.contains(&peer));
        crate::manager::tests::assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", "forced_resync", 1.0)],
        );
    }
    let mut current = member(&mut manager, peer, 64, false, false);
    finish(&mut manager);
    assert!(!old_sender.same_channel(&manager.outbound_peers[&peer]));
    assert_eq!(manager.outbound_session_ids[&peer], 7);
    assert!(!manager.force_outbound_peers.contains(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(manager.actual_unicast_advertised_count(peer), 0);
    assert!(manager.outbound_operation_live(peer));
    // The predecessor still owns the per-peer operation until transport releases its page.
    drop(first);
    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut current, &expected, &[FAMILY]).await;
    assert!(
        old.try_recv().is_err(),
        "a retired sender received a later page"
    );
    drop(tx);
    let manager = actor.await.unwrap();
    assert_eq!(
        manager.neighbor_rib_snapshot(peer).advertised_count,
        expected.len()
    );
    assert!(!manager.force_outbound_peers.contains(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(old.is_empty() && current.is_empty());
}

#[tokio::test(start_paused = true)]
async fn regroup_mid_replay_retires_the_old_policy_pages_and_owes_one_marker() {
    let (mut manager, tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 64, false, false);
    let first = first_page(&mut manager, &mut rx);
    for row in first.announce.iter() {
        assert_eq!(row.communities(), &[] as &[u32]);
    }
    drop(first);
    let old = manager.grouped_member_of(peer).unwrap();
    let (reply, result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(community_chain(TAG)),
        reply,
    });
    let actor = tokio::spawn(manager.run_actor());
    result.await.unwrap().unwrap();
    let mut seen = BTreeSet::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let page = rx.recv().await.unwrap();
            for row in page.announce.iter() {
                assert_eq!(row.communities(), [TAG], "stale policy after regroup");
                assert!(
                    seen.insert(row.prefix),
                    "duplicate current-policy announcement"
                );
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                assert_eq!(seen, expected.keys().copied().collect());
                break;
            }
        }
    })
    .await
    .expect("regroup completed");
    drop(tx);
    let manager = actor.await.unwrap();
    assert_ne!(manager.grouped_member_of(peer), Some(old));
    assert!(rx.is_empty());
}

#[tokio::test(start_paused = true)]
async fn route_refresh_at_a_partial_page_waits_for_the_initial_marker() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let (mut manager, tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let mut initial: BTreeSet<_> = first.announce.iter().map(|row| row.prefix).collect();
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: FAMILY.0,
        safi: FAMILY.1,
        queued: Arc::default(),
    });
    // A marker retry on a full writer must also respect the active replay.
    manager.resync_dirty_peers_bounded();
    drop(first);
    let actor = tokio::spawn(manager.run_actor());
    let keys: BTreeSet<_> = expected.keys().copied().collect();
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut initial_eor = false;
        loop {
            let page = rx.recv().await.unwrap();
            if initial_eor {
                assert_eq!(
                    page.refresh_markers,
                    [(FAMILY.0, FAMILY.1, BoRR), (FAMILY.0, FAMILY.1, EoRR)]
                );
                assert_eq!(page.end_of_rib, [FAMILY]);
                assert_eq!(page.announce.len(), keys.len());
                assert_eq!(
                    page.announce
                        .iter()
                        .map(|row| row.prefix)
                        .collect::<BTreeSet<_>>(),
                    keys
                );
                break;
            }
            assert!(
                page.refresh_markers.is_empty(),
                "refresh overtook initial EoR"
            );
            assert!(page.announce.iter().all(|row| initial.insert(row.prefix)));
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                assert_eq!(initial, keys, "marker covers every initial page");
                initial_eor = true;
            }
        }
    })
    .await
    .expect("initial replay and requested refresh");
    drop(tx);
    let _ = actor.await.unwrap();
    assert!(rx.is_empty());
}

#[tokio::test(start_paused = true)]
async fn selection_release_preserves_the_initial_orf_hold_on_a_large_unicast_table() {
    let (manager, tx, expected) = replay_fixture();
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(30),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: receiver(9).into(),
            families: vec![FAMILY],
        }],
    });
    let waiter = receiver(9);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 7,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let _waiter_rx = member(&mut manager, waiter, 64, false, false);
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 64, false, true);
    assert!(manager.selection_convergence_held(FAMILY));
    assert!(rx.is_empty());
    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 7,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    drain_unicast_release(&mut manager);
    assert!(!manager.selection_convergence_held(FAMILY));
    assert!(manager.peer_orf_pending[&peer].contains(&FAMILY));
    assert!(rx.is_empty(), "ORF keeps both replay and marker held");
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 7,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut rx, &expected, &[FAMILY]).await;
    drop(tx);
    let _ = actor.await.unwrap();
    assert!(rx.is_empty());
}

// The transport's action_only_profile_equivalence_matches_final_wire_bytes
// covers the matching eBGP profile. Here the two keys share a staged action
// flip while only one has reached this receiver's actual ledger.
#[tokio::test(start_paused = true)]
async fn action_only_repair_suppresses_only_the_already_admitted_key() {
    use crate::manager::tests::exportability::MockExactExportEncoder;
    use crate::manager::tests::update_groups::deny_statement;
    use rustbgpd_policy::{NextHopAction, Policy, PolicyAction, PolicyChain};

    let (mut manager, tx, expected) = replay_fixture();
    let peer = receiver(1);
    let (out, mut rx) = mpsc::channel(1);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 7,
        encoder: MockExactExportEncoder::equivalent_next_hop_actions(1),
    });
    let mut up = test_peer_up(peer, 7, out);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.set_local_pref = Some(100);
    let mut high = permit.clone();
    high.match_local_pref_ge = Some(200);
    high.modifications.set_next_hop = Some(NextHopAction::Self_);
    *export_policy = Some(PolicyChain::new(vec![Policy {
        entries: vec![high, permit],
        default_action: PolicyAction::Deny,
    }]));
    manager.handle_update(up);
    let first = first_page(&mut manager, &mut rx);
    let mut seen: BTreeSet<_> = first.announce.iter().map(|row| row.prefix).collect();
    let old = first.announce[0].prefix;
    let new = *expected.keys().find(|key| !seen.contains(*key)).unwrap();
    let gid = manager.grouped_member_of(peer).unwrap();
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    manager.handle_update(test_routes_received(
        peer_v4(SOURCE),
        [old, new]
            .into_iter()
            .map(|key| route(key, SOURCE, 200))
            .collect(),
    ));
    drain_route_chunks(&mut manager);
    for key in [old, new] {
        assert_eq!(
            manager.group_ribs[&gid].nh_override((key, 0)),
            Some(NextHopAction::Self_)
        );
    }
    drop(first);
    let actor = tokio::spawn(manager.run_actor());
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let page = rx.recv().await.unwrap();
            assert_eq!(page.unicast_withdrawals().count(), 0);
            for (row, action) in page.announce.iter().zip(page.next_hop_override.iter()) {
                assert!(
                    seen.insert(row.prefix),
                    "wire-equivalent action replayed a prior key"
                );
                if row.prefix == new {
                    assert_eq!(action.as_ref(), Some(&NextHopAction::Self_));
                    assert_eq!(row.local_pref(), 100);
                }
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                break;
            }
        }
    })
    .await
    .expect("initial end-of-RIB");
    assert_eq!(seen, expected.keys().copied().collect());
    drop(tx);
    let manager = actor.await.unwrap();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
}

#[tokio::test(start_paused = true)]
async fn a_late_owed_wake_does_not_skip_the_replay_page() {
    use std::future::poll_fn;
    use std::task::Poll;

    let (mut manager, tx, _) = fixture(0);
    manager.test_force_ungrouped = true;
    let mut writers = Vec::new();
    let mut charges = Vec::new();
    let credit = manager.outbound_row_credit();
    for i in 1..=8 {
        let peer = receiver(i);
        let mut writer = member(&mut manager, peer, 64, false, false);
        while writer.try_recv().is_ok() {}
        writers.push(writer);
        charges.push(crate::OutboundCharge::new(
            &manager.outbound_credit_handle(peer),
            credit,
        ));
    }
    let rows = (0..V4_ROWS)
        .map(|i| route(prefixes(i)[0], SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    drain_route_chunks(&mut manager);
    assert_eq!(manager.owing_peers.len(), writers.len());
    drop(charges);
    manager.test_force_ungrouped = false;
    manager.initial_member_replays.min_routes = Some(1);
    let mut joining = member(&mut manager, receiver(9), 64, false, false);
    drop(first_page(&mut manager, &mut joining));
    assert!(manager.initial_member_replays.runnable());
    manager.flush_poll_budget = Duration::ZERO;
    let mut actor = Box::pin(manager.run_actor());
    let mut poll_once = async || {
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
    };
    // Prime the timer on a primary turn. The next owner slot owes a page.
    for _ in 0..16 {
        let (reply, _) = oneshot::channel();
        tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    }
    poll_once().await;
    assert!(joining.is_empty());
    for _ in 0..3 {
        tokio::time::advance(Duration::from_millis(11)).await;
        poll_once().await;
        if !joining.is_empty() {
            break;
        }
    }
    let next = joining
        .try_recv()
        .expect("replay advances despite overdue ticks");
    assert!(!next.announce.is_empty());
    assert!(writers.iter().any(|out| !out.is_empty()));
    assert!(
        writers.last().unwrap().is_empty(),
        "before the drain finishes"
    );
}

#[tokio::test(start_paused = true)]
async fn one_credit_wakeup_finds_the_ready_writer_behind_a_stalled_member() {
    let (mut manager, _tx, _) = replay_fixture();
    let mut slow = member(&mut manager, receiver(1), 1, false, false);
    let held = first_page(&mut manager, &mut slow);
    manager.advance_pending_initial_registration();
    let mut healthy = member(&mut manager, receiver(2), 1, false, false);
    let released = first_page(&mut manager, &mut healthy);
    manager.advance_pending_initial_registration();
    assert!(!manager.initial_member_replays.runnable());
    assert!(manager.initial_member_replays.parked());
    // Only the parked replays keep the timer armed, and nobody is owed keys.
    assert!(manager.dirty_peers.is_empty() && manager.owing_peers.is_empty());
    assert!(manager.resync_timer_pending());
    assert_eq!(manager.resync_rearm_outcome(), "still_dirty");

    drop(released);
    assert!(
        manager.wake_initial_member_replay(),
        "a sibling returned credit"
    );
    manager.advance_pending_initial_registration();
    let next = healthy
        .try_recv()
        .expect("ready sibling immediately advances");
    assert!(!next.announce.is_empty());
    assert!(slow.is_empty());
    drop(held);
}

// Several writers can return credit before the actor observes one coalesced
// release notification. Each released writer must resume on that wakeup
// rather than wait for a later resync tick.
#[tokio::test(start_paused = true)]
async fn one_release_notification_resumes_every_released_writer() {
    let (mut manager, _tx, _) = replay_fixture();
    let mut first = member(&mut manager, receiver(1), 1, false, false);
    let first_held = first_page(&mut manager, &mut first);
    manager.advance_pending_initial_registration();
    let mut second = member(&mut manager, receiver(2), 1, false, false);
    let second_held = first_page(&mut manager, &mut second);
    manager.advance_pending_initial_registration();
    assert!(!manager.initial_member_replays.runnable());
    assert!(manager.initial_member_replays.parked());

    drop(first_held);
    drop(second_held);
    assert!(manager.wake_initial_member_replay());
    manager.advance_pending_initial_registration();
    manager.advance_pending_initial_registration();
    assert!(first.try_recv().is_ok(), "first released writer resumed");
    assert!(second.try_recv().is_ok(), "second released writer resumed");
}

// A dual-stack member is eligible. Both families share one universe, cursor
// and End-of-RIB obligation set; neither marker may precede the last page.
#[tokio::test(start_paused = true)]
async fn dual_stack_member_replays_both_families_before_either_marker() {
    let (mut manager, tx, expected) = fixture(V4_ROWS);
    manager.initial_member_replays.min_routes = Some(1);
    let families = [FAMILY, (Afi::Ipv6, Safi::Unicast)];
    let peer = receiver(1);
    let (out, mut rx) = mpsc::channel(1);
    let mut up = test_peer_up(peer, 7, out);
    let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = families.to_vec();
    *is_ebgp = false;
    *route_reflector_client = true;
    manager.handle_update(up);
    for _ in 0..256 {
        if manager.is_initial_member_replay(peer) {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert!(
        manager.is_initial_member_replay(peer),
        "dual-stack join is paced"
    );
    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut rx, &expected, &families).await;
    drop(tx);
    let manager = actor.await.unwrap();
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(rx.is_empty());
}

// While a page's latch is held, changes to admitted keys are already in the
// group table but wait in the member's ordered queue. The admission proof
// still names both keys, so the advertised listing and export explain must
// refuse rather than show the unsent replacement or drop the withdrawn row.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one replay transcript checks queued received changes, a local route, readback, explain, and recovery"
)]
async fn queued_changes_to_admitted_keys_hide_the_group_view_until_sent() {
    use crate::update::{ExplainAdvertisedRouteError, RoutePageError, RouteQueryScope};

    fn listing(manager: &mut RibManager, peer: PeerId) -> Result<Vec<Route>, RoutePageError> {
        let (reply, mut response) = oneshot::channel();
        let scope = RouteQueryScope::Advertised { peer };
        manager.handle_query_routes_page_versioned(scope, None, None, None, 10_000, reply);
        response.try_recv().unwrap().map(|page| page.routes)
    }
    fn explain(
        manager: &mut RibManager,
        peer: PeerId,
        prefix: Prefix,
    ) -> Result<crate::update::ExplainAdvertisedRoute, ExplainAdvertisedRouteError> {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer,
            prefix,
            rd: None,
            labeled: false,
            source: None,
            reply,
        });
        response.try_recv().unwrap()
    }
    fn local_export(
        manager: &mut RibManager,
        peer: PeerId,
        prefix: Prefix,
    ) -> (crate::update::RouteExportDisposition, String) {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryLocalRouteExport {
            keys: vec![Some((prefix, 0))],
            managed: None,
            resume: None,
            page_size: 10,
            reply,
        });
        let page = response.try_recv().unwrap().unwrap();
        let row = page.routes[0]
            .peers
            .iter()
            .find(|row| row.peer == peer.addr())
            .expect("member row");
        (row.disposition, row.reason.clone())
    }

    let (mut manager, _tx, _) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let (replaced, withdrawn) = (first.announce[0].prefix, first.announce[1].prefix);
    let sent = listing(&mut manager, peer).expect("clean partial replay lists its pages");
    assert!(sent.iter().any(|row| row.prefix == withdrawn));
    assert!(
        sent.iter()
            .any(|row| row.prefix == replaced && row.peer == peer_v4(SOURCE))
    );

    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(replaced, OTHER, 200)],
    ));
    drain_route_chunks(&mut manager);
    let mut remove = test_routes_received(peer_v4(SOURCE), Vec::new());
    let RibUpdate::RoutesReceived { withdrawn: w, .. } = &mut remove else {
        unreachable!()
    };
    w.push((withdrawn, 0));
    manager.handle_update(remove);
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    assert!(manager.initial_member_replay_changes_pending(peer));
    assert!(rx.try_recv().is_err(), "the held writer accepted nothing");

    match listing(&mut manager, peer) {
        Err(RoutePageError::ResyncInProgress) => {}
        Ok(rows) => panic!(
            "listing read the unsent group view: replaced row source {:?}, withdrawn row listed {}",
            rows.iter()
                .find(|row| row.prefix == replaced)
                .map(|row| row.peer),
            rows.iter().any(|row| row.prefix == withdrawn),
        ),
        Err(error) => panic!("unexpected listing error {error:?}"),
    }
    for prefix in [replaced, withdrawn] {
        assert!(
            matches!(
                explain(&mut manager, peer, prefix),
                Err(ExplainAdvertisedRouteError::FailedPrecondition(_))
            ),
            "explain of {prefix} read the unsent group view"
        );
    }
    let local_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute {
        route: super::super::local_route(local_prefix, 400),
        reply,
    });
    response.try_recv().unwrap().unwrap();
    assert_eq!(
        local_export(&mut manager, peer, local_prefix),
        (
            crate::update::RouteExportDisposition::Pending,
            "outbound_resync".to_string(),
        ),
        "readback must not call a queued local route committed"
    );

    // Once the writer accepts both changes, the group view is admitted again.
    drop(first);
    for _ in 0..16 {
        if !manager.initial_member_replay_changes_pending(peer) {
            break;
        }
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while rx.try_recv().is_ok() {}
    }
    assert!(!manager.initial_member_replay_changes_pending(peer));
    let current = listing(&mut manager, peer).expect("sent changes are listed");
    assert!(current.iter().all(|row| row.prefix != withdrawn));
    assert!(
        current
            .iter()
            .any(|row| row.prefix == replaced && row.peer == peer_v4(OTHER))
    );
    let explained = explain(&mut manager, peer, replaced).expect("explain resumes");
    assert_eq!(explained.route_peer, Some(peer_v4(OTHER)));
    assert_eq!(
        local_export(&mut manager, peer, local_prefix),
        (
            crate::update::RouteExportDisposition::Committed,
            String::new(),
        ),
        "readback commits once the writer accepts the queued local route"
    );
}

/// Close the actor while a paced member replay is ready, rewinding, being
/// resynced, or paused behind a full writer. The actor exits without finishing
/// the table and sends no End-of-RIB.
#[tokio::test(start_paused = true)]
async fn shutdown_during_a_paced_member_replay() {
    use crate::manager::tests::{ShutdownSignal, run_shutdown};
    for rows in [2_048, 4_096] {
        for (label, rewind, capacity) in [
            ("ready", false, 64),
            ("rewinding", true, 64),
            ("grouped_resync", false, 64),
            ("paused_full_writer", false, 1),
        ] {
            for signal in [ShutdownSignal::ChannelClose, ShutdownSignal::BeginClose] {
                let (mut manager, _tx, mut expected) = fixture(rows);
                manager.initial_member_replays.min_routes = Some(1);
                expected.retain(|key, _| matches!(key, Prefix::V4(_)));
                let peer = receiver(1);
                let mut rx = member(&mut manager, peer, capacity, false, false);
                for _ in 0..1_000 {
                    if manager.is_initial_member_replay(peer) {
                        break;
                    }
                    manager.advance_pending_initial_registration();
                }
                assert!(manager.is_initial_member_replay(peer));
                if rewind {
                    let (reply, _pending) = oneshot::channel();
                    manager.handle_update(RibUpdate::RefreshPeerOutbound {
                        peer,
                        reply,
                        done: None,
                    });
                }
                if label == "grouped_resync" {
                    // Finish the first table, then hand the member to a
                    // grouped resync and shut down while that resend runs.
                    while manager.is_initial_member_replay(peer) {
                        manager.wake_initial_member_replay();
                        manager.service_initial_member_replay();
                        while rx.try_recv().is_ok() {}
                    }
                    manager.mark_outbound_dirty(peer);
                    manager.resync_dirty_peers(false);
                    assert!(
                        manager.is_initial_member_replay(peer),
                        "the grouped resync must own a live replay"
                    );
                }
                if label == "paused_full_writer" {
                    // Fill the one-slot writer and never read it: the actor must
                    // still finish shutdown with the client's queue full.
                    while rx.try_recv().is_ok() {}
                    for _ in 0..8 {
                        manager.advance_pending_initial_registration();
                    }
                    manager.wake_initial_member_replay();
                    manager.service_initial_member_replay();
                    assert!(
                        manager.outbound_channel_full(peer) || manager.dirty_peers.contains(&peer)
                    );
                }
                let end = run_shutdown(manager, signal, vec![]);
                let mut actual = Inventory::default();
                let mut markers = 0;
                while let Ok(page) = rx.try_recv() {
                    for row in page.announce.iter() {
                        actual.insert(row.prefix, (row.peer, row.local_pref()));
                    }
                    markers += page.end_of_rib.len();
                }
                assert_ne!(
                    actual, expected,
                    "rows={rows} {label} {signal:?}: table incomplete"
                );
                assert_eq!(markers, 0, "rows={rows} {label} {signal:?}: no End-of-RIB");
                match label {
                    "paused_full_writer" => assert!(
                        end.work.values().all(|count| *count == 0),
                        "rows={rows} {signal:?}: a full writer spends no work"
                    ),
                    "grouped_resync" => assert_eq!(
                        end.work
                            .get("initial_member_replay_visits")
                            .copied()
                            .unwrap_or(0),
                        match signal {
                            ShutdownSignal::ChannelClose => crate::loc_rib::REGISTRATION_PAGE_SIZE,
                            ShutdownSignal::BeginClose => 0,
                        },
                        "rows={rows} {signal:?}: no resync page after BeginClose"
                    ),
                    _ => {
                        let walked = end
                            .work
                            .get("initial_member_proof_walk_rows")
                            .copied()
                            .unwrap_or(0);
                        assert!(
                            walked <= usize::from(rows) + 8,
                            "rows={rows} {signal:?}: proof walk {walked}"
                        );
                    }
                }
            }
        }
    }
}

/// The runtime can cancel the actor instead of closing its input. Cancellation
/// drops the future without the EOF tail; it must not emit an End-of-RIB for a
/// table the actor did not finish.
#[tokio::test(start_paused = true)]
async fn runtime_cancellation_of_a_replay_leaves_no_marker() {
    let (mut manager, _tx, mut expected) = fixture(2_048);
    manager.initial_member_replays.min_routes = Some(1);
    expected.retain(|key, _| matches!(key, Prefix::V4(_)));
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    for _ in 0..1_000 {
        if manager.is_initial_member_replay(peer) {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert!(manager.is_initial_member_replay(peer));
    let actor = tokio::spawn(manager.run_actor());
    tokio::task::yield_now().await;
    actor.abort();
    let Err(error) = actor.await else {
        panic!("the cancelled actor must not finish");
    };
    assert!(error.is_cancelled());
    let mut actual = Inventory::default();
    let mut markers = 0;
    while let Ok(page) = rx.try_recv() {
        for row in page.announce.iter() {
            actual.insert(row.prefix, (row.peer, row.local_pref()));
        }
        markers += page.end_of_rib.len();
    }
    assert!(
        markers == 0 || actual == expected,
        "cancellation reported completion early"
    );
}

fn apply_unicast_page(table: &mut Inventory, page: &OutboundRouteUpdate) {
    for &(prefix, _) in page.unicast_withdrawals() {
        table.remove(&prefix);
    }
    for row in page
        .announce
        .iter()
        .filter(|row| page.announce_source_exclusion != Some(row.peer))
    {
        table.insert(row.prefix, (row.peer, row.local_pref()));
    }
}

async fn collect_initial_tail(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    mut table: Inventory,
    families: &[(Afi, Safi)],
) -> Inventory {
    let mut ends = std::collections::HashSet::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        while ends.len() < families.len() {
            let page = rx
                .recv()
                .await
                .expect("live peer must get its initial table");
            apply_unicast_page(&mut table, &page);
            for family in page.end_of_rib {
                assert!(
                    families.contains(&family) && ends.insert(family),
                    "unexpected or repeated End-of-RIB {family:?}"
                );
            }
        }
    })
    .await
    .expect("initial table and End-of-RIB");
    table
}

fn conditional_set(peer: PeerId, condition: Prefix, attached: bool) -> ConditionalAdvertisementSet {
    let definition = ConditionalAdvertisement {
        name: Arc::from("local-condition"),
        advertise_policy: PolicyChain::default(),
        advertise_if: ConditionalAdvertiseIf::Present,
        condition_prefixes: vec![PrefixSetEntry::exact(condition)],
        condition_policy: None,
        settle_time: Duration::ZERO,
        retiring: false,
    };
    let attachments = if attached {
        [(peer.addr().into(), vec![Arc::from("local-condition")])]
            .into_iter()
            .collect()
    } else {
        BTreeMap::new()
    };
    ConditionalAdvertisementSet {
        definitions: vec![definition],
        attachments,
    }
}

#[tokio::test(start_paused = true)]
async fn local_route_changes_during_paged_replay_match_steady_state() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let (mut manager, tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let admitted = first.announce[0].prefix;
    let added = prefixes(V4_ROWS + 10)[0];
    let temporary = prefixes(V4_ROWS + 11)[0];

    inject_local(&mut manager, local_route(admitted, 200));
    inject_local(&mut manager, local_route(added, 150));
    inject_local(&mut manager, local_route(temporary, 100));
    withdraw_local(&mut manager, temporary);
    inject_local(&mut manager, local_route(added, 250));
    expected.insert(admitted, (PeerId::LOCAL, 200));
    expected.insert(added, (PeerId::LOCAL, 250));
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: FAMILY.0,
        safi: FAMILY.1,
        queued: Arc::default(),
    });

    let mut table = Inventory::new();
    apply_unicast_page(&mut table, &first);
    drop(first);
    let actor = tokio::spawn(manager.run_actor());
    let mut table = collect_initial_tail(&mut rx, table, &[FAMILY]).await;
    assert_eq!(table, expected, "initial replay table");
    let refresh = tokio::time::timeout(Duration::from_secs(15), rx.recv())
        .await
        .expect("refresh response")
        .expect("live peer must get its refresh");
    assert_eq!(
        refresh.refresh_markers,
        [(FAMILY.0, FAMILY.1, BoRR), (FAMILY.0, FAMILY.1, EoRR)]
    );
    let keys: BTreeSet<_> = expected.keys().copied().collect();
    assert_eq!(
        refresh
            .announce
            .iter()
            .map(|row| row.prefix)
            .collect::<BTreeSet<_>>(),
        keys
    );
    apply_unicast_page(&mut table, &refresh);
    assert_eq!(table, expected);
    drop(tx);
    let _ = actor.await.unwrap();
    assert!(rx.is_empty());
}

#[tokio::test]
async fn local_route_changes_during_first_group_build_match_steady_state() {
    let (mut manager, _tx, mut expected) = fixture(V4_ROWS);
    let peer = receiver(1);
    let mut rx = join(&mut manager, peer, 7, &DUAL);
    assert!(manager.first_group_build.is_some());
    let staged = staged_keys(&mut manager, &expected);
    let replaced = staged[0][0];
    let added = prefixes(V4_ROWS + 20)[0];
    let temporary = prefixes(V4_ROWS + 21)[0];

    inject_local(&mut manager, local_route(replaced, 200));
    inject_local(&mut manager, local_route(added, 150));
    inject_local(&mut manager, local_route(temporary, 100));
    withdraw_local(&mut manager, temporary);
    inject_local(&mut manager, local_route(added, 250));
    expected.insert(replaced, (PeerId::LOCAL, 200));
    expected.insert(added, (PeerId::LOCAL, 250));

    finish(&mut manager);
    assert_initial(&mut rx, &expected, &DUAL).await;
    assert!(rx.is_empty());
}

#[tokio::test(start_paused = true)]
async fn conditional_attachment_during_initial_replay_matches_steady_state() {
    for (condition_present, remove) in [(true, false), (false, false), (false, true)] {
        let (mut manager, tx, mut expected) = replay_fixture();
        let peer = receiver(1);
        let mut rx = member(&mut manager, peer, 64, false, false);
        let first = first_page(&mut manager, &mut rx);
        let local_key = prefixes(V4_ROWS + 30)[0];
        let condition = if condition_present {
            prefixes(0)[0]
        } else {
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32))
        };

        inject_local(&mut manager, local_route(local_key, 150));
        let _ = manager
            .handle_install_conditional_advertisements(conditional_set(peer, condition, true), &[]);
        if remove {
            let _ = manager.handle_install_conditional_advertisements(
                ConditionalAdvertisementSet::default(),
                &[],
            );
        }
        if condition_present || remove {
            expected.insert(local_key, (PeerId::LOCAL, 150));
        } else {
            expected.clear();
        }

        let mut table = Inventory::new();
        apply_unicast_page(&mut table, &first);
        drop(first);
        let actor = tokio::spawn(manager.run_actor());
        let table = collect_initial_tail(&mut rx, table, &[FAMILY]).await;
        assert_eq!(
            table, expected,
            "condition_present={condition_present}, remove={remove}"
        );
        drop(tx);
        let _ = actor.await.unwrap();
        assert!(rx.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn last_condition_match_changes_behind_the_first_page() {
    for (keep_local, reconnect) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut manager, tx, mut expected) = replay_fixture();
        let watched = prefixes(V4_ROWS + 50)[0];
        let exported = prefixes(V4_ROWS + 51)[0];
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            vec![route(watched, OTHER, 200)],
        ));
        drain_route_chunks(&mut manager);

        let peer = receiver(1);
        let mut rx = member(&mut manager, peer, 1, false, false);
        let first = first_page(&mut manager, &mut rx);
        let mut table = Inventory::new();
        apply_unicast_page(&mut table, &first);

        // Keep the first page in flight. Otherwise regroup can send the
        // entire table and its marker before the last match changes.
        let _ = manager
            .handle_install_conditional_advertisements(conditional_set(peer, watched, true), &[]);
        inject_local(&mut manager, local_route(exported, 150));
        inject_local(&mut manager, local_route(watched, 90));
        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(OTHER),
            session_id: 0,
        });
        drain_source_departure(&mut manager);
        if !keep_local {
            withdraw_local(&mut manager, watched);
        }
        if reconnect {
            register_test_peer(&mut manager, peer_v4(OTHER), 1);
            let mut returned =
                test_routes_received(peer_v4(OTHER), vec![route(watched, OTHER, 180)]);
            let RibUpdate::RoutesReceived { session_id, .. } = &mut returned else {
                unreachable!()
            };
            *session_id = 1;
            manager.handle_update(returned);
            drain_route_chunks(&mut manager);
        }
        if keep_local || reconnect {
            expected.insert(exported, (PeerId::LOCAL, 150));
            expected.insert(
                watched,
                if reconnect {
                    (peer_v4(OTHER), 180)
                } else {
                    (PeerId::LOCAL, 90)
                },
            );
        } else {
            expected.clear();
        }

        drop(first);
        let actor = tokio::spawn(manager.run_actor());
        let table = collect_initial_tail(&mut rx, table, &[FAMILY]).await;
        assert_eq!(
            table, expected,
            "keep_local={keep_local}, reconnect={reconnect}"
        );
        drop(tx);
        let _ = actor.await.unwrap();
        assert!(rx.is_empty());
    }
}

#[test]
fn one_page_of_sparse_admissions_keeps_a_vpn_replay_paced() {
    use crate::manager::tests::orr_and_held_first_table::PageSizeGuard;
    use crate::manager::update_groups::admitted_recovery::Key;

    let _page = PageSizeGuard::set(4, 10_000);
    let (mut manager, _tx, mut expected) = fixture(8);
    manager.initial_member_replays.min_routes = Some(1);
    expected.retain(|key, _| matches!(key, Prefix::V4(_)));
    let peer = receiver(1);
    let (out, _rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 7, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *sendable_families = vec![FAMILY, (Afi::Ipv4, Safi::MplsVpn)];
    manager.handle_update(up);
    for _ in 0..1024 {
        if manager.is_initial_member_replay(peer) {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert!(manager.is_initial_member_replay(peer));
    let sparse: Vec<Key> = (0..4)
        .map(|i| Key::Unicast(prefixes(100 + i)[0], 0))
        .collect();
    manager
        .pending_group_admitted
        .apply_admitted(peer, sparse.into_iter(), std::iter::empty::<Key>())
        .unwrap();
    assert_eq!(
        manager
            .pending_group_admitted
            .initial_replay_sparse_len(peer),
        Some(4)
    );
    let served = (0..4).any(|_| manager.service_initial_member_replay());
    assert!(served, "the replay had no turn");
    assert!(
        manager.is_initial_member_replay(peer),
        "a one-page sparse overlay ended a paced VPN replay"
    );
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}

/// A group member whose first table is complete.
fn settled_member() -> (RibManager, PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let (mut manager, _tx, _) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 64, false, false);
    drop(first_page(&mut manager, &mut rx));
    for _ in 0..256 {
        if !manager.is_initial_member_replay(peer) {
            assert!(manager.grouped_member_of(peer).is_some());
            return (manager, peer, rx);
        }
        manager.advance_pending_initial_registration();
        while rx.try_recv().is_ok() {}
    }
    panic!("the replay does not settle");
}

/// A paced replay does not start for a member whose state it cannot follow,
/// and names the reason.
#[tokio::test(start_paused = true)]
async fn a_member_replay_that_may_not_start_names_its_cause() {
    use crate::manager::initial_member_replay::PacedFallbackCause as Cause;
    type Change<'a> = &'a dyn Fn(&mut RibManager, PeerId);

    let orf_pending = |manager: &mut RibManager, peer| {
        let families = std::collections::HashSet::from([FAMILY]);
        manager.peer_orf_pending.insert(peer, families);
    };
    let otc_blocked = |manager: &mut RibManager, peer| {
        let paths = std::collections::HashSet::from([1_u32]);
        let rows = std::collections::BTreeMap::from([(prefixes(0)[0], paths)]);
        manager.peer_otc_blocked.insert(peer, rows);
    };
    let retained_proof = |manager: &mut RibManager, peer: PeerId| {
        let session = manager.live_sessions.get_mut(&peer).unwrap();
        session.last_mut().unwrap().selection_initial_pending = true;
        assert!(manager.retain_initial_group_admitted(peer));
    };
    let dirty = |manager: &mut RibManager, peer| {
        manager.dirty_peers.insert(peer);
    };
    let initial: [(&str, Change<'_>); 3] = [
        ("already_dirty", &dirty),
        ("retained_proof", &retained_proof),
        ("orf_pending", &orf_pending),
    ];
    for (cause, change) in initial {
        let (mut manager, peer, _rx) = settled_member();
        change(&mut manager, peer);
        assert!(!manager.start_initial_member_replay(peer), "{cause}");
        crate::manager::tests::assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", cause, 1.0)],
        );
    }

    let resync: [(Cause, Change<'_>); 2] = [
        (Cause::IneligibleShape, &otc_blocked),
        (Cause::OrfPending, &orf_pending),
    ];
    for (cause, change) in resync {
        let (mut manager, peer, _rx) = settled_member();
        change(&mut manager, peer);
        assert_eq!(manager.reconcile_grouped_resync(peer), Err(Some(cause)));
    }
}

/// A stopped resync behind a full writer waits for room and does not keep
/// the actor busy.
#[test]
fn a_stopped_resync_behind_a_full_writer_is_parked() {
    use crate::manager::initial_member_replay::PacedFallbackCause;

    let (mut manager, peer, _rx) = settled_member();
    assert!(manager.mark_outbound_dirty(peer));
    manager.resync_dirty_peers(false);
    assert!(manager.is_initial_member_replay(peer));
    manager.begin_outbound_close();
    assert!(manager.resync_stopped(peer));
    assert!(manager.recover_initial_member_replay(peer, PacedFallbackCause::AlreadyDirty));
    assert!(manager.initial_member_replays.runnable());
    let writer = manager.outbound_peers[&peer].clone();
    let _held = writer
        .try_reserve_many(writer.max_capacity())
        .expect("empty channel");
    assert!(manager.service_initial_member_replay());
    assert!(manager.initial_member_replays.parked());
}

/// A replay that loses its proof or its encoder ends in a counted resync.
#[test]
fn a_member_replay_that_loses_its_state_falls_back_to_a_resync() {
    for cause in ["missing_proof", "commit_refused"] {
        let (mut manager, _tx, _) = replay_fixture();
        let peer = receiver(1);
        let mut rx = member(&mut manager, peer, 8, false, false);
        drop(first_page(&mut manager, &mut rx));
        while rx.try_recv().is_ok() {}
        assert!(manager.is_initial_member_replay(peer));
        if cause == "missing_proof" {
            manager.release_group_admitted_keys(peer);
        } else {
            manager.peer_export_encoders.remove(&peer);
        }
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        assert!(!manager.is_initial_member_replay(peer), "{cause}");
        assert!(manager.dirty_peers.contains(&peer), "{cause}");
        crate::manager::tests::assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", cause, 1.0)],
        );
    }
}

/// A replay whose writer closed ends without a resync that nobody can take.
#[test]
fn a_member_replay_with_a_closed_writer_leaves_no_resync() {
    use crate::manager::initial_member_replay::PacedFallbackCause;

    let (mut manager, _tx, _) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 8, false, false);
    drop(first_page(&mut manager, &mut rx));
    assert!(manager.is_initial_member_replay(peer));
    drop(rx);
    assert!(!manager.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof));
    assert!(!manager.is_initial_member_replay(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.dirty_since.contains_key(&peer));
}

/// A withdrawal that a paced resync cannot send is owed as a new resync.
#[test]
fn a_refused_resync_withdrawal_marks_the_member_dirty() {
    let (mut manager, peer, mut rx) = settled_member();
    assert!(manager.mark_outbound_dirty(peer));
    manager.resync_dirty_peers(false);
    assert!(manager.is_initial_member_replay(peer));
    let gid = manager.grouped_member_of(peer).unwrap();
    let table = &mut manager.group_ribs.get_mut(&gid).unwrap().table;
    assert!(table.withdraw(&prefixes(5)[0], 0));
    manager.peer_export_encoders.remove(&peer);
    manager.flush_reconcile_withdrawals(peer);
    assert!(rx.try_recv().is_err());
    assert!(manager.dirty_peers.contains(&peer));
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("grouped_resync", "commit_refused", 1.0)],
    );
}
