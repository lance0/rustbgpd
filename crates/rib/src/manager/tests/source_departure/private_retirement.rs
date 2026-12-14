//! Interactions between private table retirement and RIB commands.

use super::private_retirement_work::{
    down_member, fill_private, member, member_addr, recorded_pages, restart_member,
};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::private_departure::take_retired_work;

/// Enter the job through a real `PeerDown`, then stop after the first physical drops.
fn start_private_retirement(manager: &mut RibManager) {
    let _old_writer = join(manager, 0, Shape::Private);
    let old = fill_private(manager, member(0), 4_096);
    manager.handle_update(down_member(0, 1));
    assert!(!manager.adj_ribs_out.contains_key(&member(0)));
    for _ in 0..16 {
        if old.strong_count() < 4_096 {
            break;
        }
        assert!(manager.source_departure.is_some());
        manager.advance_source_departure();
    }
    assert!(
        (1..4_096).contains(&old.strong_count()),
        "need a partially freed table"
    );
    assert!(manager.source_departure.is_some());
}

fn at_private_seam() -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    start_private_retirement(&mut manager);
    (manager, tx)
}

/// Submit one FIFO head after a page. Check its admission at every remaining seam.
pub(super) fn finish_behind_head(
    mut manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    event: RibUpdate,
) -> impl Future<Output = RibManager> {
    assert!(manager.source_departure.is_some());
    assert_eq!(manager.primary_backlog(), 0);
    tx.try_send(event).unwrap();
    for _ in 0..128 {
        if manager.source_departure.is_none() {
            break;
        }
        manager.poll_source_departure_turn();
        assert_eq!(
            manager.primary_backlog(),
            1,
            "control crossed the departure fence"
        );
    }
    assert!(
        manager.source_departure.is_none(),
        "control starved the departure"
    );
    drop(tx);
    Box::pin(manager.run_actor())
}

#[tokio::test(start_paused = true)]
async fn private_departure_fences_reconnect_and_its_new_session_gets_a_fresh_view() {
    let (manager, tx) = at_private_seam();
    let (output, _receiver) = mpsc::channel(8);
    let end = finish_behind_head(manager, tx, test_peer_up(member(0), 2, output)).await;
    assert_eq!(end.current_session_id(member(0)), Some(2));
    assert!(
        end.adj_ribs_out
            .get(&member(0))
            .is_none_or(AdjRibOut::is_empty_all_families)
    );
}

#[tokio::test(start_paused = true)]
async fn private_departure_preserves_same_peer_flap_order_and_current_routes() {
    use crate::manager::tests::lifecycle::test_session_routes_received;

    let (mut manager, tx) = at_private_seam();
    manager.parked.strict_fifo = true;
    let peer = member(0);
    let addr = Ipv4Addr::new(192, 0, 2, 1);
    let (second, _second_rx) = mpsc::channel(8);
    let (third, _third_rx) = mpsc::channel(8);
    let (reply, count_after_stale_down) = oneshot::channel();
    for event in [
        test_peer_up(peer, 2, second),
        test_session_routes_received(peer, 2, vec![make_route(prefix(0), addr)]),
        down_member(0, 1),
        RibUpdate::QueryLocRibCount { reply },
        down_member(0, 2),
        test_peer_up(peer, 3, third),
        down_member(0, 2),
        test_session_routes_received(peer, 3, vec![make_route(probe_prefix(), addr)]),
    ] {
        tx.try_send(event).unwrap();
    }
    drop(tx);
    let end = Box::pin(manager.run_actor()).await;
    assert_eq!(count_after_stale_down.await.unwrap(), 1);
    assert_eq!(end.current_session_id(peer), Some(3));
    assert!(end.loc_rib.get(&Prefix::V4(prefix(0))).is_none());
    assert_eq!(
        end.loc_rib.get(&Prefix::V4(probe_prefix())).unwrap().peer,
        peer
    );
}

#[tokio::test(start_paused = true)]
async fn private_departure_fences_a_second_departure_and_frees_both_generations() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _second = join(&mut manager, 1, Shape::Private);
    let old = fill_private(&mut manager, member(1), 3_072);
    start_private_retirement(&mut manager);
    let end = finish_behind_head(manager, tx, down_member(1, 1)).await;
    assert!(end.current_session_id(member(1)).is_none());
    assert!(end.source_departure.is_none());
    assert_eq!(old.strong_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn private_departure_fences_a_policy_reload_and_a_slow_peer_regroup() {
    for reload in [true, false] {
        let (tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let _survivor = join(&mut manager, 1, Shape::Grouped);
        start_private_retirement(&mut manager);
        let peer = member(1);
        let (reply, response) = oneshot::channel();
        let event = if reload {
            RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: None,
                export_policy: Some(crate::manager::tests::update_groups::peer_context_chain()),
                reply,
            }
        } else {
            RibUpdate::PeerSlowState {
                peer,
                session_id: 1,
                slow: true,
            }
        };
        assert!(manager.grouped_member_of(peer).is_some());
        let end = finish_behind_head(manager, tx, event).await;
        if reload {
            response.await.unwrap().unwrap();
            assert!(end.export_chains.contains_key(&peer));
        } else {
            assert!(end.slow_isolated_peers.contains(&peer));
        }
        assert!(end.grouped_member_of(peer).is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn private_departure_fences_refresh_until_the_survivor_can_replay() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    use std::sync::atomic::{AtomicBool, Ordering};

    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut survivor = join(&mut manager, 1, Shape::Private);
    while survivor.try_recv().is_ok() {}
    start_private_retirement(&mut manager);
    let queued = Arc::new(AtomicBool::new(true));
    let event = RibUpdate::RouteRefreshRequest {
        peer: member(1),
        session_id: 1,
        afi: V4.0,
        safi: V4.1,
        queued: Arc::clone(&queued),
    };
    let _end = finish_behind_head(manager, tx, event).await;
    assert!(!queued.load(Ordering::Relaxed));
    let mut markers = Vec::new();
    while let Ok(update) = survivor.try_recv().map(delivered) {
        markers.extend(update.refresh_markers.iter().copied());
    }
    assert_eq!(markers, [(V4.0, V4.1, BoRR), (V4.0, V4.1, EoRR)]);
}

#[tokio::test(start_paused = true)]
async fn private_departure_fences_a_prefix_limit_activation() {
    use crate::manager::tests::outbound_prefix_limits::{limit_config, prepare};
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _survivor = join(&mut manager, 1, Shape::Private);
    start_private_retirement(&mut manager);
    let config = limit_config(&[(member(1), Some(7), None)], &[]);
    prepare(&mut manager, 11, config).unwrap();
    assert!(!manager.configured_outbound_limit(member(1)));
    let (reply, response) = oneshot::channel();
    let activate = RibUpdate::ApplyOutboundPrefixLimits {
        txn: 11,
        activate: true,
        reply,
    };
    let end = finish_behind_head(manager, tx, activate).await;
    response.await.unwrap().unwrap();
    assert!(end.configured_outbound_limit(member(1)));
}

#[tokio::test(start_paused = true)]
async fn private_departure_holds_advertised_reads_on_the_general_lane() {
    use tokio::sync::oneshot::error::TryRecvError;
    let (_tx, rx) = mpsc::channel(8);
    let (queries, query_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    start_private_retirement(&mut manager);
    let (reply, mut response) = oneshot::channel();
    queries
        .try_send(RibUpdate::QueryAdvertisedCount {
            peer: member(0),
            reply,
        })
        .unwrap();
    while manager.source_departure.is_some() {
        manager.drain_queries(8);
        manager.offer_paced_service();
        assert_eq!(response.try_recv(), Err(TryRecvError::Empty));
        manager.poll_source_departure_turn();
    }
    manager.drain_queries(8);
    assert_eq!(
        response.try_recv().unwrap(),
        0,
        "the detached table stayed hidden"
    );
}

/// Selection waits for this source's End-of-RIB or `timeout`.
fn deferred_selection(timeout: Duration) -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(8);
    let source = peer_v4(OTHER);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout,
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: source.into(),
                families: vec![V4],
            }],
        });
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: source,
        session_id: 11,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![V4],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    register_test_peer(&mut manager, source, 11);
    assert!(manager.selection_deferred(V4));
    (manager, tx)
}

#[tokio::test(start_paused = true)]
async fn private_departure_fences_a_selection_release_triggered_by_end_of_rib() {
    let (mut manager, tx) = deferred_selection(Duration::from_mins(1));
    let source = peer_v4(OTHER);
    manager.handle_update(
        crate::manager::tests::lifecycle::test_session_routes_received(
            source,
            11,
            vec![make_route(probe_prefix(), OTHER)],
        ),
    );
    drain_route_chunks(&mut manager);
    assert!(manager.loc_rib.get(&Prefix::V4(probe_prefix())).is_none());
    start_private_retirement(&mut manager);
    let eor = RibUpdate::EndOfRib {
        peer: source,
        session_id: 11,
        afi: V4.0,
        safi: V4.1,
    };
    let end = finish_behind_head(manager, tx, eor).await;
    assert!(!end.selection_deferred(V4));
    assert_eq!(
        end.loc_rib.get(&Prefix::V4(probe_prefix())).unwrap().peer,
        source
    );
}

#[tokio::test(start_paused = true)]
async fn client_teardown_pages_exact_rejections_before_releasing_selection() {
    for end in [down_member(0, 1), restart_member(0)] {
        release_after_rejection_cleanup(end).await;
    }
}

async fn release_after_rejection_cleanup(end: RibUpdate) {
    use crate::update::ExactExportKey;

    let (mut manager, tx) = deferred_selection(Duration::from_mins(1));
    let _receiver = join(&mut manager, 0, Shape::Private);
    let rows = 4_096;
    for rank in 0..rows {
        manager.set_exact_export_rejection(
            member(0),
            ExactExportKey::Unicast(Prefix::V4(prefix(0)), rank),
            true,
        );
    }
    let remaining = |m: &RibManager| m.unicast_release.rejections.len();
    assert_eq!(remaining(&manager), rows as usize);
    manager.handle_update(end);
    assert!(!manager.peer_unexportable.contains_key(&member(0)));
    if remaining(&manager) == rows as usize {
        manager.advance_source_departure();
    }
    let first_page = rows as usize - remaining(&manager);
    assert!((1..=REGISTRATION_PAGE_SIZE).contains(&first_page));
    let end = finish_behind_head(
        manager,
        tx,
        RibUpdate::EndOfRib {
            peer: peer_v4(OTHER),
            session_id: 11,
            afi: V4.0,
            safi: V4.1,
        },
    )
    .await;
    assert_eq!(remaining(&end), 0);
    assert!(!end.selection_deferred(V4));
}

#[tokio::test(start_paused = true)]
async fn client_teardown_charges_the_last_groups_withdrawals_during_a_hold() {
    use crate::manager::HoldWithdrawOwner;

    let (mut manager, _tx) = deferred_selection(Duration::from_mins(1));
    let before = gauge_metric_value(&manager.metrics, "bgp_update_groups", &[]).to_bits();
    let _receiver = join(&mut manager, 0, Shape::Grouped);
    let gid = manager.grouped_member_of(member(0)).unwrap();
    let owner = HoldWithdrawOwner::Group(gid);
    manager.record_hold_exempt_withdrawn(
        owner,
        (0..4096).map(|i| (Prefix::V4(prefix(i)), 0)),
        "group_leave",
    );
    take_retired_work();
    manager.handle_update(down_member(0, 1));
    assert!(!manager.hold_exempt_withdrawn.contains_key(&owner));
    assert_eq!(
        gauge_metric_value(&manager.metrics, "bgp_update_groups", &[]).to_bits(),
        before
    );
    let mut total = take_retired_work();
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
        let work = take_retired_work();
        assert!(work <= REGISTRATION_PAGE_SIZE);
        total += work;
    }
    assert!(total >= 4096);
    assert!(manager.selection_deferred(V4));
}

#[test]
fn client_teardown_counts_one_fallback_for_a_last_per_client_best_member() {
    let mut manager = RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    );
    let (out, _rx) = mpsc::channel(8);
    let mut up = test_peer_up(member(0), 1, out);
    let RibUpdate::PeerUp {
        per_client_best,
        peer_asn,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *per_client_best = true;
    *peer_asn = 65_001;
    manager.handle_update(up);
    let gid = manager.grouped_member_of(member(0)).unwrap();
    manager.handle_update(down_member(0, 1));
    assert!(!manager.group_ribs.contains_key(&gid));
    assert_paced_fallbacks(
        &manager.metrics,
        &[("source_retirement", "ineligible_shape", 1.0)],
    );
}

fn fill_denials(manager: &mut RibManager, target: PeerId, rows: usize) {
    let prefix = Prefix::V4(probe_prefix());
    let keys = (0..u32::try_from(rows).unwrap())
        .map(|path_id| PolicyFilteredRouteKey {
            target_peer: target,
            source_peer: peer_v4(OTHER),
            prefix,
            path_id,
        })
        .collect();
    manager
        .policy_filtered_routes
        .entry(target)
        .or_default()
        .insert(prefix, PolicyFilteredBucket::Many(keys));
}

fn fill_sparse_baseline(
    manager: &mut RibManager,
    peer: PeerId,
    rows: u32,
) -> std::sync::Weak<AttrSet> {
    // An incomplete regroup holds its previous advertised view until resync succeeds.
    let baseline = manager.pending_regroup_baseline.entry(peer).or_default();
    baseline.unicast.reserve(rows as usize * 16);
    let mut template = make_route(prefix(0), OTHER);
    let old = Arc::downgrade(&template.attributes);
    for row in 0..rows {
        template.prefix = Prefix::V4(prefix(row));
        baseline
            .unicast
            .insert((template.prefix, 0), template.clone());
    }
    drop(template);
    assert!(baseline.unicast.capacity() >= 16 * baseline.unicast.len());
    old
}

#[tokio::test(start_paused = true)]
async fn private_departure_charges_each_path_in_one_large_denial_bucket() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _writer = join(&mut manager, 0, Shape::Private);
    let target = member(0);
    let rows = 3 * REGISTRATION_PAGE_SIZE;
    fill_denials(&mut manager, target, rows);
    take_retired_work();
    manager.handle_update(down_member(0, 1));
    assert!(!manager.policy_filtered_routes.contains_key(&target));
    let mut charged = take_retired_work();
    assert!(charged <= REGISTRATION_PAGE_SIZE);
    let mut pages = 0;
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
        let work = take_retired_work();
        assert!(work <= REGISTRATION_PAGE_SIZE);
        charged += work;
        pages += 1;
        assert!(pages <= 16);
    }
    assert!(
        charged >= rows && pages >= 3,
        "one prefix contained {rows} denied paths, retired in {pages} pages for {charged} units"
    );
}

#[tokio::test(start_paused = true)]
async fn private_departure_resumes_a_sparse_retained_regroup_baseline() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _grouped = join(&mut manager, 0, Shape::Grouped);
    let old = fill_sparse_baseline(&mut manager, member(0), 4_096);
    manager.handle_update(down_member(0, 1));
    assert!(!manager.pending_regroup_baseline.contains_key(&member(0)));
    assert_eq!(
        old.strong_count(),
        4_096,
        "detaching scanned the live entries"
    );
    let mut pages = 0;
    while manager.source_departure.is_some() {
        let before = old.strong_count();
        manager.advance_source_departure();
        assert!(before - old.strong_count() <= REGISTRATION_PAGE_SIZE);
        pages += 1;
        assert!(pages <= 16);
    }
    assert_eq!(old.strong_count(), 0);
    assert!(pages >= 4);
}

fn timed_actor(manager: RibManager) -> impl Future<Output = RibManager> {
    let recorder = manager.metrics.rib_actor_slice_recorder();
    let suspended = Arc::clone(&manager.actor_suspended);
    crate::manager::slice_timing::TimedActor::new(manager.run_actor(), recorder, suspended)
}

#[tokio::test(start_paused = true)]
async fn private_departure_shares_inline_credit_across_small_sessions_in_one_poll() {
    check_shared_credit(|index| down_member(index, 1)).await;
}

#[tokio::test(start_paused = true)]
async fn gr_entries_share_inline_credit_across_small_sessions_in_one_poll() {
    check_shared_credit(restart_member).await;
}

async fn check_shared_credit(end_session: impl Fn(u16) -> RibUpdate) {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.parked.strict_fifo = true;
    // Let ready FIFO heads run together regardless of host speed.
    manager.flush_poll_budget = Duration::MAX;
    let mut refs = Vec::new();
    let mut outputs = Vec::new();
    for index in 0..8 {
        outputs.push(join(&mut manager, index, Shape::Private));
        let rows = if index < 2 { 1 } else { 200 };
        refs.push(fill_private(&mut manager, member(index), rows));
    }
    for index in 0..8 {
        tx.try_send(end_session(index)).unwrap();
    }
    drop(tx);

    let live = || {
        refs.iter()
            .map(std::sync::Weak::strong_count)
            .sum::<usize>()
    };
    assert_eq!(live(), 1_202);
    let mut actor = Box::pin(timed_actor(manager));
    let mut max_finished = 0;
    let mut charged_polls = 0;
    take_retired_work();
    let end = poll_fn(|cx| {
        let before = live();
        let live_peers = || refs.iter().filter(|old| old.strong_count() > 0).count();
        let peers_before = live_peers();
        let state = actor.as_mut().poll(cx);
        max_finished = max_finished.max(peers_before - live_peers());
        let work = take_retired_work();
        let dropped = before - live();
        assert!(
            dropped <= work && work <= REGISTRATION_PAGE_SIZE,
            "{dropped} old routes, {work} units in one actor poll"
        );
        charged_polls += usize::from(work != 0);
        state
    })
    .await;
    assert!(
        max_finished >= 2,
        "small sessions could not complete together"
    );
    assert!(charged_polls >= 2);
    assert_eq!(live(), 0);
    assert!(end.source_departure.is_none());
    for index in 0..8 {
        assert!(end.current_session_id(member(index)).is_none());
        assert!(!end.adj_ribs_out.contains_key(&member(index)));
    }
}

#[tokio::test(start_paused = true)]
async fn gr_entry_reports_no_departed_source() {
    use tracing::instrument::WithSubscriber;

    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _writer = join(&mut manager, 0, Shape::Private);
    manager.handle_update(
        crate::manager::tests::lifecycle::test_session_routes_received(
            member(0),
            1,
            vec![make_route(probe_prefix(), member_addr(0))],
        ),
    );
    drain_route_chunks(&mut manager);
    let old = fill_private(&mut manager, member(0), 2_048);
    tx.try_send(restart_member(0)).unwrap();
    drop(tx);
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let end = async {
        tracing::callsite::rebuild_interest_cache();
        Box::pin(timed_actor(manager)).await
    }
    .with_subscriber(crate::manager::tests::CaptureSubscriber {
        level: tracing::Level::INFO,
        events: Arc::clone(&events),
    })
    .await;
    assert_eq!(old.strong_count(), 0);
    assert!(end.gr_peers[&member(0)].contains(&V4));
    assert!(
        !events.lock().unwrap().iter().any(|event| {
            event.0.get("message").map(String::as_str)
                == Some("physical source departure setup poll")
        }),
        "a retained source was reported as departed"
    );
}

#[tokio::test(start_paused = true)]
async fn private_departure_shares_one_physical_page_across_owners_and_departures() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.parked.strict_fifo = true;
    let _first = join(&mut manager, 0, Shape::FlowSpec);
    let _second = join(&mut manager, 1, Shape::Private);
    let page = u32::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let rows = 2 * page + 7;
    let baseline = fill_sparse_baseline(&mut manager, member(0), rows);
    fill_denials(&mut manager, member(0), rows as usize);
    // Regroup can move unicast wire history to the baseline while another
    // family's live advertisements remain in the member's private table.
    let private = manager
        .adj_ribs_out
        .entry(member(0))
        .or_insert_with(|| AdjRibOut::new(member(0)));
    let mut flow = make_flowspec_route(OTHER);
    let flows = Arc::downgrade(&flow.attributes);
    for row in 0..rows {
        flow.rule.components = vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
            prefix(row),
        ))];
        private.insert_flowspec(flow.clone());
    }
    drop(flow);
    let second = fill_private(&mut manager, member(1), rows);
    let bodies = || baseline.strong_count() + flows.strong_count() + second.strong_count();
    assert_eq!(bodies(), 3 * rows as usize);
    tx.try_send(down_member(0, 1)).unwrap();
    let mut sender = Some(tx);
    let mut replies = Vec::new();
    let (mut peak, mut polls, mut total) = (0, 0, 0);
    let mut actor = Box::pin(timed_actor(manager));
    take_retired_work();
    let end = poll_fn(|cx| {
        let before = bodies();
        let state = actor.as_mut().poll(cx);
        let freed = before - bodies();
        let work = take_retired_work();
        assert!(
            freed <= work && work <= REGISTRATION_PAGE_SIZE,
            "{freed} bodies, {work} charged units in one poll"
        );
        peak = peak.max(work);
        total += work;
        if work > 0
            && let Some(tx) = sender.take()
        {
            assert!(
                baseline.strong_count() > 0 && flows.strong_count() > 0,
                "second departure must arrive while the first peer still has detached state"
            );
            tx.try_send(down_member(1, 1)).unwrap();
            for peer in [member(0), member(1)] {
                let (reply, response) = oneshot::channel();
                tx.try_send(RibUpdate::QueryAdvertisedCount { peer, reply })
                    .unwrap();
                replies.push(response);
            }
        }
        polls += 1;
        assert!(polls <= 128);
        state
    })
    .await;
    assert!(sender.is_none() && end.source_departure.is_none());
    assert_eq!(peak, REGISTRATION_PAGE_SIZE);
    assert!(total >= 4 * rows as usize);
    assert_eq!(bodies(), 0);
    for peer in [member(0), member(1)] {
        assert!(end.current_session_id(peer).is_none());
        assert!(!end.policy_filtered_routes.contains_key(&peer));
        assert!(!end.adj_ribs_out.contains_key(&peer));
        assert!(!end.pending_regroup_baseline.contains_key(&peer));
    }
    for response in replies {
        assert_eq!(response.await.unwrap(), 0);
    }
    eprintln!(
        "two departures and three private owners: peak={peak} total={total} physical_polls={polls}"
    );
}

#[tokio::test(start_paused = true)]
async fn private_departure_keeps_the_same_source_fence_without_owed_keys() {
    let (manager, tx) = at_private_seam();
    let stale = crate::manager::tests::lifecycle::test_session_routes_received(
        member(0),
        1,
        vec![make_route(probe_prefix(), member_addr(0))],
    );
    let end = finish_behind_head(manager, tx, stale).await;
    assert!(end.source_departure.is_none());
}

thread_local! {
    static HELD_DEAD_ATTRIBUTES: Cell<bool> = const { Cell::new(false) };
}

/// A route's last source can withdraw it while a detached row still holds its
/// attributes. The sweep that withdrawal runs must not be the last one.
#[tokio::test(start_paused = true)]
async fn private_departure_schedules_one_sweep_for_attributes_its_rows_outlived() {
    use crate::manager::ATTR_INTERN_GC_INTERVAL;

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    manager.parked.strict_fifo = true;
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let mut writer = join(&mut manager, 0, Shape::Private);
    manager.handle_update(announce(OTHER, probe_prefix()));
    drain_route_chunks(&mut manager);
    // A queued export would hold the attributes as well.
    while writer.try_recv().is_ok() {}
    let key = Prefix::V4(probe_prefix());
    // The export took the table's first slot, which the last row page frees.
    assert!(Arc::ptr_eq(
        &manager.ribs[&peer_v4(OTHER)]
            .get(&key, 0)
            .unwrap()
            .attributes,
        &manager.adj_ribs_out[&member(0)]
            .get(&key, 0)
            .unwrap()
            .attributes,
    ));
    assert_eq!(manager.attr_intern.len(), 1);
    let filler = fill_private(&mut manager, member(0), 4_096);
    let mut withdraw = test_routes_received(peer_v4(OTHER), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut withdraw else {
        unreachable!()
    };
    withdrawn.push((key, 0));
    tx.try_send(down_member(0, 1)).unwrap();
    tx.try_send(withdraw).unwrap();
    HELD_DEAD_ATTRIBUTES.set(false);
    manager.actor_turn_check = Some(|manager| {
        if manager.source_departure.is_some() && manager.ribs[&peer_v4(OTHER)].is_empty() {
            assert!(manager.loc_rib.is_empty());
            HELD_DEAD_ATTRIBUTES.set(manager.attr_intern.len() == 1);
        }
    });
    let actor = tokio::spawn(manager.run_actor());
    let interned = || gauge_metric_value(&metrics, "bgp_rib_attr_intern_global_size", &[]);
    let timer_sweeps = || {
        histogram_sample_counts_by_label(
            &metrics,
            "bgp_rib_actor_work_duration_seconds",
            "work_unit",
        )["attribute_gc"]
    };
    // Paused time moves only when the actor is idle, so the job ends at zero.
    tokio::time::sleep(ATTR_INTERN_GC_INTERVAL / 2).await;
    assert_eq!(filler.strong_count(), 0);
    let before = (interned(), timer_sweeps());
    tokio::time::sleep(ATTR_INTERN_GC_INTERVAL / 2 + Duration::from_millis(1)).await;
    assert!(
        interned().abs() < f64::EPSILON,
        "an idle actor kept dead attributes"
    );
    assert!(
        HELD_DEAD_ATTRIBUTES.get(),
        "the withdrawal's sweep must run while a detached row holds the attributes"
    );
    assert!((before.0 - 1.0).abs() < f64::EPSILON && before.1 == 0);
    assert_eq!(timer_sweeps(), 1);
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn private_departure_arms_a_sweep_without_postponing_an_earlier_one() {
    use crate::manager::ATTR_INTERN_GC_INTERVAL;

    let now = tokio::time::Instant::now();
    for earlier in [None, Some(now + Duration::from_millis(10))] {
        let (mut manager, _tx) = at_private_seam();
        manager.attr_intern_gc_deadline = earlier;
        let sweeps = manager.attr_intern.sweeps;
        while manager.source_departure.is_some() {
            manager.advance_source_departure();
        }
        assert_eq!(
            manager.attr_intern_gc_deadline,
            Some(earlier.unwrap_or(now + ATTR_INTERN_GC_INTERVAL))
        );
        assert_eq!(manager.attr_intern.sweeps, sweeps, "the finish swept");
    }
}

#[tokio::test(start_paused = true)]
async fn private_departure_during_a_sweep_revisits_earlier_shards() {
    let (mut manager, _tx) = at_private_seam();
    let held = super::super::attr_intern::paged::populate(&mut manager, 32_000);
    manager.defer_attr_gc(4_096);
    manager.gc_attr_intern_on_timer();
    drop(held);
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }
    for _ in 0..32 {
        if manager.attr_intern_gc_deadline.is_none() {
            break;
        }
        manager.gc_attr_intern_on_timer();
    }
    assert_eq!(manager.attr_intern.len(), 0);
}

/// The finish event follows the peer's own routes, not its outbound cleanup.
#[tokio::test(start_paused = true)]
async fn departure_finish_event_depends_on_input_and_not_on_private_table_size() {
    use tracing::instrument::WithSubscriber;

    for had_input in [false, true] {
        for rows in [1, 4_096] {
            let metrics = BgpMetrics::new();
            let (tx, rx) = mpsc::channel(8);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
            let _writer = join(&mut manager, 0, Shape::Private);
            if had_input {
                manager.handle_update(
                    crate::manager::tests::lifecycle::test_session_routes_received(
                        member(0),
                        1,
                        vec![make_route(probe_prefix(), member_addr(0))],
                    ),
                );
                drain_route_chunks(&mut manager);
            }
            let _old = fill_private(&mut manager, member(0), rows);
            tx.try_send(down_member(0, 1)).unwrap();
            drop(tx);
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let end = async {
                tracing::callsite::rebuild_interest_cache();
                Box::pin(timed_actor(manager)).await
            }
            .with_subscriber(crate::manager::tests::CaptureSubscriber {
                level: tracing::Level::INFO,
                events: Arc::clone(&events),
            })
            .await;
            assert!(end.source_departure.is_none());
            let finished: Vec<_> = events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| {
                    event.0.get("message").map(String::as_str)
                        == Some("physical source departure setup poll")
                })
                .map(|event| event.0["peer"].clone())
                .collect();
            let expected = vec![member(0).to_string(); usize::from(had_input)];
            assert_eq!(finished, expected, "had_input={had_input} rows={rows}");
            // Only later pages are recorded, never cleanup in the teardown turn.
            let [input_pages, private_pages] = recorded_pages(&metrics);
            assert_eq!(input_pages, 0);
            assert_eq!(private_pages >= 4, rows > 1);
            assert_eq!(private_pages == 0, rows == 1);
        }
    }
}

/// An advertised table that holds no rows must not add a page to a live job.
/// Storage larger than the poll's allowance still has to be paged.
#[test]
fn an_empty_private_table_adds_a_page_only_for_storage_beyond_the_allowance() {
    for (past_rows, paged) in [(0, false), (1, false), (4_096, true)] {
        let metrics = BgpMetrics::new();
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
        let _survivor = join(&mut manager, 1, Shape::Private);
        let _departing = join(&mut manager, 0, Shape::Private);
        let input = (0..512)
            .map(|row| make_route(prefix(row), member_addr(0)))
            .collect();
        manager.handle_update(
            crate::manager::tests::lifecycle::test_session_routes_received(member(0), 1, input),
        );
        drain_route_chunks(&mut manager);
        let table = manager
            .adj_ribs_out
            .entry(member(0))
            .or_insert_with(|| AdjRibOut::new(member(0)));
        for row in 0..past_rows {
            table.insert(make_route(prefix(row), OTHER));
        }
        for row in 0..past_rows {
            table.withdraw(&Prefix::V4(prefix(row)), 0);
        }
        assert!(table.is_empty_all_families());
        take_retired_work();
        manager.handle_update(down_member(0, 1));
        assert!(manager.source_departure.is_some());
        assert!(!manager.adj_ribs_out.contains_key(&member(0)));
        assert!(take_retired_work() <= REGISTRATION_PAGE_SIZE);
        while manager.source_departure.is_some() {
            manager.advance_source_departure();
            assert!(take_retired_work() <= REGISTRATION_PAGE_SIZE);
        }
        let pages = recorded_pages(&metrics)[1];
        assert_eq!(pages > 0, paged, "past_rows={past_rows} pages={pages}");
    }
}

/// The inline page of an empty table can park its readiness owner. Merging the
/// table into the live job must still record that owner when it finishes.
#[tokio::test(start_paused = true)]
async fn an_inline_private_page_owner_survives_the_merge_into_a_live_job() {
    let (_tx, rx) = mpsc::channel(8);
    let (probe_tx, probe_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_readiness_queries(probe_rx);
    let _survivor = join(&mut manager, 1, Shape::Private);
    let _departing = join(&mut manager, 0, Shape::Private);
    let input = (0..512)
        .map(|row| make_route(prefix(row), member_addr(0)))
        .collect();
    manager.handle_update(
        crate::manager::tests::lifecycle::test_session_routes_received(member(0), 1, input),
    );
    drain_route_chunks(&mut manager);
    let table = manager
        .adj_ribs_out
        .entry(member(0))
        .or_insert_with(|| AdjRibOut::new(member(0)));
    for row in 0..4_096 {
        table.insert(make_route(prefix(row), OTHER));
    }
    for row in 0..4_096 {
        table.withdraw(&Prefix::V4(prefix(row)), 0);
    }
    // One probe, enqueued at the inline page's first boundary.
    let (reply, mut answer) = oneshot::channel();
    let reply = std::sync::Mutex::new(Some(reply));
    manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
        if stage == "peer_adj_out_retirement_before"
            && let Some(reply) = reply.lock().unwrap().take()
        {
            probe_tx
                .try_send(RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: tokio::time::Instant::now().into_std(),
                })
                .unwrap();
        }
    }));
    manager.replacement_readiness_receipts.clear();
    manager.handle_update(down_member(0, 1));
    assert!(manager.source_departure.is_some());
    assert!(answer.try_recv().unwrap().is_ok(), "inline page served it");
    assert!(
        !manager
            .replacement_readiness_receipts
            .iter()
            .any(|receipt| receipt.kind == ReadinessOwnerKind::Ingest && receipt.serviced == 1),
        "the inline page finished, so its owner never parked"
    );
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }
    let serviced: Vec<_> = manager
        .replacement_readiness_receipts
        .iter()
        .filter(|receipt| receipt.kind == ReadinessOwnerKind::Ingest)
        .map(|receipt| receipt.serviced)
        .collect();
    assert!(
        serviced.contains(&1),
        "the inline page's owner was dropped: {serviced:?}"
    );
}

/// Losing this peer's route selects an alternate its own policy denies, before
/// its registration is removed. The next session must report that denial again.
#[test]
fn departure_removes_denials_recorded_by_its_own_reselection() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = member(0);
    let denied = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let up = |session_id, sender| {
        let mut up = test_peer_up(peer, session_id, sender);
        let RibUpdate::PeerUp {
            export_policy,
            peer_asn,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *export_policy = Some(crate::manager::tests::update_groups::peer_context_chain());
        *peer_asn = 65_099;
        up
    };
    let (first, _first_rx) = mpsc::channel(8);
    manager.handle_update(up(1, first));
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let route = |source, preference| {
        let mut route = tagged(OTHER, 0, preference);
        route.prefix = Prefix::V4(denied);
        route.peer = source;
        route
    };
    manager.handle_update(
        crate::manager::tests::lifecycle::test_session_routes_received(
            peer,
            1,
            vec![route(peer, 200)],
        ),
    );
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(peer_v4(OTHER), 100)],
    ));
    drain_route_chunks(&mut manager);
    let best = |manager: &RibManager| manager.loc_rib.get(&Prefix::V4(denied)).unwrap().peer;
    let denials = |manager: &RibManager| {
        manager
            .route_event_history
            .iter()
            .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
            .count()
    };
    assert_eq!((best(&manager), denials(&manager)), (peer, 0));
    assert!(!manager.policy_filtered_routes.contains_key(&peer));

    manager.handle_update(down_member(0, 1));
    assert_eq!(best(&manager), peer_v4(OTHER));
    assert_eq!(denials(&manager), 1, "reselection must record the denial");
    assert!(
        !manager.policy_filtered_routes.contains_key(&peer),
        "the ended session left its last denial behind"
    );

    let (second, _second_rx) = mpsc::channel(8);
    manager.handle_update(up(2, second));
    assert_eq!(denials(&manager), 2, "the new session's denial was hidden");
}

thread_local! {
    static PENDING: Cell<fn(&RibManager) -> bool> = const { Cell::new(|_| false) };
    /// Whether the job was live, and the overdue work still pending, at the
    /// end of the last actor turn.
    static TURN: Cell<(bool, bool)> = const { Cell::new((false, false)) };
}

/// Run a private-only departure and make other work overdue at its first seam.
/// The work must wait at each later seam, then run without more time passing.
async fn overdue_work_waits_for_the_job(
    mut manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    overdue: Duration,
    pending: fn(&RibManager) -> bool,
    mut at_seam: impl FnMut(),
) {
    let _writer = join(&mut manager, 0, Shape::Private);
    let old = fill_private(&mut manager, member(0), 8 * 1_024);
    assert!(pending(&manager));
    tx.try_send(down_member(0, 1)).unwrap();
    PENDING.set(pending);
    TURN.set((false, false));
    manager.actor_turn_check = Some(|manager| {
        TURN.set((
            manager
                .source_departure
                .as_ref()
                .is_some_and(|job| job.private_only),
            PENDING.get()(manager),
        ));
    });
    let mut actor = Box::pin(timed_actor(manager));
    let (mut advanced, mut seams) = (false, 0);
    for _ in 0..128 {
        assert!(
            actor
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        let (live, pending) = TURN.get();
        if live && !advanced {
            tokio::time::advance(overdue).await;
            advanced = true;
        } else if live {
            assert!(pending, "overdue work ran during the departure");
            at_seam();
            seams += 1;
        }
    }
    assert!(seams >= 4, "the job ended after {seams} overdue seams");
    assert_eq!(old.strong_count(), 0);
    assert_eq!(TURN.get(), (false, false), "overdue work never ran");
}

/// GR, LLGR, refresh-window and selection expiry keep their deadlines but
/// fire only after a private-only job.
#[tokio::test(start_paused = true)]
async fn private_departure_holds_each_due_protocol_timer_until_it_ends() {
    let source = peer_v4(OTHER);
    let fixture = || {
        let (tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        register_test_peer(&mut manager, source, 0);
        manager.handle_update(announce(OTHER, probe_prefix()));
        drain_route_chunks(&mut manager);
        (manager, tx)
    };

    let (mut manager, tx) = fixture();
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 360,
        gr_families: vec![V4],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let gr = |manager: &RibManager| {
        // Starting expiry parks the sweep before it removes the route.
        assert!(manager.stale_expiry.is_none());
        manager.loc_rib.get(&Prefix::V4(probe_prefix())).is_some()
    };
    Box::pin(overdue_work_waits_for_the_job(
        manager,
        tx,
        Duration::from_secs(3),
        gr,
        || {},
    ))
    .await;

    let (mut manager, tx) = fixture();
    let mut end = crate::manager::tests::timer_cutoffs::llgr_end(OTHER);
    if let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut end {
        *session_id = 0;
    }
    manager.handle_update(end);
    let due = manager.next_llgr_deadline().expect("direct LLGR entry");
    Box::pin(overdue_work_waits_for_the_job(
        manager,
        tx,
        due - tokio::time::Instant::now(),
        gr,
        || {},
    ))
    .await;

    let (mut manager, tx) = fixture();
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer: source,
        session_id: 0,
        afi: V4.0,
        safi: V4.1,
    });
    let due = manager.next_refresh_deadline().expect("an open window");
    Box::pin(overdue_work_waits_for_the_job(
        manager,
        tx,
        due - tokio::time::Instant::now(),
        gr,
        || {},
    ))
    .await;

    let (manager, tx) = deferred_selection(Duration::from_secs(2));
    Box::pin(overdue_work_waits_for_the_job(
        manager,
        tx,
        Duration::from_secs(3),
        |manager| manager.selection_deferred(V4),
        || {},
    ))
    .await;
}

/// A receiver whose channel filled owes rows, or a whole resync. The tick falls
/// due during the job, and the rows go out only after the job.
#[tokio::test(start_paused = true)]
async fn private_departure_holds_owed_rows_and_a_dirty_resync_until_it_ends() {
    for dirty in [false, true] {
        let (tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        register_test_peer(&mut manager, peer_v4(OTHER), 0);
        let mut survivor = join(&mut manager, 1, Shape::Private);
        let mut sent = 0;
        while !manager.owes(member(1), V4) {
            manager.handle_update(announce(OTHER, prefix(sent)));
            drain_route_chunks(&mut manager);
            sent += 1;
            assert!(sent <= 512, "the survivor's channel never filled");
        }
        if dirty {
            manager.mark_outbound_dirty(member(1));
        }
        assert_eq!(manager.dirty_peers.contains(&member(1)), dirty);
        let mut table = BTreeSet::new();
        while let Ok(update) = survivor.try_recv().map(delivered) {
            table.extend(update.announce.iter().map(|route| route.prefix));
        }
        assert!(table.len() < sent as usize);
        Box::pin(overdue_work_waits_for_the_job(
            manager,
            tx,
            2 * crate::manager::DIRTY_RESYNC_INTERVAL,
            |manager| manager.dirty_peers.contains(&member(1)) || manager.owes(member(1), V4),
            || assert!(survivor.try_recv().is_err(), "a row passed the job"),
        ))
        .await;
        while let Ok(update) = survivor.try_recv().map(delivered) {
            table.extend(update.announce.iter().map(|route| route.prefix));
        }
        assert_eq!(table, expected_rows(sent));
    }
}

/// A receiver's ORF End-of-RIB cap falls due during a private-only job. Each
/// family's marker goes out exactly once, after the job.
#[tokio::test(start_paused = true)]
async fn an_orf_cap_during_a_private_departure_sends_one_end_of_rib_per_family() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    // A GR helper's second session: its initial End-of-RIB waits for the ORF table.
    let receiver = member(1);
    let mut output = None;
    for session_id in [1, 2] {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: receiver,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: vec![],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (outbound_tx, receiver_rx) = mpsc::channel(256);
        let mut up = test_peer_up(receiver, session_id, outbound_tx);
        let RibUpdate::PeerUp {
            sendable_families,
            negotiated_orf_recv,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = dual_stack_sendable();
        *negotiated_orf_recv = dual_stack_sendable();
        manager.handle_update(up);
        if session_id == 1 {
            manager.handle_update(RibUpdate::PeerDown {
                peer: receiver,
                session_id,
            });
            while manager.source_departure.is_some() {
                manager.advance_source_departure();
            }
        } else {
            output = Some(receiver_rx);
        }
    }
    let mut output = output.unwrap();
    let families = dual_stack_sendable();
    for &family in &families {
        assert!(manager.eor.behind_orf_table(receiver, family));
    }
    let mut markers = HashMap::<(Afi, Safi), usize>::new();
    let count = |output: &mut mpsc::Receiver<OutboundRouteUpdate>,
                 markers: &mut HashMap<(Afi, Safi), usize>| {
        while let Ok(update) = output.try_recv().map(delivered) {
            for &family in &update.end_of_rib {
                *markers.entry(family).or_default() += 1;
            }
        }
    };
    count(&mut output, &mut markers);
    assert!(markers.is_empty(), "the ORF hold released a marker early");
    Box::pin(overdue_work_waits_for_the_job(
        manager,
        tx,
        crate::manager::ORF_EOR_HOLD_CAP,
        |manager| manager.orf_eor_hold.contains_key(&member(1)),
        || assert!(output.try_recv().is_err(), "a marker passed the job"),
    ))
    .await;
    count(&mut output, &mut markers);
    let expected: HashMap<_, _> = families.into_iter().map(|family| (family, 1)).collect();
    assert_eq!(markers, expected);
}
