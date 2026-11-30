//! Interactions between private table retirement and RIB commands.

use super::private_retirement_work::{down_member, fill_private, member};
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
fn finish_behind_head(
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

#[tokio::test(start_paused = true)]
async fn private_departure_fences_a_selection_release_triggered_by_end_of_rib() {
    let (tx, rx) = mpsc::channel(8);
    let source = peer_v4(OTHER);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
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
        peer_gr_families: vec![V4],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    register_test_peer(&mut manager, source, 11);
    assert!(manager.selection_deferred(V4));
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
        tx.try_send(down_member(index, 1)).unwrap();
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
