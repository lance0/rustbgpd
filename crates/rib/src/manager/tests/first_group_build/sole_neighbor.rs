//! A sole source has no group to build. A later neighbor does, in pages.

mod private_resend;

use super::*;
use crate::manager::slice_timing::group_work;

fn source(sole: bool) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    super::super::distribution_window::untimed_window(&mut manager);
    manager.first_group_build_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    let (tx, rx) = mpsc::channel(64);
    let mut up = test_peer_up(peer_v4(SOURCE), 0, tx);
    let RibUpdate::PeerUp {
        sole_neighbor,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sole_neighbor = sole;
    DUAL.as_slice().clone_into(sendable_families);
    manager.handle_update(up);
    finish(&mut manager);
    (manager, rx)
}

fn receive(manager: &mut RibManager, rows: Vec<Route>) {
    manager.handle_update(test_routes_received(peer_v4(SOURCE), rows));
    drain_route_chunks(manager);
}

fn reload(manager: &mut RibManager, denied: Prefix) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer: peer_v4(SOURCE),
        expected_registration: None,
        export_policy: Some(deny_prefixes_chain(&[denied])),
        reply,
    });
    response.try_recv().unwrap().unwrap();
    drain_resync_ticks(manager);
    assert!(!manager.resync_tick_pending());
}

fn count(name: &str) -> usize {
    group_work().get(name).copied().unwrap_or_default()
}

#[tokio::test]
async fn sole_neighbor_stages_no_own_rows_at_four_times_the_routes() {
    // The private reload threshold is at least one page plus one row.
    for per_family in [1024, 4096] {
        let (mut manager, mut rx) = source(true);
        let before = count("group_staged_key");
        let reloads = count("paged_private_reloads");
        let rows = initial_inventory(per_family);
        receive(
            &mut manager,
            rows.keys().map(|&p| route(p, SOURCE, 100)).collect(),
        );
        assert_eq!(manager.loc_rib.len(), rows.len());
        reload(&mut manager, prefixes(0)[0]);
        assert_eq!(count("group_staged_key") - before, 0, "{} rows", rows.len());
        assert_eq!(count("paged_private_reloads") - reloads, 1);
        assert!(manager.group_ribs.is_empty());
        assert_initial(&mut rx, &Inventory::new(), &DUAL).await;
        assert!(rx.try_recv().is_err(), "own rows were sent after the EOR");
    }
}

/// Include admission and the final turn, not just the middle pages. Each
/// visit and each row staged counts even when hidden from the receiver.
async fn longest_join(sole: bool) -> usize {
    let (mut manager, mut rx) = source(sole);
    let rows = initial_inventory(1500);
    receive(
        &mut manager,
        rows.keys().map(|&p| route(p, SOURCE, 100)).collect(),
    );
    assert_initial(&mut rx, &Inventory::new(), &DUAL).await;
    let total = || {
        [
            "first_group_discovery",
            "first_group_repairs",
            "group_staged_key",
            "initial_member_replay_visits",
            "initial_member_replay_units",
        ]
        .into_iter()
        .map(count)
        .sum::<usize>()
    };
    let sync = count("synchronous_group_builds");
    let staged = count("group_staged_key");
    let mut last = total();
    let mut second = join(&mut manager, receiver(1), 1, &DUAL);
    let (sent, mut delivered_pages) = mpsc::channel(64);
    let mut peak = 0;
    for _ in 0..128 {
        let now = total();
        peak = peak.max(now - last);
        last = now;
        // Release the latch and credit just as the transport would before
        // asking the registration owner for the next page.
        while let Ok(page) = second.try_recv() {
            sent.try_send(delivered(page)).unwrap();
        }
        manager.wake_initial_member_replay();
        if manager.pending_initial_registrations.is_empty()
            && manager.first_group_build.is_none()
            && !manager.is_initial_member_replay(receiver(1))
        {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert_eq!(count("synchronous_group_builds"), sync);
    assert_eq!(count("group_staged_key") - staged, rows.len());
    assert!(manager.grouped_member_of(receiver(1)).is_some());
    assert_eq!(manager.grouped_member_of(peer_v4(SOURCE)).is_none(), sole);
    drop(sent);
    assert_initial(&mut delivered_pages, &rows, &DUAL).await;
    peak
}

#[tokio::test]
async fn sole_neighbor_second_join_is_no_larger_than_an_ordinary_cold_build() {
    let control = longest_join(false).await;
    let candidate = longest_join(true).await;
    eprintln!("3000 rows: peak work per turn, cold {control}, after sole {candidate}");
    assert!(candidate > 0 && candidate <= control);
}

#[tokio::test]
async fn sole_neighbor_originated_routes_and_winner_changes_survive_a_live_join() {
    let (mut manager, mut rx) = source(true);
    assert_initial(&mut rx, &Inventory::new(), &DUAL).await;
    let [v4, v6] = prefixes(0);
    receive(&mut manager, vec![route(v4, SOURCE, 100)]);
    assert!(rx.try_recv().is_err());
    for prefix in [v4, v6] {
        inject_local(&mut manager, local_route(prefix, 300));
        let update = rx.try_recv().unwrap();
        assert_eq!(update.announce.len(), 1);
        assert_eq!(
            (update.announce[0].prefix, update.announce[0].peer),
            (prefix, PeerId::LOCAL)
        );
    }
    receive(&mut manager, vec![route(v4, SOURCE, 400)]);
    assert_eq!(
        rx.try_recv()
            .unwrap()
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![(v4, 0)]
    );
    receive(&mut manager, vec![route(v4, SOURCE, 50)]);
    assert_eq!(rx.try_recv().unwrap().announce[0].peer, PeerId::LOCAL);
    let mut second = join(&mut manager, receiver(1), 1, &DUAL);
    finish(&mut manager);
    let expected = Inventory::from([(v4, (PeerId::LOCAL, 300)), (v6, (PeerId::LOCAL, 300))]);
    assert_initial(&mut second, &expected, &DUAL).await;
    reload(&mut manager, v6);
    assert_eq!(
        rx.try_recv()
            .unwrap()
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![(v6, 0)]
    );
    assert!(manager.grouped_member_of(peer_v4(SOURCE)).is_none());
    assert!(second.try_recv().is_err());
    withdraw_local(&mut manager, v4);
    assert_eq!(
        rx.try_recv()
            .unwrap()
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![(v4, 0)]
    );
    assert_eq!(second.try_recv().unwrap().announce[0].peer, peer_v4(SOURCE));
}

/// A reconnect keeps the private export while the table is already full: of
/// the session's own retained routes, or of networks and injected routes.
#[tokio::test]
async fn sole_neighbor_first_table_goes_out_in_pages() {
    let (mut manager, _tx, expected) = fixture(1500);
    manager.initial_member_replays.min_routes = Some(1);
    manager.flush_poll_budget = Duration::ZERO;
    let started = count("paged_first_tables");
    let (tx, mut rx) = mpsc::channel(32);
    let mut up = test_peer_up(receiver(1), 1, tx);
    let RibUpdate::PeerUp {
        sole_neighbor,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sole_neighbor = true;
    DUAL.as_slice().clone_into(sendable_families);
    manager.handle_update(up);
    assert_eq!(count("paged_first_tables") - started, 1);
    let (sent, mut delivered_pages) = mpsc::channel(64);
    let mut peak = 0;
    for _ in 0..64 {
        let mut rows = 0;
        while let Ok(page) = rx.try_recv() {
            rows += page.announce.len();
            sent.try_send(delivered(page)).unwrap();
        }
        peak = peak.max(rows);
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
    assert!(!manager.resync_tick_pending());
    assert!((1..=crate::loc_rib::REGISTRATION_PAGE_SIZE).contains(&peak));
    drop(sent);
    assert_initial(&mut delivered_pages, &expected, &DUAL).await;
    assert_paced_fallbacks(&manager.metrics, &[]);
}
