//! Clients already established when the first awaited source returns.

use super::*;

pub(super) fn early_client(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 10 + n)
}

fn held(rows: u32, clients: u8) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(SOURCE).into(),
                families: vec![V4],
            }],
        });
    let clients = (0..clients)
        .map(|n| {
            let address = early_client(n);
            let (up, mut rx) = client_up(address, &[V4]);
            manager.handle_update(up);
            assert!(manager.grouped_member_of(peer_v4(address)).is_some());
            assert_eq!(rx.try_recv().unwrap().end_of_rib, [V4]);
            rx
        })
        .collect();
    for event in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        manager.handle_update(event);
    }
    assert!(manager.selection_deferred(V4));
    manager.handle_update(update(SOURCE, v4_rows(rows)));
    drain_route_chunks(&mut manager);
    (manager, clients)
}

fn proof_visits() -> usize {
    crate::manager::slice_timing::group_work()
        .get("admitted_proof_visits")
        .copied()
        .unwrap_or(0)
}

#[test]
fn early_client_proof_work_is_bounded_by_the_release_page() {
    let peaks = [4_096, 16_384].map(|rows| {
        let (mut manager, mut clients) = held(rows, 1);
        let mut wire = Wire::default();
        let mut peak = 0;
        let mut before = proof_visits();
        manager.handle_update(end_of_rib(SOURCE, V4));
        loop {
            let after = proof_visits();
            peak = peak.max(after - before);
            before = after;
            while let Ok(update) = clients[0].try_recv() {
                wire.take(&update);
            }
            if !manager.unicast_release_runnable() {
                break;
            }
            manager.advance_unicast_release();
        }
        assert_eq!(wire.rows.len(), rows as usize);
        assert_eq!(wire.repeats, 0);
        assert_eq!(wire.markers, []);
        assert!(peak > 0 && wire.largest < rows as usize);
        eprintln!(
            "{rows} routes: {peak} proof visits at most, page {}",
            wire.largest
        );
        (peak, wire.largest)
    });
    for (work, page) in peaks {
        assert!(work <= 32 * page, "visits and page widths: {peaks:?}");
    }
}

// The sources differ in peer and next hop; the replacement changes only its next hop.
pub(super) type Table = BTreeMap<(Prefix, u32), (PeerId, IpAddr)>;

fn receive(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, table: &mut Table) -> usize {
    let mut markers = 0;
    while let Ok(batch) = rx.try_recv() {
        for key in batch.unicast_withdrawals() {
            assert!(table.remove(key).is_some(), "withdrew unsent {key:?}");
        }
        for row in batch.announce.iter() {
            table.insert((row.prefix, row.path_id), (row.peer, row.next_hop));
        }
        markers += batch.end_of_rib.len();
    }
    markers
}

#[test]
fn early_clients_match_a_fresh_table_after_mid_release_changes() {
    const ROWS: u32 = 4_096;
    let (mut manager, mut clients) = held(ROWS, 2);
    manager.handle_update(end_of_rib(SOURCE, V4));
    while clients[0].is_empty() || manager.release_delivery_pending() {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
    }

    let mut tables = [Table::new(), Table::new()];
    for (rx, table) in clients.iter_mut().zip(&mut tables) {
        assert_eq!(receive(rx, table), 0);
    }
    assert_eq!(tables[0], tables[1]);
    assert!(tables[0].len() < ROWS as usize);
    let mut keys = tables[0].keys().copied();
    let removed = keys.next().unwrap();
    let changed = keys.next().unwrap();
    let Prefix::V4(prefix) = changed.0 else {
        unreachable!()
    };

    // Both clients hold the affected rows. Only the first misses the delta.
    let full = peer_v4(early_client(0));
    let writer = manager.outbound_peers[&full].clone();
    let blocked = writer.try_reserve_many(writer.max_capacity()).unwrap();
    let mut replacement = make_route(prefix, SOURCE);
    let next_hop = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    replacement.next_hop = next_hop;
    let mut delta = update(SOURCE, vec![replacement]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut delta else {
        unreachable!()
    };
    withdrawn.push(removed);
    manager.handle_update(delta);
    drain_route_chunks(&mut manager);

    // A second source and a new receiver join before the remaining pages.
    let second = Ipv4Addr::new(192, 0, 2, 4);
    register_test_peer(&mut manager, peer_v4(second), 1);
    let extra = make_indexed_route(ROWS, second);
    let added = (extra.prefix, extra.path_id);
    manager.handle_update(update(second, vec![extra]));
    drain_route_chunks(&mut manager);
    let (up, mut late) = client_up(early_client(2), &[V4]);
    manager.handle_update(up);
    assert!(manager.unicast_release_runnable());
    drain_unicast_release(&mut manager);
    assert!(manager.dirty_peers.contains(&full));
    drop(blocked);
    drain_resync_ticks(&mut manager);
    assert!(!manager.dirty_peers.contains(&full));

    let (up, mut fresh) = client_up(early_client(3), &[V4]);
    manager.handle_update(up);
    let mut expected = Table::new();
    assert_eq!(receive(&mut fresh, &mut expected), 1);
    assert_eq!(expected.len(), ROWS as usize);
    assert!(!expected.contains_key(&removed));
    assert_eq!(expected[&changed].1, next_hop);
    assert_eq!(expected[&added].0, peer_v4(second));
    for (rx, table) in clients.iter_mut().zip(&mut tables) {
        assert_eq!(receive(rx, table), 0);
        assert_eq!(*table, expected);
    }
    let mut joined = Table::new();
    assert_eq!(receive(&mut late, &mut joined), 1);
    assert_eq!(joined, expected);
}

/// Half of the held routes are out when a new client connects. Its record
/// starts with that half and grows by a page at a time after that.
#[test]
fn proof_work_of_a_client_joining_mid_release_is_bounded_by_the_page() {
    let peaks = [4_096, 16_384].map(|rows| {
        let (mut manager, mut clients) = held(rows, 1);
        manager.initial_member_replays.min_routes = Some(1);
        let mut early = Table::new();
        manager.handle_update(end_of_rib(SOURCE, V4));
        while early.len() < rows as usize / 2 || manager.release_delivery_pending() {
            assert!(manager.unicast_release_runnable());
            manager.advance_unicast_release();
            receive(&mut clients[0], &mut early);
        }
        let (up, mut late) = client_up(early_client(1), &[V4]);
        manager.handle_update(up);
        let mut peak = 0;
        while manager.unicast_release_runnable() {
            let before = proof_visits();
            manager.advance_unicast_release();
            peak = peak.max(proof_visits() - before);
        }
        // The half that it lacks goes out in pages.
        manager.resync_dirty_peers_bounded();
        let late_peer = peer_v4(early_client(1));
        assert!(manager.is_initial_member_replay(late_peer));
        let mut joined = Table::new();
        let mut markers = receive(&mut late, &mut joined);
        for _ in 0..200 {
            manager.wake_initial_member_replay();
            let before = proof_visits();
            manager.service_initial_member_replay();
            peak = peak.max(proof_visits() - before);
            markers += receive(&mut late, &mut joined);
        }
        assert!(!manager.is_initial_member_replay(late_peer));
        receive(&mut clients[0], &mut early);
        assert_eq!((joined.len(), markers), (rows as usize, 1));
        assert_eq!(joined, early);
        peak
    });
    // Both clients take a page of the release in one turn.
    assert!(peaks[1] <= 2 * peaks[0], "record visits {peaks:?}");
}
