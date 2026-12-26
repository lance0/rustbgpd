//! A private rule must not add a unicast table walk to the commit turn.
use super::*;
use crate::manager::first_group_build::authoritative_reload_build_pages;
use crate::manager::slice_timing::checkpoint_count;
use rustbgpd_wire::{FlowSpecComponent, FlowSpecPrefix};

fn mixed_clients(rows: u32, clients: u8, rules: u32) -> (RibManager, Vec<Feed>) {
    let (mut manager, _tx, _) = fixture(0);
    manager.initial_dump_defer_min_routes = usize::MAX;
    manager.first_group_build_min_routes = usize::MAX;
    let prefix = |i| Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + i), 32);
    let routes = (0..rows)
        .map(|i| make_route_with_lp(prefix(i), SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
    drain_route_chunks(&mut manager);
    let mut input = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut input
    else {
        unreachable!()
    };
    for i in 0..rules {
        let mut rule = make_flowspec_route(SOURCE);
        rule.rule.components = vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
            prefix(i),
        ))];
        flowspec_announced.push(rule);
    }
    manager.handle_update(input);
    drain_route_chunks(&mut manager);
    let mut feeds = Vec::new();
    for n in 1..=clients {
        let (tx, mut rx) = mpsc::channel(1024);
        let mut up = test_peer_up(receiver(n), 1, tx);
        let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        else {
            unreachable!()
        };
        sendable_families.push((Afi::Ipv4, Safi::FlowSpec));
        manager.handle_update(up);
        let (mut routes_seen, mut rules_seen) = (0, 0);
        while let Ok(update) = rx.try_recv() {
            routes_seen += update.announce.len();
            rules_seen += update.flowspec_announce.len();
        }
        assert_eq!((routes_seen, rules_seen), (rows as usize, rules as usize));
        feeds.push(rx);
    }
    assert!(manager.dirty_peers.is_empty());
    manager.first_group_build_min_routes = 1;
    (manager, feeds)
}

fn check_rows(feeds: &mut [Feed], rows: u32, rules: u32) {
    for feed in feeds {
        let mut routes_seen = 0;
        let mut rules_seen = 0;
        while let Ok(update) = feed.try_recv() {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            assert_eq!(update.flowspec_withdraw, []);
            assert!(update.announce.iter().all(|row| row.communities() == [NEW]));
            assert!(
                update
                    .flowspec_announce
                    .iter()
                    .all(|row| row.communities() == [NEW])
            );
            routes_seen += update.announce.len();
            rules_seen += update.flowspec_announce.len();
        }
        assert_eq!((routes_seen, rules_seen), (rows as usize, rules as usize));
    }
}

#[test]
fn flowspec_reload_bounds_peak_unicast_work_per_step() {
    let full = std::env::var_os("FLOWSPEC_WORK_FULL").is_some();
    for (rows, clients) in [(32_000, 8), (32_000, 32), (128_000, 8), (128_000, 32)] {
        if !full && (rows, clients) != (32_000, 8) {
            continue;
        }
        let (mut manager, mut feeds) = mixed_clients(rows, clients, 1);
        let (op, mut reply) = command(&community_chain(NEW), false, clients);
        let pages = authoritative_reload_build_pages();
        let before = counters();
        let mut last = checkpoint_count();
        manager.handle_update(op);
        let acceptance = checkpoint_count() - last;
        assert!(
            manager.accepted_reload_build(),
            "{rows} × {clients}: synchronous reload"
        );
        let visits = |count: &Counts| count.discovery + count.repairs + count.sync_rows;
        let mut previous = visits(&counters());
        let mut peak_scan = previous - visits(&before);
        let mut peak = acceptance;
        let mut commit = 0;
        while manager.accepted_reload_build() {
            last = checkpoint_count();
            manager.advance_first_group_build();
            commit = checkpoint_count() - last;
            peak = peak.max(commit);
            let scanned = visits(&counters());
            peak_scan = peak_scan.max(scanned - previous);
            previous = scanned;
        }
        assert!(reply.received());
        let pages = authoritative_reload_build_pages() - pages;
        let after = counters();
        assert_eq!(after.staged - before.staged, rows as usize);
        assert_eq!(after.sync_rows, before.sync_rows);
        assert_eq!(after.retired_sync, before.retired_sync);
        assert!(pages >= (rows as usize).div_ceil(PAGE));
        eprintln!(
            "rows={rows} clients={clients} pages={pages} peak_scan={peak_scan} acceptance={acceptance} peak={peak} commit={commit}"
        );
        assert!(
            peak_scan > 0 && peak_scan <= PAGE,
            "{peak_scan} unicast visits"
        );
        // Includes the per-client rule pass, writer reservations and proof work.
        assert!(peak <= 16 * PAGE, "{peak} checkpoints in a turn");
        assert_paced_fallbacks(&manager.metrics, &[]);
        check_rows(&mut feeds, rows, 1);
    }
}

/// A client whose only refused route is a `FlowSpec` rule adds no index of the
/// announced unicast routes to the last turn of a reload.
#[test]
fn a_refused_rule_indexes_no_unicast_route() {
    use crate::manager::tests::exportability::MockExactExportEncoder;
    use crate::update::ExactExportKey;

    let indexed = || {
        crate::manager::slice_timing::group_work()
            .get("reserved_index")
            .copied()
            .unwrap_or(0)
    };
    let final_poll = |refuse: bool| {
        let (mut manager, _tx, _) = fixture(1500);
        let peer = receiver(1);
        let rule = make_flowspec_route(SOURCE);
        let key = ExactExportKey::FlowSpec(rule.selection_key());
        let encoder = MockExactExportEncoder::accepting(1);
        if refuse {
            encoder.set_profile(2, [key.clone()]);
        }
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder,
        });
        let mut rx = join(
            &mut manager,
            peer,
            1,
            &[DUAL[0], (Afi::Ipv4, Safi::FlowSpec)],
        );
        super::super::finish(&mut manager);
        while rx.try_recv().is_ok() {}
        let mut input = test_routes_received(peer_v4(SOURCE), vec![]);
        let RibUpdate::RoutesReceived {
            flowspec_announced, ..
        } = &mut input
        else {
            unreachable!()
        };
        flowspec_announced.push(rule);
        manager.handle_update(input);
        drain_route_chunks(&mut manager);
        while rx.try_recv().is_ok() {}
        assert_eq!(
            manager.adj_ribs_out[&peer].flowspec_len(),
            usize::from(!refuse)
        );
        if refuse {
            let records = &manager.peer_unexportable[&peer];
            assert_eq!(records.len(), 1);
            assert!(records.contains(&key));
        }
        assert!(manager.dirty_peers.is_empty());

        let (op, mut reply) = command(&community_chain(NEW), false, 1);
        manager.handle_update(op);
        assert!(manager.accepted_reload_build());
        for _ in 0..64 {
            let before = indexed();
            manager.advance_first_group_build();
            if !manager.accepted_reload_build() {
                let work = indexed() - before;
                assert!(reply.received());
                assert_paced_fallbacks(&manager.metrics, &[]);
                check_rows(std::slice::from_mut(&mut rx), 1500, u32::from(!refuse));
                return work;
            }
        }
        panic!("mixed reload did not finish");
    };
    let ordinary = final_poll(false);
    assert_eq!(ordinary, 0);
    assert_eq!(final_poll(true), ordinary, "announced routes indexed");
}
