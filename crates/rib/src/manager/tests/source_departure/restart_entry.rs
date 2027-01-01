//! Direct LLGR forces a real change at every prefix. Ordinary GR does not.

use super::*;
use crate::manager::slice_timing::group_work;

fn register(
    manager: &mut RibManager,
    address: Ipv4Addr,
    pcb: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: ReusableExactExportEncoder::new(u64::from(u32::from(address)), 1),
    });
    let (tx, rx) = mpsc::channel(256);
    let mut up = test_peer_up(peer, 0, tx);
    let RibUpdate::PeerUp {
        per_client_best, ..
    } = &mut up
    else {
        unreachable!()
    };
    *per_client_best = pcb;
    manager.handle_update(up);
    let gid = manager.grouped_member_of(peer).expect("grouped receiver");
    assert_eq!(manager.grouped_member_of(peer_v4(SOURCE)), Some(gid));
    assert_eq!(manager.group_ribs[&gid].per_client_best, pcb);
    rx
}

fn read_rows(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, source: Ipv4Addr, seen: &mut [bool]) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        assert!(update.unicast_withdrawals().next().is_none());
        for route in update.announce.iter() {
            assert_ne!(update.announce_source_exclusion, Some(route.peer));
            assert_eq!(
                (route.peer, route.next_hop),
                (peer_v4(source), IpAddr::V4(source))
            );
            assert!(!route.is_stale);
            let Prefix::V4(key) = route.prefix else {
                panic!("unexpected family")
            };
            let index = u32::from(key.addr) - u32::from(prefix(0).addr);
            assert_eq!(key, prefix(index));
            assert!(
                !std::mem::replace(&mut seen[index as usize], true),
                "duplicate {key}"
            );
        }
    }
}

async fn takeover(clients: u8, rows: u32, pcb: bool) -> [usize; 2] {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    let mut sources = [SOURCE, OTHER].map(|addr| register(&mut manager, addr, pcb));
    let mut writers: Vec<_> = (1..=clients)
        .map(|i| {
            let rx = register(&mut manager, Ipv4Addr::new(192, 0, 2, i), pcb);
            (rx, vec![false; rows as usize])
        })
        .collect();
    for (source, preference) in [(SOURCE, 200), (OTHER, 100)] {
        let template = make_route_with_lp(prefix(0), source, preference);
        let routes = (0..rows)
            .map(|i| Route {
                prefix: Prefix::V4(prefix(i)),
                ..template.clone()
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(source), routes));
        drain_route_chunks(&mut manager);
    }
    for (rx, seen) in &mut writers {
        read_rows(rx, SOURCE, seen);
        assert!(seen.iter().all(|&sent| sent));
        seen.fill(false);
    }
    for rx in &mut sources {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    assert!(manager.dirty_peers.is_empty());

    // Include dispatch itself. Count every selection submission in a poll,
    // not just the largest individual batch a poll happened to process.
    let staged = || group_work().get("group_staged_key").copied().unwrap_or(0);
    let mut before = staged();
    INPUT_WORK.set([0; 2]);
    let mut total = [0; 2];
    let mut peak = [0; 2];
    let mut restart = super::super::timer_cutoffs::llgr_end(SOURCE);
    let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut restart else {
        unreachable!()
    };
    *session_id = 0;
    tx.try_send(restart).unwrap();
    drop(tx);
    let mut actor = Box::pin(manager.run_actor());
    let end = poll_fn(|cx| {
        let result = actor.as_mut().poll(cx);
        let after = staged();
        let selected = INPUT_WORK.replace([0; 2])[1];
        for (i, work) in [selected, after - before].into_iter().enumerate() {
            total[i] += work;
            peak[i] = peak[i].max(work);
        }
        before = after;
        for (rx, seen) in &mut writers {
            read_rows(rx, OTHER, seen);
        }
        for rx in &mut sources {
            while rx.try_recv().map(delivered).is_ok() {}
        }
        result
    })
    .await;
    assert!(end.dirty_peers.is_empty());
    assert_eq!(
        end.ribs[&peer_v4(SOURCE)]
            .iter()
            .filter(|route| route.status.is_llgr_stale())
            .count(),
        rows as usize
    );
    for i in 0..rows {
        let best = end.loc_rib.get(&Prefix::V4(prefix(i))).unwrap();
        assert_eq!(best.peer, peer_v4(OTHER));
        assert!(!best.is_stale);
    }
    for (_, seen) in writers {
        assert!(seen.into_iter().all(|sent| sent), "missing replacement");
    }
    assert_eq!(
        total, [rows as usize; 2],
        "one shared group, every winner changed"
    );
    peak
}

async fn check_restart_entry(pcb: bool) {
    let mut results = Vec::new();
    for clients in [8, 32] {
        for rows in [4096, 16_384] {
            results.push((clients, rows, takeover(clients, rows, pcb).await));
        }
    }
    assert!(
        results
            .iter()
            .all(|(_, _, peak)| peak.iter().all(|&n| n <= ROUTES_RECEIVED_CHUNK_SIZE)),
        "GR entry clients, rows, peak [selected, staged] per actor poll: {results:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn single_best_backup_takeover_bounds_selection_and_staging() {
    check_restart_entry(false).await;
}

#[tokio::test(start_paused = true)]
async fn per_client_best_backup_takeover_bounds_selection_and_staging() {
    check_restart_entry(true).await;
}
