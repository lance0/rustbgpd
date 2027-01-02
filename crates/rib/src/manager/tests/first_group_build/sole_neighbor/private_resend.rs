//! The receiver started alone. Half the table is its own, half must go out.

use super::*;
use crate::manager::slice_timing::checkpoints;

fn work() -> usize {
    checkpoints().values().sum()
}

fn longest_turns(routes: u32) -> [usize; 3] {
    let (mut manager, mut rx) = source(true);
    let peer = peer_v4(SOURCE);
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    while rx.try_recv().is_ok() {}
    manager.flush_poll_budget = Duration::ZERO;
    // Start at the recovery tick. The history fixture drives the actual cap
    // eviction and checks the stale rows missing from this inventory.
    manager.mark_outbound_dirty(peer);
    manager.owed_row_evicted.insert(peer);
    for (address, start) in [(SOURCE, 0), (OTHER, routes / 2)] {
        let rows = (start..start + routes / 2)
            .map(|i| {
                let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + i), 32));
                route(prefix, address, 100)
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(address), rows));
        drain_route_chunks(&mut manager);
    }
    assert_eq!(manager.loc_rib.len(), routes as usize);
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(manager.owed_row_evicted.contains(&peer));
    let mut peaks = [0; 3];
    for (trigger, peak) in peaks.iter_mut().enumerate() {
        let mut before = work();
        if trigger != 0 {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(if trigger == 1 {
                RibUpdate::RefreshPeerOutbound {
                    peer,
                    reply,
                    done: None,
                }
            } else {
                RibUpdate::OperatorRefreshOutbound { peer, reply }
            });
            result.try_recv().unwrap().unwrap();
        }
        let mut sent = 0;
        for _ in 0..4096 {
            *peak = (*peak).max(work() - before);
            while let Ok(page) = rx.try_recv() {
                sent += page.announce.len();
            }
            if !manager.resync_tick_pending() {
                break;
            }
            before = work();
            manager.resync_dirty_peers_bounded();
        }
        assert!(!manager.resync_tick_pending());
        assert_eq!(sent, routes as usize / 2, "trigger {trigger}");
    }
    peaks
}

#[test]
fn sole_private_resend_turn_work_is_flat_from_50k_to_200k() {
    let small = longest_turns(50_000);
    let large = longest_turns(200_000);
    eprintln!("peak checkpoints [eviction, gshut, refresh-out]: {small:?} -> {large:?}");
    for (a, b) in small.into_iter().zip(large) {
        assert!(a > 0 && b > 0 && b <= 2 * a, "{a} -> {b}");
    }
}
