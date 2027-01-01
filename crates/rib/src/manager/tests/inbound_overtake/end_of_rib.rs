//! A unicast End-of-RIB can withdraw stale paths without naming them.

use super::*;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::manager::tests::paced_selection_release::{SOURCE, gated_source};
use crate::manager::tests::selection_deferral_rtc_join::connect;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

fn marker(peer: Ipv4Addr, session_id: u64, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(peer),
        session_id,
        afi,
        safi,
    }
}

#[tokio::test(start_paused = true)]
async fn only_another_peers_unicast_marker_can_be_passed() {
    for family in [V4, V6] {
        Box::pin(assert_fifo(
            "own marker",
            vec![marker(OTHER, 0, family)],
            rows(OTHER, 10, 1),
        ))
        .await;
        let (tx, manager, log) = fleet(1, 0);
        let queue = vec![marker(source(0), 0, family), rows(OTHER, 10, 1)];
        let (manager, order) = Box::pin(run(tx, manager, &log, queue)).await;
        assert_eq!(position(&order, 1), 0, "{family:?}: {order:?}");
        assert_eq!(overtakes(&manager), [("receive".to_owned(), 1.0)]);
    }
}

#[tokio::test(start_paused = true)]
async fn another_familys_marker_closes_the_lane() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for safi in [Safi::MplsVpn, Safi::FlowSpec, Safi::FlowSpecVpn] {
            Box::pin(assert_fifo(
                &format!("{afi:?}/{safi:?}"),
                vec![marker(source(0), 0, (afi, safi))],
                rows(OTHER, 10, 1),
            ))
            .await;
        }
    }
}

/// A parked marker fences every prefix its peer holds. Once it is handled,
/// an UPDATE for another of those prefixes can pass again.
#[tokio::test(start_paused = true)]
async fn a_handled_marker_no_longer_fences_its_peers_prefixes() {
    let (tx, mut manager, log) = fleet(3, 0);
    manager.handle_update(rows(source(0), 10, 2));
    drain_route_chunks(&mut manager);
    log.lock().unwrap().clear();
    tx.try_send(marker(source(0), 0, V4)).unwrap();
    tx.try_send(rows(source(1), 500, 17)).unwrap();
    tx.try_send(rows(OTHER, 10, 1)).unwrap();
    // The marker is counted and refuses the first UPDATE, then leaves.
    assert!(manager.drain_primary_unit(false).is_some());
    assert_eq!(manager.parked.len(), 3);
    assert!(manager.drain_primary_unit(false).is_some());
    assert_eq!(manager.parked.len(), 2);
    assert_eq!(log.lock().unwrap().len(), 1);

    tx.try_send(rows(source(2), 11, 1)).unwrap();
    let Overtake::Admit(passed) = manager.take_overtake(RibInboundOvertakeSeam::Drain) else {
        panic!("the handled marker still fences its peer's prefixes");
    };
    assert_eq!(passed.session_peer(), Some(peer_v4(source(2))));
}

#[tokio::test(start_paused = true)]
async fn stale_sweep_blocks_a_competing_update_but_not_an_independent_one() {
    let from = source(0);
    let peer = peer_v4(from);
    for llgr in [false, true] {
        for overlaps in [true, false] {
            let (tx, mut manager, log) = fleet(1, 2);
            manager.handle_update(rows(from, 10, 1));
            drain_route_chunks(&mut manager);
            manager.handle_update(gr_with_llgr(peer, 120, vec![V4], vec![V4], 3600));
            if llgr {
                manager.sweep_gr_stale(peer);
            }
            manager.handle_update(registering_peer_up(peer, 1));
            let key = Prefix::V4(prefix(10));
            let old = manager.ribs[&peer].iter_prefix(&key).next().unwrap();
            assert_eq!((old.is_stale, old.status.is_llgr_stale()), (!llgr, llgr));
            let index = if overlaps { 10 } else { 11 };
            let queue = vec![marker(from, 1, V4), rows(OTHER, index, 1)];
            let (manager, order) = Box::pin(run(tx, manager, &log, queue)).await;
            assert_eq!(
                position(&order, 1),
                usize::from(overlaps),
                "llgr={llgr}: {order:?}"
            );
            assert!(
                manager
                    .ribs
                    .get(&peer)
                    .is_none_or(crate::adj_rib_in::AdjRibIn::is_empty)
            );
            let best = manager.loc_rib.get(&Prefix::V4(prefix(index))).unwrap();
            assert_eq!(best.peer, peer_v4(OTHER));
            assert_eq!(manager.loc_rib.len(), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_topology_suppliers_unicast_marker_still_fences_every_prefix() {
    let (tx, mut manager, log) = fleet(1, 0);
    let peer = peer_v4(source(0));
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        peer,
        session_id: 0,
        announced: crate::orr::fixtures::square_topology(source(0)),
        withdrawn: vec![],
    });
    assert!(manager.ribs[&peer].bgpls_len() > 0);
    let queue = vec![marker(source(0), 0, V4), rows(OTHER, 10, 1)];
    let (manager, order) = Box::pin(run(tx, manager, &log, queue)).await;
    assert_eq!(position(&order, 1), 1, "{order:?}");
    assert_eq!(overtakes(&manager), []);
}

#[tokio::test(start_paused = true)]
async fn selection_closes_the_lane_before_and_after_arming_in_any_family() {
    let waiter = source(1);
    for family in [V4, V6, (Afi::L2Vpn, Safi::Evpn)] {
        let (tx, manager, _) = fleet(1, 0);
        let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer_v4(waiter).into(),
                families: vec![family],
            }],
        });
        // For IPv4 the marker itself releases selection. Otherwise even a
        // hold in a different family stops an unrelated IPv4 overtake.
        let head = if family == V4 {
            marker(waiter, 1, V4)
        } else {
            marker(source(0), 0, V4)
        };
        tx.try_send(head).unwrap();
        tx.try_send(rows(OTHER, 90, 1)).unwrap();
        let closed = |manager: &mut RibManager| {
            assert!(matches!(
                manager.take_overtake(RibInboundOvertakeSeam::Drain),
                Overtake::Keep
            ));
            assert_eq!(manager.parked.len(), 0);
        };
        closed(&mut manager);
        let head = manager.rx.try_recv().unwrap();
        let update = manager.rx.try_recv().unwrap();
        let _rx = connect(&mut manager, waiter, 1, &[family], &[family]);
        assert!(manager.selection_deferred(family));
        tx.try_send(head).unwrap();
        tx.try_send(update).unwrap();
        closed(&mut manager);
    }
}

#[tokio::test(start_paused = true)]
async fn the_last_waiters_release_keeps_the_lane_closed_until_it_finishes() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = gated_source(rx);
    let routes = (0..32).map(|n| make_route(prefix(n), SOURCE)).collect();
    manager.handle_update(test_session_routes_received(peer_v4(SOURCE), 1, routes));
    drain_route_chunks(&mut manager);
    assert_eq!(manager.ribs[&peer_v4(SOURCE)].len(), 32);
    manager.handle_update(marker(SOURCE, 1, V4));
    assert!(manager.unicast_release_runnable());
    assert!(!manager.selection_deferred(V4));
    assert!(manager.selection_convergence_held(V4));

    // Another marker arrives while the first is still releasing.
    tx.try_send(marker(source(0), 0, V4)).unwrap();
    tx.try_send(rows(OTHER, 90, 1)).unwrap();
    assert!(matches!(
        manager.take_overtake(RibInboundOvertakeSeam::Drain),
        Overtake::Keep
    ));
    assert_eq!(manager.parked.len(), 0);
    drain_unicast_release(&mut manager);
    assert!(matches!(
        manager.take_overtake(RibInboundOvertakeSeam::Drain),
        Overtake::Admit(_)
    ));
}
