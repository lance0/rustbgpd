use super::*;
use crate::manager::tests::selection_deferral_dirty_rtbh::{
    WAITER, connect, manager_with_dormant_waiter,
};

const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);
const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 82);

fn check(m: &mut RibManager, peer: PeerId, wire: &Received, cap: usize) {
    assert!(!m.dirty_peers.contains(&peer));
    assert_eq!(&advertised(m, peer), wire);
    for (slot, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
        let count = wire
            .keys()
            .filter(|(p, _)| matches!(p, Prefix::V4(_)) == (slot == 0))
            .count();
        assert!(count <= cap);
        assert_eq!(m.outbound_prefix_limit_rows(peer)[slot].usage, count as u64);
        assert!(!rebuilding(m, peer, afi));
    }
}

#[test]
fn first_limit_after_private_rejoin_charges_unchanged_rows() {
    let (_tx, input) = mpsc::channel(16);
    let mut m = RibManager::new(input, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(TARGET);
    let source = peer_v4(IP);
    let mut rx = register_peer(&mut m, peer);
    let mut wire = Received::new();
    let slow = |m: &mut RibManager, slow| {
        m.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow,
        });
    };
    slow(&mut m, true);
    assert!(m.grouped_member_of(peer).is_none());
    let routes = |first, end| {
        (first..end)
            .map(|n| make_route_with_lp(prefix(n), IP, 100))
            .collect()
    };
    announce(&mut m, source, routes(0, 5));
    receive(&mut rx, &mut wire);
    assert_eq!(wire.len(), 5);
    let full = fill_writer(&m, peer);
    m.pending_group_admitted.set_test_peer_limit(0);
    slow(&mut m, false);
    assert!(m.grouped_member_of(peer).is_some());
    assert!(m.group_recovery_fallback(peer).is_some());
    assert_eq!(m.pending_regroup_baseline[&peer].unicast.len(), 5);
    prepare(&mut m, 1, limit_config(&[(peer, Some(5), None)], &[])).unwrap();
    apply(&mut m, 1, true).unwrap();
    drop(full);
    m.distribute_resync_request();
    drain_resync_ticks(&mut m);
    receive(&mut rx, &mut wire);
    check(&mut m, peer, &wire, 5);
    announce(&mut m, source, routes(5, 15));
    receive(&mut rx, &mut wire);
    assert_eq!(wire.len(), 5);
    check(&mut m, peer, &wire, 5);
    withdraw(
        &mut m,
        source,
        (0..15).map(|n| (Prefix::V4(prefix(n)), 0)).collect(),
    );
    drain_resync_ticks(&mut m);
    receive(&mut rx, &mut wire);
    assert_eq!(wire.len(), 0);
    check(&mut m, peer, &wire, 5);
}

#[test]
fn first_limit_resync_settles_despite_unrelated_ipv6_hold() {
    let family = (Afi::Ipv6, Safi::Unicast);
    let waiter = peer_v4(WAITER);
    let peer = peer_v4(TARGET);
    for (dual, preexisting) in [(false, false), (true, false), (true, true)] {
        let (_tx, input) = mpsc::channel(16);
        let mut m = RibManager::new(input, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![family],
                }],
            });
        let families = if dual {
            dual_stack_sendable()
        } else {
            ipv4_sendable()
        };
        let mut rx = register_peer_with_families(&mut m, peer, &families);
        let mut wire = Received::new();
        if preexisting {
            let ip = Ipv6Addr::LOCALHOST;
            announce(
                &mut m,
                PeerId::from_addr(ip.into()),
                source_v6_routes(ip, &[1]),
            );
            receive(&mut rx, &mut wire);
            assert_eq!(wire.len(), 1);
        }
        m.pending_group_admitted.set_test_peer_limit(0);
        m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: waiter,
            session_id: 83,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_gr_families: vec![family],
            peer_enhanced_refresh: false,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (tx, _waiter) = mpsc::channel(64);
        let mut up = registration_with_sender(waiter, 83, tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![family];
        }
        m.handle_update(up);
        let full = fill_writer(&m, peer);
        announce(&mut m, peer_v4(IP), source_routes(IP, &[1, 2]));
        assert!(m.dirty_peers.contains(&peer) && m.group_recovery_fallback(peer).is_some());
        prepare(&mut m, 1, limit_config(&[(peer, Some(3), Some(3))], &[])).unwrap();
        apply(&mut m, 1, true).unwrap();
        drop(full);
        m.distribute_resync_request();
        drain_resync_ticks(&mut m);
        receive(&mut rx, &mut wire);
        assert!(m.selection_deferred(family));
        if !m.dirty_peers.contains(&peer) {
            check(&mut m, peer, &wire, 3);
        }
        m.handle_update(RibUpdate::EndOfRib {
            peer: waiter,
            session_id: 83,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), 2 + usize::from(preexisting));
        check(&mut m, peer, &wire, 3);
    }
}

#[test]
fn first_limit_during_held_registration_does_not_admit_unsent_rows() {
    let peer = peer_v4(TARGET);
    for private in [false, true] {
        let mut m = manager_with_dormant_waiter();
        // Keep the nine desired rows in an existing group when selection freezes.
        let other = Ipv4Addr::new(192, 0, 2, 84);
        let _existing = connect(&mut m, other, 64, false, false);
        let source = peer_v4(IP);
        announce(
            &mut m,
            source,
            (0..9)
                .map(|i| make_route_with_lp(prefix(i), IP, 100))
                .collect(),
        );
        let _waiter = connect(&mut m, WAITER, 64, true, false);
        m.pending_group_admitted.set_test_peer_limit(0);
        let mut rx = connect(&mut m, TARGET, 64, false, private);
        assert!(!m.dirty_peers.contains(&peer));
        assert_eq!(m.grouped_member_of(peer).is_none(), private);
        if !private {
            let gid = m.grouped_member_of(peer).unwrap();
            assert_eq!(m.group_ribs[&gid].table.len(), 9);
            assert!(m.group_recovery_fallback(peer).is_some());
        }
        let mut wire = Received::new();
        receive(&mut rx, &mut wire);
        assert!(wire.is_empty());
        prepare(&mut m, 1, limit_config(&[(peer, Some(3), None)], &[])).unwrap();
        apply(&mut m, 1, true).unwrap();
        assert_eq!(ipv4_row(&m, peer).usage, 0);
        assert_eq!(m.outbound_prefix_limits[&peer].grouped_len(Afi::Ipv4), 0);
        m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: 83,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), 3);
        check(&mut m, peer, &wire, 3);
        withdraw(
            &mut m,
            source,
            (0..9).map(|n| (Prefix::V4(prefix(n)), 0)).collect(),
        );
        drain_resync_ticks(&mut m);
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), 0);
        check(&mut m, peer, &wire, 3);
    }
}
