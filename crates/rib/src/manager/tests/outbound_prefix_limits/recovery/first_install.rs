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

fn set_slow(m: &mut RibManager, peer: PeerId, slow: bool) {
    m.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow,
    });
}

#[test]
fn returning_baseline_rows_obey_the_first_limit() {
    // The group has no rows at the check; the receiver has all of them.
    for seed in 0..32_u32 {
        let (_tx, input) = mpsc::channel(16);
        let mut m = RibManager::new(input, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(TARGET);
        let source = peer_v4(IP);
        let mut rx = register_peer(&mut m, peer);
        let mut wire = Received::new();
        let count = 5 + seed % 4;
        let cap = 1 + (seed + 1) % (count - 1);
        let routes = |end| {
            (0..end)
                .map(|n| make_route_with_lp(prefix(n), IP, 100))
                .collect()
        };
        set_slow(&mut m, peer, true);
        announce(&mut m, source, routes(count));
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), count as usize);
        let full = fill_writer(&m, peer);
        m.pending_group_admitted.set_test_peer_limit(0);
        set_slow(&mut m, peer, false);
        assert!(m.group_recovery_fallback(peer).is_some());
        assert_eq!(
            m.pending_regroup_baseline[&peer].unicast.len(),
            count as usize
        );
        withdraw(
            &mut m,
            source,
            (0..count).map(|n| (Prefix::V4(prefix(n)), 0)).collect(),
        );
        prepare(&mut m, 1, limit_config(&[(peer, Some(cap), None)], &[])).unwrap();
        apply(&mut m, 1, true).unwrap();
        announce(&mut m, source, routes(count + seed % 3));
        drop(full);
        m.distribute_resync_request();
        drain_resync_ticks(&mut m);
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), cap as usize, "seed {seed}");
        check(&mut m, peer, &wire, cap as usize);
    }
}

#[test]
fn rechecking_a_regroup_never_withdraws_retained_paths_in_either_family() {
    for paths in [0, 2] {
        let (_tx, input) = mpsc::channel(16);
        let mut m = RibManager::new(input, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(TARGET);
        let mut rx =
            register_peer_with_selection(&mut m, peer, &dual_stack_sendable(), false, paths);
        set_slow(&mut m, peer, true);
        let mut wire = Received::new();
        for n in 1..=paths.max(1) {
            let ip = Ipv4Addr::from(n);
            announce(&mut m, peer_v4(ip), source_routes(ip, &[1, 2]));
            let ip = Ipv6Addr::from(u128::from(n));
            announce(
                &mut m,
                PeerId::from_addr(ip.into()),
                source_v6_routes(ip, &[1, 2]),
            );
            receive(&mut rx, &mut wire);
        }
        assert_eq!(wire.len(), 4 * paths.max(1) as usize);
        let full = fill_writer(&m, peer);
        m.pending_group_admitted.set_test_peer_limit(0);
        set_slow(&mut m, peer, false);
        if paths == 0 {
            assert!(m.group_recovery_fallback(peer).is_some());
            assert_eq!(m.pending_regroup_baseline[&peer].unicast.len(), wire.len());
        } else {
            // Add-Path send always stays private, so the mark leaves its table
            // alone. Miss a new prefix on a client that waits for a resync, so
            // that the same first limit has to run on it.
            assert!(m.grouped_member_of(peer).is_none() && !m.dirty_peers.contains(&peer));
            assert!(m.mark_outbound_dirty(peer));
            announce(&mut m, peer_v4(IP), source_routes(IP, &[3]));
            assert!(m.dirty_peers.contains(&peer));
        }
        prepare(&mut m, 1, limit_config(&[(peer, Some(2), None)], &[])).unwrap();
        apply(&mut m, 1, true).unwrap();
        drop(full);
        m.distribute_resync_request();
        drain_resync_ticks(&mut m);
        let mut counts: HashMap<_, _> = wire.keys().map(|key| (*key, [0, 0])).collect();
        while let Ok(update) = rx.try_recv().map(delivered) {
            for key in update.unicast_withdrawals() {
                counts.get_mut(key).unwrap()[0] += 1;
            }
            for route in update.announce.iter() {
                let key = (route.prefix, route.path_id);
                counts.get_mut(&key).unwrap()[1] += 1;
                assert_eq!(wire[&key], route.local_pref());
            }
        }
        for (key, [withdrawals, updates]) in counts {
            assert_eq!(withdrawals, 0, "{key:?} replaced {updates} times");
        }
        assert!(!m.dirty_peers.contains(&peer));
        assert_eq!(advertised(&mut m, peer), wire);
        assert_eq!(ipv4_row(&m, peer).usage, 2);
    }
}

#[test]
fn first_limit_after_private_rejoin_rechecks_unchanged_rows() {
    let (_tx, input) = mpsc::channel(16);
    let mut m = RibManager::new(input, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(TARGET);
    let source = peer_v4(IP);
    let mut rx = register_peer(&mut m, peer);
    let mut wire = Received::new();
    set_slow(&mut m, peer, true);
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
    set_slow(&mut m, peer, false);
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
            peer_restart_time: 120,
            peer_gr_families: preserved([family]),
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
        // No IPv6 routes are due on release. Only the covering resync
        // can establish that this second inventory is complete.
        prepare(&mut m, 1, limit_config(&[(peer, Some(3), Some(3))], &[])).unwrap();
        apply(&mut m, 1, true).unwrap();
        assert_eq!(ipv4_row(&m, peer).usage, 0);
        assert_eq!(m.outbound_prefix_limits[&peer].grouped_len(Afi::Ipv4), 0);
        // A clean join has no other retry pending. The next normal tick
        // must settle IPv6 even if the IPv4 waiter never sends its EOR.
        m.resync_dirty_peers_bounded();
        receive(&mut rx, &mut wire);
        assert!(wire.is_empty());
        assert!(!rebuilding(&m, peer, Afi::Ipv6));
        assert_eq!(m.outbound_prefix_limit_rows(peer)[1].usage, 0);
        assert!(m.selection_deferred((Afi::Ipv4, Safi::Unicast)));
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

#[derive(Clone, Copy, Debug)]
enum Later {
    Nothing,
    LimitRemoved,
    LeftTheGroup,
    Rejoined,
}

/// A first limit turns the recorded unicast rows into withdrawals the resync
/// owes, while the client still holds all of them. A baseline kept for its
/// VPN rows must not make the list and explain views read as "nothing sent",
/// and the VPN view keeps reading it.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table-driven transcript covers every first-limit and later-move shape and checks unicast and VPN views"
)]
fn unicast_views_refuse_while_a_first_limit_rebuilds_the_rows() {
    for (limits, later) in [
        ((Some(5), None), Later::Nothing),
        ((None, Some(5)), Later::Nothing),
        ((Some(5), None), Later::LimitRemoved),
        ((Some(5), None), Later::LeftTheGroup),
        ((Some(5), None), Later::Rejoined),
    ] {
        let case = format!("{limits:?} {later:?}");
        let (_tx, input) = mpsc::channel(16);
        let mut m = RibManager::new(input, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(TARGET);
        let (writer, mut rx) = mpsc::channel(64);
        let mut up = crate::manager::tests::update_groups_recovery::peer_up(
            peer,
            writer,
            Some(crate::manager::tests::update_groups::peer_context_chain()),
        );
        if let RibUpdate::PeerUp {
            sendable_families,
            is_ebgp,
            ..
        } = &mut up
        {
            *is_ebgp = true;
            *sendable_families = dual_stack_sendable();
            sendable_families.push((Afi::Ipv4, Safi::MplsVpn));
        }
        m.handle_update(up);
        assert!(m.grouped_member_of(peer).is_none());
        let rows = (0..5)
            .map(|n| make_route_with_lp(prefix(n), IP, 100))
            .collect();
        announce(&mut m, peer_v4(IP), rows);
        let vpn = make_vpn_rib_route(IP, 1, 100, 100);
        m.handle_vpn_routes_received(peer_v4(IP), vec![vpn.clone()], vec![]);
        let mut wire = Received::new();
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), 5);

        m.pending_group_admitted.set_test_peer_limit(0);
        let full = fill_writer(&m, peer);
        m.replace_peer_export_policy_synchronously(peer, None)
            .unwrap();
        let baseline = &m.pending_regroup_baseline[&peer];
        assert_eq!((baseline.unicast.len(), baseline.vpn.len()), (5, 1));
        let views = |m: &mut RibManager| {
            let (explain, list) = crate::manager::tests::export_explain::grouped_resync_views(
                m,
                peer,
                Prefix::V4(prefix(0)),
            );
            (explain, list.map(|rows| rows.len()))
        };
        assert_eq!(views(&mut m), (Some(true), Some(5)), "{case}");
        let edit = |m: &mut RibManager, txn, (v4, v6)| {
            prepare(m, txn, limit_config(&[(peer, v4, v6)], &[])).unwrap();
            apply(m, txn, true).unwrap();
        };
        edit(&mut m, 1, limits);
        match later {
            Later::Nothing => {}
            Later::LimitRemoved => edit(&mut m, 2, (None, None)),
            Later::LeftTheGroup => set_slow(&mut m, peer, true),
            Later::Rejoined => {
                set_slow(&mut m, peer, true);
                set_slow(&mut m, peer, false);
            }
        }
        assert_eq!(views(&mut m), (None, None), "{case}");
        let vpn_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
        let vpn_views = |m: &mut RibManager| {
            let (reply, mut response) = oneshot::channel();
            m.handle_update(RibUpdate::ExplainAdvertisedRoute {
                peer,
                prefix: vpn_prefix,
                rd: Some(vpn.nlri.route_distinguisher),
                labeled: false,
                source: None,
                reply,
            });
            let explained = response.try_recv().unwrap().is_ok();
            let (reply, mut page) = oneshot::channel();
            m.handle_update(RibUpdate::QueryVpnRoutesPage {
                scope: crate::update::RouteQueryScope::Advertised { peer },
                filter: None,
                after: None,
                expected_version: None,
                page_size: 10,
                reply,
            });
            let listed = page.try_recv().unwrap().is_ok();
            (explained, listed)
        };
        assert_eq!(vpn_views(&mut m), (false, false), "{case}");

        drop(full);
        for _ in 0..4 {
            m.distribute_resync_request();
            drain_resync_ticks(&mut m);
            receive(&mut rx, &mut wire);
        }
        assert_eq!(wire.len(), 5, "{case}");
        assert_eq!(views(&mut m), (Some(true), Some(5)), "{case}");
        assert!(
            !m.pending_regroup_baseline.contains_key(&peer),
            "{case}: settled resync removes the baseline"
        );
        assert_eq!(vpn_views(&mut m), (true, true), "{case}");
    }
}
