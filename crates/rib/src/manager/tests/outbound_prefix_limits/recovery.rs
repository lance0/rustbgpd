//! A paged departure advances the group table while the receiver still
//! holds all the old keys. Capacity must not hide their withdrawals.
use super::*;
use crate::manager::tests::grouped_move_work::measured;

mod first_install;

const ROWS: u32 = 300;
type Received = HashMap<(Prefix, u32), u32>;

fn rebuilding(m: &RibManager, peer: PeerId, afi: Afi) -> bool {
    m.outbound_prefix_limits
        .get(&peer)
        .and_then(|limits| limits.family(afi))
        .is_some_and(|family| family.rebuilding)
}

#[test]
fn proofless_inventory_follows_the_limited_family_not_the_group_or_writer() {
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let ip = Ipv4Addr::new(192, 0, 2, 113);
    let source = peer_v4(ip);
    for (regroup, reconnect) in [(false, false), (true, false), (true, true)] {
        let (_tx, rx) = mpsc::channel(1);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut rx = register_peer_with_families(&mut m, peer, &dual_stack_sendable());
        let mut wire = Received::new();
        announce(&mut m, source, vec![make_route_with_lp(prefix(0), ip, 100)]);
        receive(&mut rx, &mut wire);
        m.pending_group_admitted.set_test_peer_limit(0);
        let full = fill_writer(&m, peer);
        announce(&mut m, source, vec![make_route_with_lp(prefix(1), ip, 100)]);
        assert!(m.dirty_peers.contains(&peer));
        let edit = |m: &mut RibManager, txn, v4, v6| {
            prepare(m, txn, limit_config(&[(peer, v4, Some(v6))], &[])).unwrap();
            apply(m, txn, true).unwrap();
        };
        edit(&mut m, 1, Some(4), 4);
        edit(&mut m, 2, Some(5), 4);
        edit(&mut m, 3, Some(3), 4);
        assert!(!m.drain_outbound_limit_recovery());
        assert!(rebuilding(&m, peer, Afi::Ipv4));
        assert!(rebuilding(&m, peer, Afi::Ipv6));
        edit(&mut m, 4, None, 4);
        // The keys stay unknown until the removal's own recovery commits.
        assert_eq!(ipv4_row(&m, peer).limit, None);
        assert_eq!(ipv4_row(&m, peer).usage, u64::MAX);
        assert!(rebuilding(&m, peer, Afi::Ipv4));
        edit(&mut m, 5, Some(3), 4);
        assert!(rebuilding(&m, peer, Afi::Ipv4));
        if regroup {
            for slow in [true, false] {
                m.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: 0,
                    slow,
                });
                assert_eq!(m.grouped_member_of(peer).is_none(), slow);
                assert!(rebuilding(&m, peer, Afi::Ipv4));
            }
        }
        drop(full);
        if reconnect {
            m.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            });
            let (tx, mut fresh) = mpsc::channel(8);
            let mut up = registration_with_sender(peer, 1, tx);
            if let RibUpdate::PeerUp {
                sendable_families, ..
            } = &mut up
            {
                *sendable_families = dual_stack_sendable();
            }
            m.handle_update(up);
            wire.clear();
            receive(&mut fresh, &mut wire);
            assert_eq!(wire.len(), 2);
            assert_eq!(wire, advertised(&mut m, peer));
        } else {
            // Only the IPv4 raise/removal queued a family recovery.
            assert!(m.drain_outbound_limit_recovery());
            // A replay doesn't cover the baseline a regroup left for resync.
            assert_eq!(rebuilding(&m, peer, Afi::Ipv4), regroup);
            assert!(rebuilding(&m, peer, Afi::Ipv6));
            receive(&mut rx, &mut wire);
            m.distribute_resync_request();
            drain_resync_ticks(&mut m);
            receive(&mut rx, &mut wire);
            assert!(!m.dirty_peers.contains(&peer), "regroup={regroup}");
            assert_eq!(wire, advertised(&mut m, peer));
        }
        assert!(!rebuilding(&m, peer, Afi::Ipv4));
        assert!(!rebuilding(&m, peer, Afi::Ipv6));
    }
}

fn receive(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Received) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        let mut seen = HashSet::new();
        for key in update.unicast_withdrawals() {
            assert!(seen.insert(*key), "duplicate withdrawal {key:?}");
            wire.remove(key);
        }
        for route in update.announce.iter() {
            let key = (route.prefix, route.path_id);
            assert!(!seen.contains(&key), "withdrew a replacement {key:?}");
            wire.insert(key, route.local_pref());
        }
    }
}

fn advertised(m: &mut RibManager, peer: PeerId) -> Received {
    let (reply, mut response) = oneshot::channel();
    m.handle_query_routes_page_versioned(
        crate::update::RouteQueryScope::Advertised { peer },
        None,
        None,
        None,
        4096,
        reply,
    );
    let page = response.try_recv().unwrap().unwrap();
    assert!(!page.has_more);
    page.routes
        .into_iter()
        .map(|r| ((r.prefix, r.path_id), r.local_pref()))
        .collect()
}

fn prefix(n: u32) -> Ipv4Prefix {
    let [_, _, high, low] = n.to_be_bytes();
    Ipv4Prefix::new(Ipv4Addr::new(198, 18 + high, low, 0), 24)
}

fn depart(m: &mut RibManager, source: PeerId) {
    m.handle_update(RibUpdate::PeerDown {
        peer: source,
        session_id: 0,
    });
    assert!(m.source_departure.is_some());
    drain_source_departure(m);
}

fn recover(private: bool, cap: u32, saved: bool, returning: u32, churn: bool) {
    let (_tx, rx) = mpsc::channel(1);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut rx = register_peer(&mut m, peer);
    let ip = Ipv4Addr::new(192, 0, 2, 113);
    let source = peer_v4(ip);
    let routes = |rows: u32, pref| {
        (0..rows)
            .map(|i| make_route_with_lp(prefix(i), ip, pref))
            .collect()
    };
    let mut wire = Received::new();
    announce(&mut m, source, routes(ROWS, 100));
    receive(&mut rx, &mut wire);
    assert_eq!(wire.len(), ROWS as usize);
    let config = limit_config(&[(peer, Some(cap), None)], &[]);
    if saved {
        prepare(&mut m, 1, config.clone()).unwrap();
    }
    let full = fill_writer(&m, peer);
    depart(&mut m, source);
    if private {
        m.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: true,
        });
    }
    assert_eq!(m.grouped_member_of(peer).is_none(), private);
    assert!(m.dirty_peers.contains(&peer));
    if !saved {
        prepare(&mut m, 1, config).expect("a recoverable departure permits a first limit");
    }
    apply(&mut m, 1, true).unwrap();
    let row = ipv4_row(&m, peer);
    assert_eq!((row.usage, row.headroom), (u64::MAX, None));
    assert!(rebuilding(&m, peer, Afi::Ipv4));
    let gauge = |m: &RibManager| {
        capacity_gauge(
            &m.metrics,
            "bgp_outbound_prefix_usage",
            peer,
            "ipv4_unicast",
        )
    };
    assert_eq!(gauge(&m), None);
    let change = |n| (Prefix::V4(prefix(n)), 0);
    if churn {
        announce(&mut m, source, routes(returning, 150));
        // Every eventually blocked prefix is withdrawn and comes back
        // while the writer is full. The last old prefix stays withdrawn.
        announce(
            &mut m,
            source,
            vec![make_route_with_lp(prefix(ROWS - 1), ip, 150)],
        );
        withdraw(
            &mut m,
            source,
            (0..returning.max(ROWS)).map(change).collect(),
        );
        announce(&mut m, source, routes(returning, 175));
    }
    drop(full);
    let ((), work) = measured(|| {
        announce(&mut m, source, routes(returning, 200));
        drain_resync_ticks(&mut m);
    });
    receive(&mut rx, &mut wire);
    assert!(!m.dirty_peers.contains(&peer));
    assert_eq!(
        wire.len(),
        cap.min(returning) as usize,
        "private={private} cap={cap} returning={returning}"
    );
    assert!(wire.values().all(|&pref| pref == 200));
    assert_eq!(wire, advertised(&mut m, peer));
    assert_eq!(ipv4_row(&m, peer).usage, wire.len() as u64);
    assert!(!rebuilding(&m, peer, Afi::Ipv4));
    assert_eq!(gauge(&m), Some(f64::from(cap.min(returning))));
    assert_eq!(
        work.total("blocked recovery keys"),
        returning.saturating_sub(cap) as usize
    );
    withdraw(&mut m, source, (0..returning).map(change).collect());
    drain_resync_ticks(&mut m);
    receive(&mut rx, &mut wire);
    assert!(wire.is_empty(), "{} withdrawn routes remain", wire.len());
    assert!(advertised(&mut m, peer).is_empty());
    assert_eq!(ipv4_row(&m, peer).usage, 0);
}

#[test]
fn first_limit_after_departure_withdraws_rejected_replacements() {
    for private in [false, true] {
        recover(private, 100, false, ROWS, false);
        recover(private, ROWS, false, ROWS, false);
        recover(private, 350, true, ROWS * 2, false);
        recover(private, 100, false, ROWS / 2, true);
    }
}

#[test]
fn recovery_keeps_frozen_rows_until_release_even_when_the_group_has_outgrown_the_limit() {
    use super::super::selection_deferral_dirty_rtbh::{
        WAITER, connect, inject_host, manager_with_dormant_waiter, private_policy,
    };
    let ip = Ipv4Addr::new(192, 0, 2, 81);
    let obs = Ipv4Addr::new(192, 0, 2, 82);
    let peer = peer_v4(obs);
    for private in [false, true] {
        let mut m = manager_with_dormant_waiter();
        let _source = connect(&mut m, ip, 64, false, false);
        m.handle_update(super::super::lifecycle::test_session_routes_received(
            peer_v4(ip),
            81,
            source_routes(ip, &[1, 2, 3]),
        ));
        drain_route_chunks(&mut m);
        let mut rx = connect(&mut m, obs, 8, false, false);
        let mut wire = Received::new();
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), 3);
        m.pending_group_admitted.set_test_peer_limit(0);
        let _waiter = connect(&mut m, WAITER, 64, true, false);
        let full = fill_writer(&m, peer);
        for n in 1..=9 {
            inject_host(&mut m, prefix(n));
        }
        if private {
            let (reply, mut result) = oneshot::channel();
            m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer,
                export_policy: Some(private_policy(None)),
                reply,
            });
            result.try_recv().unwrap().unwrap();
        }
        assert!(m.dirty_peers.contains(&peer) && m.group_recovery_fallback(peer).is_some());
        prepare(&mut m, 1, limit_config(&[(peer, Some(3), None)], &[])).unwrap();
        apply(&mut m, 1, true).unwrap();
        drop(full);
        for _ in 0..8 {
            m.distribute_resync_request();
            m.resync_dirty_peers_bounded();
            while let Ok(update) = rx.try_recv().map(delivered) {
                assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
                assert!(update.unicast_withdrawals().next().is_none());
                assert!(update.announce.is_empty());
            }
        }
        assert!(rebuilding(&m, peer, Afi::Ipv4));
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
        assert_eq!(wire, advertised(&mut m, peer));
        assert!(!rebuilding(&m, peer, Afi::Ipv4));
    }
}

/// The host routes of a hold fill the limit before the client's frozen
/// aggregate becomes a BLACKHOLE route. The limit blocks that replacement;
/// the old route still has to stay until the hold ends.
#[test]
fn blocked_blackhole_replacement_keeps_the_frozen_aggregate_until_release() {
    use super::super::selection_deferral_dirty_rtbh::{
        WAITER, connect, inject_aggregate, inject_host, manager_with_dormant_waiter,
    };
    let obs = Ipv4Addr::new(192, 0, 2, 82);
    let peer = peer_v4(obs);
    let aggregate = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let key = (Prefix::V4(aggregate), 0);
    let mut m = manager_with_dormant_waiter();
    inject_aggregate(&mut m, aggregate, 0, false);
    let mut rx = connect(&mut m, obs, 8, false, false);
    let mut wire = Received::new();
    receive(&mut rx, &mut wire);
    assert!(wire.contains_key(&key));
    m.pending_group_admitted.set_test_peer_limit(0);
    let _waiter = connect(&mut m, WAITER, 64, true, false);
    let full = fill_writer(&m, peer);
    for n in 1..=3 {
        inject_host(&mut m, Ipv4Prefix::new(prefix(n).addr, 32));
    }
    assert!(m.group_recovery_fallback(peer).is_some());
    prepare(&mut m, 1, limit_config(&[(peer, Some(3), None)], &[])).unwrap();
    apply(&mut m, 1, true).unwrap();
    drop(full);
    drain_resync_ticks(&mut m);
    receive(&mut rx, &mut wire);
    assert_eq!(wire.len(), 4, "three host routes join the frozen aggregate");

    inject_aggregate(&mut m, aggregate, 0, true);
    for _ in 0..3 {
        m.distribute_resync_request();
        m.resync_dirty_peers_bounded();
        receive(&mut rx, &mut wire);
        assert!(wire.contains_key(&key), "withdrew a frozen route");
        assert!(rebuilding(&m, peer, Afi::Ipv4));
    }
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
    assert!(!wire.contains_key(&key));
    assert_eq!(wire, advertised(&mut m, peer));
    assert!(!rebuilding(&m, peer, Afi::Ipv4) && !m.dirty_peers.contains(&peer));
}

#[test]
fn add_path_departure_removes_the_old_second_rank() {
    let (_tx, rx) = mpsc::channel(1);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
    let mut rx = register_peer_with_selection(&mut m, peer, &ipv4_sendable(), false, 2);
    let sources = [Ipv4Addr::new(192, 0, 2, 113), Ipv4Addr::new(192, 0, 2, 114)];
    let routes = |ip, pref| {
        (0..ROWS)
            .map(|i| make_route_with_lp(prefix(i), ip, pref))
            .collect()
    };
    let mut wire = Received::new();
    for ip in sources {
        announce(&mut m, peer_v4(ip), routes(ip, 100));
        receive(&mut rx, &mut wire);
    }
    assert_eq!(wire.len(), 2 * ROWS as usize);
    let full = fill_writer(&m, peer);
    for ip in sources {
        depart(&mut m, peer_v4(ip));
    }
    prepare(&mut m, 1, limit_config(&[(peer, Some(ROWS), None)], &[])).unwrap();
    apply(&mut m, 1, true).unwrap();
    drop(full);
    let source = peer_v4(sources[0]);
    announce(&mut m, source, routes(sources[0], 200));
    drain_resync_ticks(&mut m);
    receive(&mut rx, &mut wire);
    assert_eq!(wire.len(), ROWS as usize);
    assert_eq!(wire, advertised(&mut m, peer));
    withdraw(
        &mut m,
        source,
        (0..ROWS).map(|n| (Prefix::V4(prefix(n)), 0)).collect(),
    );
    drain_resync_ticks(&mut m);
    receive(&mut rx, &mut wire);
    assert!(wire.is_empty());
}
