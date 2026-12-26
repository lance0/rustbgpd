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
            // Only the IPv4 raise/removal queued a family recovery. It waits
            // for the baseline that a regroup left for the resync.
            assert_eq!(m.drain_outbound_limit_recovery(), !regroup);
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

/// Ticks, with a client that keeps reading.
fn settle(m: &mut RibManager, rx: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Received) {
    for _ in 0..64 {
        receive(rx, wire);
        if !m.resync_tick_pending() {
            return;
        }
        m.resync_dirty_peers_bounded();
    }
    panic!("work left after 64 ticks");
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

/// A client whose admission record was refused holds two routes, and its set
/// is empty until the resync rebuilds it. A limit below what it holds must
/// not pass, whether the first limit was removed or raised before.
#[test]
fn a_low_limit_during_a_rebuild_is_checked_against_the_group() {
    for edit in [None, Some(9)] {
        for low in [1, 3] {
            let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
            let ip = Ipv4Addr::new(192, 0, 2, 113);
            let source = peer_v4(ip);
            let (_tx, rx) = mpsc::channel(1);
            let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            let mut rx = register_peer(&mut m, peer);
            let mut wire = Received::new();
            let send = |m: &mut RibManager, n| {
                announce(m, source, vec![make_route_with_lp(prefix(n), ip, 100)]);
            };
            let config = |n| limit_config(&[(peer, n, None)], &[]);
            send(&mut m, 0);
            send(&mut m, 1);
            receive(&mut rx, &mut wire);
            assert_eq!(wire.len(), 2);
            m.pending_group_admitted.set_test_peer_limit(0);
            let full = fill_writer(&m, peer);
            send(&mut m, 2);
            install(&mut m, 1, config(Some(4)));
            assert!(rebuilding(&m, peer, Afi::Ipv4));
            install(&mut m, 2, config(edit));
            assert!(rebuilding(&m, peer, Afi::Ipv4));
            let answer = prepare(&mut m, 3, config(Some(low)));
            // The group has three routes, and the client can hold any two.
            assert_eq!(answer.is_ok(), low == 3, "{edit:?} {low} {answer:?}");
            if answer.is_ok() {
                apply(&mut m, 3, true).unwrap();
            }
            drop(full);
            settle(&mut m, &mut rx, &mut wire);
            assert_eq!(wire.len(), 3, "{edit:?} {low}");
            assert_eq!(wire, advertised(&mut m, peer));
            assert_eq!(ipv4_row(&m, peer).usage, 3);
            assert!(!rebuilding(&m, peer, Afi::Ipv4));
        }
    }
}

/// Every client is held at one route and behind its writer when the fleet
/// loses its limit. The resync that sends a client the table also ends its
/// recovery. Otherwise each client keeps a set of the whole table until its
/// own recovery comes, and those run one a tick. A recovery does not run ahead
/// of the resync either, so each client is sent the table once.
#[test]
fn a_fleet_removal_leaves_no_whole_table_sets() {
    const TABLE: u32 = 1_000;
    for clients in [8_u8, 32] {
        let ip = Ipv4Addr::new(192, 0, 2, 113);
        let (_tx, rx) = mpsc::channel(1);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peers: Vec<_> = (1..=clients)
            .map(|n| peer_v4(Ipv4Addr::new(10, 113, 0, n)))
            .collect();
        let mut feeds: Vec<_> = peers.iter().map(|&p| register_peer(&mut m, p)).collect();
        let limits: Vec<_> = peers.iter().map(|&p| (p, Some(1), None)).collect();
        install(&mut m, 1, limit_config(&limits, &[]));
        let held: Vec<_> = peers.iter().map(|&p| fill_writer(&m, p)).collect();
        let table = (0..TABLE).map(|i| make_route_with_lp(prefix(i), ip, 100));
        announce(&mut m, peer_v4(ip), table.collect());
        install(&mut m, 2, limit_config(&[], &[]));
        assert_eq!(m.outbound_prefix_limits.len(), peers.len());
        drop(held);
        let mut sent = vec![0; peers.len()];
        let mut most = 0;
        for _ in 0..4 * peers.len() {
            m.resync_dirty_peers_bounded();
            let sets = m.outbound_prefix_limits.values();
            most = most.max(sets.map(|limits| limits.grouped_len(Afi::Ipv4)).sum());
            for (feed, sent) in feeds.iter_mut().zip(&mut sent) {
                while let Ok(update) = feed.try_recv() {
                    *sent += update.announce.len();
                }
            }
        }
        // At most one admitted route each, for the clients still waiting.
        assert!(most <= peers.len(), "{clients} clients kept {most} rows");
        assert!(m.outbound_prefix_limits.is_empty() && !m.resync_tick_pending());
        assert!(
            sent.iter().all(|&sent| sent == TABLE as usize),
            "{clients} clients were sent {sent:?} rows"
        );
    }
}

/// A selection hold parks the resync that owes a withdrawal, and with it the
/// recovery of the removed or raised limit. The release ends both.
#[test]
fn a_recovery_behind_an_owed_withdrawal_ends_with_the_selection_hold() {
    use super::super::selection_deferral_dirty_rtbh::{
        WAITER, connect, manager_with_dormant_waiter,
    };
    // A raise waits only if the client's first limit found no record of it.
    for raise in [false, true] {
        let ip = Ipv4Addr::new(192, 0, 2, 81);
        let obs = Ipv4Addr::new(192, 0, 2, 82);
        let peer = peer_v4(obs);
        let limit = |limit| limit_config(&[(peer, Some(limit), None)], &[]);
        let mut m = manager_with_dormant_waiter();
        let _source = connect(&mut m, ip, 64, false, false);
        let received =
            |routes| super::super::lifecycle::test_session_routes_received(peer_v4(ip), 81, routes);
        let mut rx = connect(&mut m, obs, 8, false, false);
        if !raise {
            install(&mut m, 1, limit(1));
        }
        for n in [1, 2] {
            m.handle_update(received(source_routes(ip, &[n])));
            drain_route_chunks(&mut m);
        }
        let mut wire = Received::new();
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), if raise { 2 } else { 1 });
        m.pending_group_admitted.set_test_peer_limit(0);
        let full = fill_writer(&m, peer);
        let mut gone = received(vec![]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone {
            withdrawn.extend(wire.keys().take(1).copied());
        }
        m.handle_update(gone);
        drain_route_chunks(&mut m);
        assert!(m.dirty_peers.contains(&peer));
        if raise {
            install(&mut m, 1, limit(1));
            assert!(rebuilding(&m, peer, Afi::Ipv4));
            // A second raise joins the recovery of the first.
            install(&mut m, 2, limit(2));
            install(&mut m, 3, limit(3));
        } else {
            install(&mut m, 2, limit_config(&[], &[]));
        }
        let _waiter = connect(&mut m, WAITER, 64, true, false);
        drop(full);
        for _ in 0..8 {
            m.resync_dirty_peers_bounded();
            receive(&mut rx, &mut wire);
            assert!(raise || ipv4_row(&m, peer).usage >= wire.len() as u64);
        }
        assert!(m.peer_has_outbound_limit_recovery(peer), "raise {raise}");
        m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: 83,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        drain_unicast_release(&mut m);
        for _ in 0..8 {
            m.resync_dirty_peers_bounded();
            receive(&mut rx, &mut wire);
        }
        assert!(!m.peer_has_outbound_limit_recovery(peer) && !m.dirty_peers.contains(&peer));
        assert_eq!(m.outbound_prefix_limits.contains_key(&peer), raise);
        assert!(!rebuilding(&m, peer, Afi::Ipv4));
        assert_eq!(wire.len(), 1);
        assert_eq!(wire, advertised(&mut m, peer));
        assert_eq!(ipv4_row(&m, peer).usage, 1);
    }
}

/// A client behind its writer still holds a prefix whose withdrawal its resync
/// owes. Raising the maximum also schedules a replay, which must not fill the
/// maximum with other prefixes while the client keeps that one. The resync
/// sends all that the raise allows, so the client gets each prefix once.
#[test]
fn a_raised_limit_waits_for_the_withdrawals_a_resync_owes() {
    for private in [false, true] {
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        let ip = Ipv4Addr::new(192, 0, 2, 113);
        let source = peer_v4(ip);
        let (_tx, rx) = mpsc::channel(1);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut rx = register_peer(&mut m, peer);
        let mut wire = Received::new();
        let send = |m: &mut RibManager, rows: std::ops::Range<u32>| {
            let rows = rows.map(|n| make_route_with_lp(prefix(n), ip, 100));
            announce(m, source, rows.collect());
        };
        send(&mut m, 0..2);
        receive(&mut rx, &mut wire);
        assert_eq!(wire.len(), 2);
        m.pending_group_admitted.set_test_peer_limit(0);
        let full = fill_writer(&m, peer);
        withdraw(&mut m, source, vec![(Prefix::V4(prefix(0)), 0)]);
        send(&mut m, 2..3);
        if private {
            m.handle_update(RibUpdate::PeerSlowState {
                peer,
                session_id: 0,
                slow: true,
            });
        }
        assert_eq!(m.grouped_member_of(peer).is_none(), private);
        install(&mut m, 1, limit_config(&[(peer, Some(2), None)], &[]));
        assert!(rebuilding(&m, peer, Afi::Ipv4));
        send(&mut m, 3..5);
        install(&mut m, 2, limit_config(&[(peer, Some(3), None)], &[]));
        assert!(m.peer_has_outbound_limit_recovery(peer));
        drop(full);
        let mut announced = 0;
        while m.resync_tick_pending() {
            m.resync_dirty_peers_bounded();
            while let Ok(update) = rx.try_recv().map(delivered) {
                for key in update.unicast_withdrawals() {
                    wire.remove(key);
                }
                announced += update.announce.len();
                let rows = update.announce.iter();
                wire.extend(rows.map(|row| ((row.prefix, row.path_id), row.local_pref())));
                assert!(wire.len() <= 3, "private {private}: {wire:?}");
            }
        }
        assert_eq!((wire.len(), announced), (3, 3), "private {private}");
        assert_eq!(wire, advertised(&mut m, peer));
        assert_eq!(ipv4_row(&m, peer).usage, 3);
        assert!(!m.peer_has_outbound_limit_recovery(peer));
    }
}

fn drain_view(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, view: &mut HashSet<Prefix>) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        for route in update.announce.iter() {
            view.insert(route.prefix);
        }
        for (prefix, _) in update.unicast_withdrawals() {
            view.remove(prefix);
        }
    }
}

/// A full writer keeps its recovery entry and place without holding back a
/// healthy client on the first resync tick. The stuck client recovers when
/// its writer has room, and no client is ever sent more than its limit.
#[tokio::test(start_paused = true)]
async fn limited_recovery_skips_full_writers_without_exceeding_the_limit() {
    for blocked in [1u32, 8, 32] {
        let blocked_index = usize::try_from(blocked).expect("test blocked count fits usize");
        let (tx, rx) = mpsc::channel(8);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        m.test_force_ungrouped = true;
        let ip = Ipv4Addr::new(192, 0, 2, 113);
        let source = peer_v4(ip);
        let peers: Vec<PeerId> = (0..=blocked)
            .map(|index| {
                peer_v4(Ipv4Addr::new(
                    10,
                    113,
                    0,
                    u8::try_from(index + 1).expect("test peer octet fits"),
                ))
            })
            .collect();
        let mut outs: Vec<_> = peers
            .iter()
            .map(|&peer| register_peer(&mut m, peer))
            .collect();
        let cap_one: Vec<_> = peers.iter().map(|&peer| (peer, Some(1), None)).collect();
        install(&mut m, 1, limit_config(&cap_one, &[]));
        announce(&mut m, source, source_routes(ip, &[41, 42]));
        let mut views: Vec<HashSet<Prefix>> = outs
            .iter_mut()
            .map(|out| {
                let seen = wire_prefixes(out);
                assert_eq!(seen.len(), 1);
                seen
            })
            .collect();
        for &peer in &peers[..blocked_index] {
            let sender = m.outbound_peers[&peer].clone();
            while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
            assert!(m.outbound_channel_full(peer), "blocked peer is full");
        }
        let cap_two: Vec<_> = peers.iter().map(|&peer| (peer, Some(2), None)).collect();
        install(&mut m, 2, limit_config(&cap_two, &[]));
        assert!(m.outbound_limit_recovery_pending());
        let actor = tokio::spawn(m.run());
        let started = tokio::time::Instant::now();
        let ready_index = blocked_index;
        let mut healthy_done = None;
        for _ in 0..1000 {
            drain_view(&mut outs[ready_index], &mut views[ready_index]);
            assert!(
                views.iter().all(|view| view.len() <= 2),
                "limit exceeded for blocked={blocked}"
            );
            if views[ready_index].len() == 2 {
                healthy_done = Some(started.elapsed());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let healthy_elapsed = healthy_done.expect("healthy client recovers");
        assert!(
            healthy_elapsed >= Duration::from_secs(1)
                && healthy_elapsed < Duration::from_millis(1100),
            "healthy client waited {healthy_elapsed:?} behind {blocked} full writers"
        );

        let stuck_index = 0;
        drain_view(&mut outs[stuck_index], &mut views[stuck_index]);
        assert_eq!(views[stuck_index].len(), 1);
        let mut stuck_done = None;
        for _ in 0..500 {
            drain_view(&mut outs[stuck_index], &mut views[stuck_index]);
            assert!(
                views.iter().all(|view| view.len() <= 2),
                "limit exceeded for blocked={blocked}"
            );
            if views[stuck_index].len() == 2 {
                stuck_done = Some(started.elapsed());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        actor.abort();
        let stuck_elapsed = stuck_done.expect("stuck client recovers once its writer has room");
        assert!(
            stuck_elapsed >= healthy_elapsed && stuck_elapsed < Duration::from_secs(3),
            "stuck client recovered at {stuck_elapsed:?} after healthy at {healthy_elapsed:?}"
        );
        drop(tx);
    }
}

/// A family above its new limit ends its recovery without a send, even while
/// its writer is full; the blocking episode and the sent table stay unchanged.
#[test]
fn above_limit_recovery_ends_without_a_send_even_with_a_full_writer() {
    for full in [false, true] {
        let (_tx, rx) = mpsc::channel(8);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        m.test_force_ungrouped = true;
        let ip = Ipv4Addr::new(192, 0, 2, 113);
        let source = peer_v4(ip);
        let peer = peer_v4(Ipv4Addr::new(10, 113, 0, 1));
        let mut out = register_peer(&mut m, peer);
        install(&mut m, 1, limit_config(&[(peer, Some(3), None)], &[]));
        announce(&mut m, source, source_routes(ip, &[41, 42, 43]));
        assert_eq!(wire_prefixes(&mut out).len(), 3);
        let family = m
            .outbound_prefix_limits
            .get_mut(&peer)
            .expect("limited peer")
            .family_mut(Afi::Ipv4)
            .expect("IPv4 family");
        family.limit = NonZeroU32::new(1);
        family.blocking = true;
        if full {
            let sender = m.outbound_peers[&peer].clone();
            while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
            assert!(m.outbound_channel_full(peer));
        }
        install(&mut m, 2, limit_config(&[(peer, Some(2), None)], &[]));
        assert!(m.peer_has_outbound_limit_recovery(peer));
        assert!(m.drain_outbound_limit_recovery());
        assert!(!m.peer_has_outbound_limit_recovery(peer));
        assert_eq!(m.outbound_channel_full(peer), full);
        assert!(wire_prefixes(&mut out).is_empty(), "no replay was sent");
        let row = ipv4_row(&m, peer);
        assert_eq!((row.usage, row.limit, row.blocking), (3, Some(2), true));
    }
}
