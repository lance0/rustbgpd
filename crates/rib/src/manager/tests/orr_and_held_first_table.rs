//! Paged private first tables for RFC 9107 ORR clients (without Add-Path),
//! dual-stack clients beside a held sibling unicast family, and candidate-
//! bounded first-table pages.

use std::future::{Future, poll_fn};
use std::task::Poll;

use super::*;
use crate::loc_rib::{
    PAGE_CANDIDATE_BUDGET, REGISTRATION_PAGE_SIZE, TEST_PAGE_CANDIDATES, TEST_PAGE_ROWS,
};
use crate::orr::fixtures::{A, B, X, Y, link_route, square_topology, v4_interface, v4_neighbor};
use crate::route::RouteOrigin;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const CLUSTER_ID: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);
const ORR_FEED: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 250);
const SRC_X: Ipv4Addr = Ipv4Addr::new(10, 255, 1, 1);
const SRC_Y: Ipv4Addr = Ipv4Addr::new(10, 255, 1, 2);
const V6_WAITER: Ipv4Addr = Ipv4Addr::new(10, 255, 2, 1);

struct PageSizeGuard {
    rows: usize,
    candidates: usize,
}

impl PageSizeGuard {
    fn set(rows: usize, candidates: usize) -> Self {
        Self {
            rows: TEST_PAGE_ROWS.replace(rows),
            candidates: TEST_PAGE_CANDIDATES.replace(candidates),
        }
    }
}

impl Drop for PageSizeGuard {
    fn drop(&mut self) {
        TEST_PAGE_ROWS.set(self.rows);
        TEST_PAGE_CANDIDATES.set(self.candidates);
    }
}

fn orr_nh_x() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, X, A))
}

fn orr_nh_y() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, Y, A))
}

fn orr_vantage_b() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, B, X))
}

fn flipped_square_topology(peer: Ipv4Addr) -> Vec<BgpLsRibRoute> {
    [(A, X, 1), (A, Y, 10), (B, X, 1), (B, Y, 10)]
        .into_iter()
        .map(|(local, remote, cost)| {
            link_route(
                peer,
                local,
                remote,
                Some(cost),
                &[
                    v4_interface(Ipv4Addr::new(10, 0, local, remote)),
                    v4_neighbor(Ipv4Addr::new(10, 0, remote, local)),
                ],
            )
        })
        .collect()
}

fn v4_prefix(index: usize) -> Prefix {
    let index = u32::try_from(index).unwrap();
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a10_0000 + index), 32))
}

fn v6_prefix(index: usize) -> Prefix {
    let index = u32::try_from(index).unwrap();
    let segments = [
        0x2001,
        0x0db8,
        0x0100,
        0,
        0,
        0,
        u16::try_from(index >> 16).unwrap(),
        u16::try_from(index & 0xffff).unwrap(),
    ];
    Prefix::V6(Ipv6Prefix::new(Ipv6Addr::from(segments), 128))
}

fn ibgp_route(
    prefix: Prefix,
    peer: Ipv4Addr,
    next_hop: IpAddr,
    local_pref: u32,
    communities: Vec<u32>,
) -> Route {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(local_pref),
    ];
    if !communities.is_empty() {
        attrs.push(PathAttribute::Communities(communities));
    }
    Route {
        prefix,
        next_hop,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(attrs),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

fn local_blackhole_route(prefix: Prefix) -> Route {
    let next_hop = match prefix {
        Prefix::V4(_) => IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        Prefix::V6(_) => IpAddr::V6("2001:db8::1".parse().unwrap()),
    };
    Route {
        prefix,
        next_hop,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: LOCAL_PEER,
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(100),
            PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

fn register_rr_source(manager: &mut RibManager, addr: Ipv4Addr, session_id: u64) {
    register_rr_source_with_families(manager, addr, session_id, Vec::new());
}

fn register_rr_source_with_families(
    manager: &mut RibManager,
    addr: Ipv4Addr,
    session_id: u64,
    sendable_families: Vec<(Afi, Safi)>,
) {
    let (tx, rx) = mpsc::channel(4096);
    std::mem::forget(rx);
    let peer = peer_v4(addr);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: Vec::new(),
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    });
    manager.handle_update(RibUpdate::PeerUp {
        peer,
        session_id,
        supersedes: None,
        peer_asn: 65_000,
        peer_router_id: addr,
        outbound_tx: tx,
        export_policy: None,
        sendable_families,
        is_ebgp: false,
        route_reflector_client: true,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
}

fn rr_client_peer_up(
    addr: Ipv4Addr,
    session_id: u64,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    sendable_families: Vec<(Afi, Safi)>,
    orr_vantage: Option<IpAddr>,
    add_path_send_families: Vec<((Afi, Safi), u32)>,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
) -> RibUpdate {
    RibUpdate::PeerUp {
        peer: peer_v4(addr),
        session_id,
        supersedes: None,
        peer_asn: 65_000,
        peer_router_id: addr,
        outbound_tx,
        export_policy,
        sendable_families,
        is_ebgp: false,
        route_reflector_client: true,
        orr_vantage,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families,
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

fn candidate_paths_read() -> usize {
    super::super::slice_timing::group_work()
        .get("first_pcb_gathered")
        .copied()
        .unwrap_or(0)
}

fn orr_seeded_manager(rx: mpsc::Receiver<RibUpdate>, routes: usize) -> RibManager {
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(CLUSTER_ID),
        BgpMetrics::new(),
    );
    manager.initial_dump_defer_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    register_rr_source(&mut manager, ORR_FEED, 1);
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        session_id: 1,
        peer: peer_v4(ORR_FEED),
        announced: square_topology(ORR_FEED),
        withdrawn: Vec::new(),
    });
    for (src, nh) in [(SRC_X, orr_nh_x()), (SRC_Y, orr_nh_y())] {
        register_rr_source(&mut manager, src, 1);
        let announced = (0..routes)
            .map(|i| ibgp_route(v4_prefix(i), src, nh, 100, Vec::new()))
            .collect();
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: peer_v4(src),
            announced,
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    assert_eq!(manager.loc_rib.len(), routes);
    manager.flush_poll_budget = Duration::ZERO;
    manager
}

async fn join_orr_at_once(routes: usize, clients: u8) -> (usize, f64) {
    let (tx, rx) = mpsc::channel(usize::from(clients));
    let manager = orr_seeded_manager(rx, routes);
    let metrics = manager.metrics.clone();
    let mut receivers = Vec::new();
    for client in 0..clients {
        let addr = Ipv4Addr::new(10, 200, 0, client + 1);
        let (outbound_tx, outbound_rx) = mpsc::channel(4096);
        tx.try_send(rr_client_peer_up(
            addr,
            1,
            outbound_tx,
            vec![V4],
            Some(orr_vantage_b()),
            Vec::new(),
            None,
        ))
        .unwrap();
        receivers.push((outbound_rx, HashMap::<Prefix, IpAddr>::new(), 0usize));
    }
    let started = candidate_paths_read();
    let mut peak = 0usize;
    let mut finished = Vec::new();
    let mut actor = Box::pin(manager.run_actor());
    let joined = poll_fn(|context| {
        let before = candidate_paths_read();
        assert!(actor.as_mut().poll(context).is_pending());
        peak = peak.max(candidate_paths_read() - before);
        for (rx, rows, markers) in &mut receivers {
            while let Ok(update) = rx.try_recv() {
                assert!(update.withdraw.is_empty() && update.shared_withdraw.is_empty());
                for route in update.announce.iter() {
                    assert_eq!(*markers, 0, "route arrived after End-of-RIB");
                    assert!(rows.insert(route.prefix, route.next_hop).is_none());
                }
                if update.end_of_rib.contains(&V4) {
                    *markers += 1;
                    finished.push(candidate_paths_read() - started);
                }
            }
        }
        if finished.len() == usize::from(clients) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    tokio::time::timeout(Duration::from_mins(5), joined)
        .await
        .expect("all ORR clients finish their first tables");
    let expected_nh = orr_nh_y();
    for (_, rows, markers) in &receivers {
        assert_eq!(*markers, 1);
        assert_eq!(rows.len(), routes);
        assert!(
            rows.values().all(|&nh| nh == expected_nh),
            "vantage B must pick next-hop Y over Loc-RIB best X"
        );
    }
    assert_paced_fallbacks(&metrics, &[]);
    #[expect(clippy::cast_precision_loss, reason = "small test counts")]
    let median_tables = finished[usize::from(clients) / 2 - 1] as f64 / (routes * 2) as f64;
    (peak, median_tables)
}

/// Work-count regression for Cell 4 (ORR without Add-Path): red on `18a2ecada`,
/// green after paging ORR private first tables. Peak candidate reads per step
/// stay flat across table size and client count (K = 8 -> 32).
#[tokio::test(start_paused = true)]
async fn orr_first_table_reads_one_page_per_step() {
    let page = REGISTRATION_PAGE_SIZE * 2;
    let mut joins = Vec::new();
    for (pages, clients) in [(4, 8), (4, 32), (8, 8)] {
        let routes = pages * REGISTRATION_PAGE_SIZE;
        let (peak, tables) = join_orr_at_once(routes, clients).await;
        joins.push((routes, clients, peak, tables));
    }
    assert!(
        joins
            .iter()
            .all(|&(_, clients, peak, tables)| peak <= page && tables <= f64::from(clients) / 2.0),
        "ORR first table must read at most {page} candidates/step in join order: {joins:?}"
    );
}

/// Work-count regression for Cell 5 (dual-stack Add-Path client while IPv6 is
/// held after restart): red on `18a2ecada`, green after allowing a held sibling
/// unicast family beside a live one.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "work-count test checks K=8 and K=32 cohorts plus post-release convergence"
)]
async fn add_path_dual_stack_beside_held_family_reads_one_page_per_step() {
    let routes = 4 * REGISTRATION_PAGE_SIZE;
    let page = REGISTRATION_PAGE_SIZE * 2;
    for clients in [8u8, 32u8] {
        let (tx, rx) = mpsc::channel(usize::from(clients) + 8);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(CLUSTER_ID),
            BgpMetrics::new(),
        )
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(SRC_X).into(),
                    families: vec![V4],
                },
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(V6_WAITER).into(),
                    families: vec![V6],
                },
            ],
        });
        manager.initial_dump_defer_min_routes = 1;
        manager.initial_member_replays.min_routes = Some(1);
        for src in [SRC_X, SRC_Y] {
            register_rr_source(&mut manager, src, 1);
            let announced = (0..routes)
                .map(|i| ibgp_route(v4_prefix(i), src, IpAddr::V4(src), 100, Vec::new()))
                .collect();
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 1,
                peer: peer_v4(src),
                announced,
                withdrawn: Vec::new(),
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: None,
            });
            drain_route_chunks(&mut manager);
        }
        // Arm IPv6 hold and seed both non-exempt V6 routes and an exempt local V6 blackhole.
        register_rr_source_with_families(&mut manager, V6_WAITER, 1, vec![V4, V6]);
        let v6_held_routes: Vec<Route> = (0..16)
            .map(|i| {
                ibgp_route(
                    v6_prefix(i),
                    V6_WAITER,
                    IpAddr::V4(V6_WAITER),
                    100,
                    Vec::new(),
                )
            })
            .collect();
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: peer_v4(V6_WAITER),
            announced: v6_held_routes,
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        let exempt_v6 = v6_prefix(99_000);
        let (reply, mut rx) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute {
            route: local_blackhole_route(exempt_v6),
            reply,
        });
        rx.try_recv().unwrap().unwrap();
        // Release IPv4 while IPv6 stays held.
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(SRC_X),
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        drain_unicast_release(&mut manager);
        assert!(!manager.selection_deferred(V4));
        assert!(manager.selection_deferred(V6));
        manager.flush_poll_budget = Duration::ZERO;
        let metrics = manager.metrics.clone();

        let mut receivers = Vec::new();
        for c in 0..clients {
            let addr = Ipv4Addr::new(10, 201, 0, c + 1);
            let (outbound_tx, outbound_rx) = mpsc::channel(4096);
            tx.try_send(rr_client_peer_up(
                addr,
                1,
                outbound_tx,
                vec![V4, V6],
                None,
                vec![(V4, 2), (V6, 2)],
                None,
            ))
            .unwrap();
            receivers.push((
                outbound_rx,
                HashSet::<(Prefix, u32)>::new(),
                Vec::<(Afi, Safi)>::new(),
            ));
        }

        let mut peak = 0usize;
        let mut actor = Box::pin(manager.run_actor());
        let v4_done = poll_fn(|context| {
            let before = candidate_paths_read();
            assert!(actor.as_mut().poll(context).is_pending());
            peak = peak.max(candidate_paths_read() - before);
            for (rx, rows, markers) in &mut receivers {
                while let Ok(update) = rx.try_recv() {
                    for route in update.announce.iter() {
                        rows.insert((route.prefix, route.path_id));
                    }
                    markers.extend(&update.end_of_rib);
                }
            }
            if receivers.iter().all(|(_, _, m)| m.contains(&V4)) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        tokio::time::timeout(Duration::from_mins(5), v4_done)
            .await
            .expect("all dual-stack clients receive IPv4 EoR while IPv6 stays held");

        assert!(
            peak <= page + 2,
            "dual-stack held join (K={clients}) exceeded one page per step: peak={peak}, page={page}"
        );
        assert_paced_fallbacks(&metrics, &[]);
        for (_, rows, markers) in &receivers {
            assert_eq!(markers.as_slice(), &[V4], "IPv6 EoR must stay held");
            let v4_rows = rows
                .iter()
                .filter(|(p, _)| matches!(p, Prefix::V4(_)))
                .count();
            let v6_rows: Vec<_> = rows
                .iter()
                .filter(|(p, _)| matches!(p, Prefix::V6(_)))
                .map(|(p, _)| *p)
                .collect();
            assert_eq!(v4_rows, routes * 2);
            assert_eq!(
                v6_rows,
                vec![exempt_v6],
                "only exempt local V6 route may pass during hold"
            );
        }

        // Now release IPv6 and confirm every client receives all V6 routes + V6 EoR.
        tx.try_send(RibUpdate::EndOfRib {
            peer: peer_v4(V6_WAITER),
            session_id: 1,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        })
        .unwrap();
        let v6_done = poll_fn(|context| {
            assert!(actor.as_mut().poll(context).is_pending());
            for (rx, rows, markers) in &mut receivers {
                while let Ok(update) = rx.try_recv() {
                    for route in update.announce.iter() {
                        rows.insert((route.prefix, route.path_id));
                    }
                    markers.extend(&update.end_of_rib);
                }
            }
            if receivers.iter().all(|(_, _, m)| m.contains(&V6)) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        tokio::time::timeout(Duration::from_mins(5), v6_done)
            .await
            .expect("all dual-stack clients receive IPv6 rows + EoR on release");
        for (_, rows, markers) in &receivers {
            assert_eq!(markers.as_slice(), &[V4, V6]);
            let v6_rows = rows
                .iter()
                .filter(|(p, _)| matches!(p, Prefix::V6(_)))
                .count();
            assert_eq!(
                v6_rows,
                16 + 1,
                "all 16 held V6 routes + 1 exempt local V6 route"
            );
        }
    }
}

/// Candidate-budget regression: prefixes with 200 candidates each must count
/// their candidates toward `PAGE_CANDIDATE_BUDGET` (16,384), not just 1 per
/// prefix. Red on `18a2ecada` for both ORR and Add-Path.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "test populates 200 candidates per prefix for ORR and Add-Path paths"
)]
async fn first_table_page_counts_candidate_paths() {
    const CANDIDATES_PER_PREFIX: usize = 200;
    const PREFIXES: usize = 300; // 300 * 200 = 60,000; 256 bucket visits hits >100 prefixes (>20,000 > 16,384)
    let _guard = PageSizeGuard::set(256, PAGE_CANDIDATE_BUDGET);
    for use_orr in [true, false] {
        let (tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(CLUSTER_ID),
            BgpMetrics::new(),
        );
        manager.initial_dump_defer_min_routes = 1;
        manager.initial_member_replays.min_routes = Some(1);
        if use_orr {
            register_rr_source(&mut manager, ORR_FEED, 1);
            manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                session_id: 1,
                peer: peer_v4(ORR_FEED),
                announced: square_topology(ORR_FEED),
                withdrawn: Vec::new(),
            });
        }
        for s in 0..CANDIDATES_PER_PREFIX {
            let addr = Ipv4Addr::new(
                10,
                240,
                u8::try_from(s >> 8).unwrap(),
                u8::try_from((s & 0xff) + 1).unwrap(),
            );
            let nh = if s % 2 == 0 { orr_nh_x() } else { orr_nh_y() };
            register_rr_source(&mut manager, addr, 1);
            let announced = (0..PREFIXES)
                .map(|p| ibgp_route(v4_prefix(p), addr, nh, 100, Vec::new()))
                .collect();
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 1,
                peer: peer_v4(addr),
                announced,
                withdrawn: Vec::new(),
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: None,
            });
            drain_route_chunks(&mut manager);
        }
        assert_eq!(manager.loc_rib.len(), PREFIXES);
        manager.flush_poll_budget = Duration::ZERO;
        let metrics = manager.metrics.clone();

        let (outbound_tx, mut outbound_rx) = mpsc::channel(4096);
        let client_addr = Ipv4Addr::new(10, 202, 0, 1);
        let (vantage, add_path) = if use_orr {
            (Some(orr_vantage_b()), Vec::new())
        } else {
            (None, vec![(V4, 2)])
        };
        tx.try_send(rr_client_peer_up(
            client_addr,
            1,
            outbound_tx,
            vec![V4],
            vantage,
            add_path,
            None,
        ))
        .unwrap();

        let mut peak = 0usize;
        let mut pages_with_work = 0usize;
        let mut got_rows = HashSet::new();
        let mut eor = 0usize;
        let mut actor = Box::pin(manager.run_actor());
        let done = poll_fn(|context| {
            let before = candidate_paths_read();
            assert!(actor.as_mut().poll(context).is_pending());
            let delta = candidate_paths_read() - before;
            if delta > 0 {
                pages_with_work += 1;
                peak = peak.max(delta);
            }
            while let Ok(update) = outbound_rx.try_recv() {
                for route in update.announce.iter() {
                    got_rows.insert((route.prefix, route.path_id));
                }
                if update.end_of_rib.contains(&V4) {
                    eor += 1;
                }
            }
            if eor > 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        tokio::time::timeout(Duration::from_mins(2), done)
            .await
            .expect("candidate-heavy first table finishes");

        let expected_rows = if use_orr { PREFIXES } else { PREFIXES * 2 };
        assert_eq!(got_rows.len(), expected_rows);
        assert_eq!(eor, 1);
        assert_paced_fallbacks(&metrics, &[]);
        assert!(
            peak <= PAGE_CANDIDATE_BUDGET,
            "use_orr={use_orr}: 200-candidate prefixes must cap a page at {PAGE_CANDIDATE_BUDGET} candidates, got peak={peak} across {pages_with_work} steps"
        );
        assert!(
            pages_with_work >= 2,
            "use_orr={use_orr}: 24,000 candidates must span at least 2 pages, got {pages_with_work}"
        );
    }
}

/// Pending and registered `first_table_page_families` + `joins_in_pages` must
/// agree for ORR (without Add-Path), dual-stack beside a held sibling family,
/// and ineligible combinations (ORR without unicast, both families held).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "matrix verifies pending and registered eligibility across six ORR and hold cases"
)]
fn pending_and_registered_first_table_answers_agree_for_orr_and_dual_stack_hold() {
    #[derive(Clone, Copy, Debug)]
    enum Case {
        OrrV4,
        OrrNoUnicast,
        AddPathDualStackV6Held,
        OrrDualStackV6Held,
        AddPathDualStackBothHeld,
        AddPathV4OnlyHeld,
    }
    let _guard = PageSizeGuard::set(1, 16);
    for (case, expected) in [
        (Case::OrrV4, true),
        (Case::OrrNoUnicast, false),
        (Case::AddPathDualStackV6Held, true),
        (Case::OrrDualStackV6Held, true),
        (Case::AddPathDualStackBothHeld, false),
        (Case::AddPathV4OnlyHeld, false),
    ] {
        let (tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(CLUSTER_ID),
            BgpMetrics::new(),
        );
        if matches!(
            case,
            Case::AddPathDualStackV6Held
                | Case::OrrDualStackV6Held
                | Case::AddPathDualStackBothHeld
                | Case::AddPathV4OnlyHeld
        ) {
            let waiters = match case {
                Case::AddPathDualStackV6Held | Case::OrrDualStackV6Held => vec![
                    SelectionDeferralWaiterConfig {
                        peer: peer_v4(SRC_X).into(),
                        families: vec![V4],
                    },
                    SelectionDeferralWaiterConfig {
                        peer: peer_v4(V6_WAITER).into(),
                        families: vec![V6],
                    },
                ],
                Case::AddPathDualStackBothHeld => vec![SelectionDeferralWaiterConfig {
                    peer: peer_v4(V6_WAITER).into(),
                    families: vec![V4, V6],
                }],
                Case::AddPathV4OnlyHeld => vec![SelectionDeferralWaiterConfig {
                    peer: peer_v4(V6_WAITER).into(),
                    families: vec![V4],
                }],
                _ => unreachable!(),
            };
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(2),
                waiters,
            });
        }
        manager.initial_dump_defer_min_routes = 1;
        manager.initial_member_replays.min_routes = Some(1);
        register_rr_source_with_families(&mut manager, SRC_X, 1, vec![V4]);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: peer_v4(SRC_X),
            announced: vec![
                ibgp_route(v4_prefix(0), SRC_X, orr_nh_x(), 100, Vec::new()),
                ibgp_route(v4_prefix(1), SRC_X, orr_nh_x(), 100, Vec::new()),
            ],
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        if matches!(
            case,
            Case::AddPathDualStackV6Held
                | Case::OrrDualStackV6Held
                | Case::AddPathDualStackBothHeld
                | Case::AddPathV4OnlyHeld
        ) {
            register_rr_source_with_families(&mut manager, V6_WAITER, 1, vec![V4, V6]);
        }
        if matches!(
            case,
            Case::AddPathDualStackV6Held | Case::OrrDualStackV6Held
        ) {
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(SRC_X),
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            });
            drain_unicast_release(&mut manager);
        }

        // Queue a pending update so `PeerUp` parks in `pending_initial_registrations`.
        tx.try_send(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: peer_v4(SRC_X),
            announced: vec![ibgp_route(v4_prefix(2), SRC_X, orr_nh_x(), 100, Vec::new())],
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        })
        .unwrap();

        let client_addr = Ipv4Addr::new(10, 203, 0, 1);
        let peer = peer_v4(client_addr);
        let (out_tx, _out_rx) = mpsc::channel(64);
        let (sendable, vantage, add_path) = match case {
            Case::OrrV4 => (vec![V4], Some(orr_vantage_b()), Vec::new()),
            Case::OrrNoUnicast => (
                vec![(Afi::Ipv4, Safi::MplsVpn)],
                Some(orr_vantage_b()),
                Vec::new(),
            ),
            Case::AddPathDualStackV6Held | Case::AddPathDualStackBothHeld => {
                (vec![V4, V6], None, vec![(V4, 2), (V6, 2)])
            }
            Case::OrrDualStackV6Held => (vec![V4, V6], Some(orr_vantage_b()), Vec::new()),
            Case::AddPathV4OnlyHeld => (vec![V4], None, vec![(V4, 2)]),
        };
        manager.handle_update(rr_client_peer_up(
            client_addr,
            1,
            out_tx,
            sendable,
            vantage,
            add_path,
            None,
        ));
        assert!(manager.pending_initial_registrations.contains(&peer));
        let pending = manager
            .live_sessions
            .get(&peer)
            .and_then(|s| s.last())
            .expect("waiting registration");
        assert_eq!(
            manager
                .first_table_page_families(peer, Some(pending))
                .is_some(),
            expected,
            "{case:?}: pending first_table_page_families"
        );
        assert_eq!(
            manager.joins_in_pages(peer),
            expected,
            "{case:?}: joins_in_pages"
        );
        manager.complete_outbound_registration(peer);
        assert_eq!(
            manager.loc_rib.first_table_open(peer),
            expected,
            "{case:?}: scan started"
        );
        assert_eq!(
            manager.first_table_page_families(peer, None).is_some(),
            expected,
            "{case:?}: registered first_table_page_families"
        );
    }
}

// ---- Random-history differential oracle (3,072 seeds) ----

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
    }
}

#[derive(Clone, Copy, Debug)]
enum OracleMode {
    OrrV4,
    AddPathDualStackHeld,
    OrrDualStackHeld,
    OrrAddPathV4,
}

impl OracleMode {
    fn from_seed(seed: u64) -> Self {
        match seed % 4 {
            0 => Self::OrrV4,
            1 => Self::AddPathDualStackHeld,
            2 => Self::OrrDualStackHeld,
            _ => Self::OrrAddPathV4,
        }
    }

    fn dual_stack_held(self) -> bool {
        matches!(self, Self::AddPathDualStackHeld | Self::OrrDualStackHeld)
    }

    fn has_orr(self) -> bool {
        matches!(
            self,
            Self::OrrV4 | Self::OrrDualStackHeld | Self::OrrAddPathV4
        )
    }

    fn add_path_limit(self) -> u32 {
        match self {
            Self::AddPathDualStackHeld | Self::OrrAddPathV4 => 2,
            Self::OrrV4 | Self::OrrDualStackHeld => 0,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WireState {
    routes: BTreeMap<(Prefix, u32), (PeerId, IpAddr, u32)>,
    markers: HashMap<(Afi, Safi), usize>,
}

impl WireState {
    fn path_sets(&self) -> BTreeMap<Prefix, BTreeSet<(PeerId, IpAddr, u32)>> {
        let mut by_prefix: BTreeMap<Prefix, BTreeSet<(PeerId, IpAddr, u32)>> = BTreeMap::new();
        for (&(prefix, _path_id), &val) in &self.routes {
            by_prefix.entry(prefix).or_default().insert(val);
        }
        by_prefix
    }

    fn apply(&mut self, update: &OutboundRouteUpdate) {
        for &(prefix, path_id) in update.withdraw.iter().chain(update.shared_withdraw.iter()) {
            self.routes.remove(&(prefix, path_id));
        }
        for route in update.announce.iter() {
            let lp = route
                .attributes
                .iter()
                .find_map(|a| match a {
                    PathAttribute::LocalPref(lp) => Some(*lp),
                    _ => None,
                })
                .unwrap_or(0);
            self.routes.insert(
                (route.prefix, route.path_id),
                (route.peer, route.next_hop, lp),
            );
        }
        for &family in &update.end_of_rib {
            *self.markers.entry(family).or_default() += 1;
        }
    }
}

fn oracle_policy(kind: usize) -> Option<rustbgpd_policy::PolicyChain> {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};
    match kind {
        0 => None,
        1 => Some(deny_prefixes_chain(&[
            v4_prefix(0),
            v4_prefix(2),
            v4_prefix(4),
        ])),
        2 => Some(deny_prefixes_chain(&[
            v4_prefix(1),
            v4_prefix(3),
            v6_prefix(0),
        ])),
        _ => Some(PolicyChain::new(vec![Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Permit,
        }])),
    }
}

struct Arm {
    manager: RibManager,
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    wire: WireState,
    session_id: u64,
    capacity: usize,
    paused: bool,
}

impl Arm {
    fn new(mode: OracleMode, paged: bool, capacity: usize) -> Self {
        let (_tx, rib_rx) = mpsc::channel(64);
        let mut manager = RibManager::new(
            rib_rx,
            dummy_query_rx(),
            None,
            Some(CLUSTER_ID),
            BgpMetrics::new(),
        );
        if mode.dual_stack_held() {
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters: vec![
                    SelectionDeferralWaiterConfig {
                        peer: peer_v4(SRC_X).into(),
                        families: vec![V4],
                    },
                    SelectionDeferralWaiterConfig {
                        peer: peer_v4(V6_WAITER).into(),
                        families: vec![V6],
                    },
                ],
            });
        }
        if paged {
            manager.initial_dump_defer_min_routes = 1;
            manager.initial_member_replays.min_routes = Some(1);
        } else {
            manager.initial_dump_defer_min_routes = usize::MAX;
            manager.initial_member_replays.min_routes = Some(usize::MAX);
        }
        manager.flush_poll_budget = Duration::ZERO;
        register_rr_source(&mut manager, ORR_FEED, 1);
        register_rr_source_with_families(&mut manager, SRC_X, 1, vec![V4]);
        register_rr_source(&mut manager, SRC_Y, 1);
        if mode.dual_stack_held() {
            register_rr_source_with_families(&mut manager, V6_WAITER, 1, vec![V4, V6]);
        }
        Self {
            manager,
            rx: None,
            wire: WireState::default(),
            session_id: 0,
            capacity,
            paused: false,
        }
    }

    fn drain_wire(&mut self) {
        if self.paused {
            return;
        }
        if let Some(rx) = &mut self.rx {
            while let Ok(update) = rx.try_recv() {
                self.wire.apply(&update);
            }
        }
    }

    fn step(&mut self, peer: PeerId) {
        self.drain_wire();
        self.manager.settle_orr_rebuild();
        if self.manager.source_departure.is_some() {
            self.manager.advance_source_departure();
        }
        if self.manager.unicast_release_runnable() {
            self.manager.advance_unicast_release();
        }
        if self.manager.resync_tick_pending() || self.manager.eor_retry_pending(peer) {
            let _ = self.manager.resync_dirty_peers(true);
        }
        self.drain_wire();
    }

    fn settle(&mut self, peer: PeerId) {
        self.paused = false;
        for _ in 0..20_000 {
            self.step(peer);
            drain_route_chunks(&mut self.manager);
            if !self.manager.loc_rib.first_table_open(peer)
                && !self.manager.dirty_peers.contains(&peer)
                && !self.manager.force_outbound_peers.contains(&peer)
                && self.manager.owing(peer).is_none()
                && self.manager.source_departure.is_none()
                && !self.manager.unicast_release_runnable()
                && !self.manager.resync_tick_pending()
                && !self.manager.eor_retry_pending(peer)
            {
                break;
            }
        }
        self.drain_wire();
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "differential random-history oracle drives all interleaved event classes in one seed loop"
)]
fn run_oracle_seed(seed: u64) {
    let mode = OracleMode::from_seed(seed);
    let mut rng = Rng::new(seed);
    let capacity = [2usize, 3, 4, 64][rng.next(4)];
    let client_addr = Ipv4Addr::new(10, 210, 0, 1);
    let client_peer = peer_v4(client_addr);
    let mut paged = Arm::new(mode, true, capacity);
    let mut reference = Arm::new(mode, false, 4096);

    let sendable = if mode.dual_stack_held() {
        vec![V4, V6]
    } else {
        vec![V4]
    };
    let vantage = mode.has_orr().then(orr_vantage_b);
    let add_path: Vec<_> = if mode.add_path_limit() > 0 {
        sendable
            .iter()
            .copied()
            .map(|f| (f, mode.add_path_limit()))
            .collect()
    } else {
        Vec::new()
    };

    // Initial BGP-LS topology (sometimes start unresolved!).
    let init_topo = rng.next(3);
    if init_topo != 2 {
        let topo = if init_topo == 0 {
            square_topology(ORR_FEED)
        } else {
            flipped_square_topology(ORR_FEED)
        };
        for arm in [&mut paged, &mut reference] {
            arm.manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                session_id: 1,
                peer: peer_v4(ORR_FEED),
                announced: topo.clone(),
                withdrawn: Vec::new(),
            });
        }
    }

    // Seed 18 IPv4 prefixes (and 6 IPv6 prefixes when dual-stack) + optional local blackholes.
    let mut initial_x = Vec::new();
    let mut initial_y = Vec::new();
    for i in 0..18 {
        let comm_x = if rng.next(4) == 0 {
            vec![0xFDE8_0001]
        } else {
            Vec::new()
        };
        let comm_y = if rng.next(4) == 0 {
            vec![0xFDE8_0001]
        } else {
            Vec::new()
        };
        initial_x.push(ibgp_route(v4_prefix(i), SRC_X, orr_nh_x(), 100, comm_x));
        if rng.next(3) != 0 {
            initial_y.push(ibgp_route(v4_prefix(i), SRC_Y, orr_nh_y(), 100, comm_y));
        }
    }
    let initial_v6: Vec<Route> = if mode.dual_stack_held() {
        (0..6)
            .map(|i| ibgp_route(v6_prefix(i), V6_WAITER, orr_nh_x(), 100, Vec::new()))
            .collect()
    } else {
        Vec::new()
    };
    let init_bh_v6 = mode.dual_stack_held() && rng.next(2) == 0;
    for arm in [&mut paged, &mut reference] {
        for (src, routes) in [(SRC_X, &initial_x), (SRC_Y, &initial_y)] {
            arm.manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 1,
                peer: peer_v4(src),
                announced: routes.clone(),
                withdrawn: Vec::new(),
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: None,
            });
            drain_route_chunks(&mut arm.manager);
        }
        if !initial_v6.is_empty() {
            arm.manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 1,
                peer: peer_v4(V6_WAITER),
                announced: initial_v6.clone(),
                withdrawn: Vec::new(),
                flowspec_announced: Vec::new(),
                flowspec_withdrawn: Vec::new(),
                evpn_announced: Vec::new(),
                evpn_withdrawn: Vec::new(),
                validated_with: None,
            });
            drain_route_chunks(&mut arm.manager);
        }
        if init_bh_v6 {
            let (reply, mut rx) = oneshot::channel();
            arm.manager.handle_update(RibUpdate::InjectRoute {
                route: local_blackhole_route(v6_prefix(100)),
                reply,
            });
            rx.try_recv().unwrap().unwrap();
        }
        if mode.dual_stack_held() {
            arm.manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(SRC_X),
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            });
            drain_unicast_release(&mut arm.manager);
        }
    }

    // Join client on both arms (paged must open a first-table scan!).
    let init_policy = oracle_policy(rng.next(4));
    for arm in [&mut paged, &mut reference] {
        arm.session_id += 1;
        let (out_tx, out_rx) = mpsc::channel(arm.capacity);
        arm.rx = Some(out_rx);
        arm.wire = WireState::default();
        arm.manager.handle_update(rr_client_peer_up(
            client_addr,
            arm.session_id,
            out_tx,
            sendable.clone(),
            vantage,
            add_path.clone(),
            init_policy.clone(),
        ));
    }
    assert!(
        paged.manager.loc_rib.first_table_open(client_peer),
        "seed {seed} ({mode:?}): paged arm must open a first-table scan"
    );
    assert!(
        !reference.manager.loc_rib.first_table_open(client_peer),
        "seed {seed} ({mode:?}): reference arm must join in one step"
    );

    let mut v6_released = !mode.dual_stack_held();
    let mut topo_present = init_topo != 2;
    let mut current_policy_kind = 0usize;

    for step_idx in 0..24 {
        // Advance paged arm by 0..=2 steps to interleave events between pages!
        let polls = rng.next(3);
        for _ in 0..polls {
            paged.step(client_peer);
            reference.step(client_peer);
        }
        // Randomly toggle receiver backpressure on the paged arm's small queue.
        if rng.next(5) == 0 {
            paged.paused = !paged.paused;
        }
        let op = rng.next(11);
        match op {
            0..=2 => {
                // Announce or update a unicast route (including non-Loc-RIB-best candidate).
                let idx = rng.next(20);
                let src_is_x = rng.next(2) == 0;
                let (src, nh) = if src_is_x {
                    (SRC_X, orr_nh_x())
                } else {
                    (SRC_Y, orr_nh_y())
                };
                let lp = [90, 100, 110][rng.next(3)];
                let comm = if rng.next(3) == 0 {
                    vec![0xFDE8_0001]
                } else {
                    Vec::new()
                };
                let prefix = if mode.dual_stack_held() && rng.next(4) == 0 {
                    v6_prefix(idx % 8)
                } else {
                    v4_prefix(idx)
                };
                let route = ibgp_route(prefix, src, nh, lp, comm);
                for arm in [&mut paged, &mut reference] {
                    arm.manager.handle_update(RibUpdate::RoutesReceived {
                        session_id: 1,
                        peer: peer_v4(src),
                        announced: vec![route.clone()],
                        withdrawn: Vec::new(),
                        flowspec_announced: Vec::new(),
                        flowspec_withdrawn: Vec::new(),
                        evpn_announced: Vec::new(),
                        evpn_withdrawn: Vec::new(),
                        validated_with: None,
                    });
                    drain_route_chunks(&mut arm.manager);
                }
            }
            3..=4 => {
                // Withdraw a unicast candidate.
                let idx = rng.next(20);
                let src = if rng.next(2) == 0 { SRC_X } else { SRC_Y };
                let prefix = if mode.dual_stack_held() && rng.next(4) == 0 {
                    v6_prefix(idx % 8)
                } else {
                    v4_prefix(idx)
                };
                for arm in [&mut paged, &mut reference] {
                    arm.manager.handle_update(RibUpdate::RoutesReceived {
                        session_id: 1,
                        peer: peer_v4(src),
                        announced: Vec::new(),
                        withdrawn: vec![(prefix, 0)],
                        flowspec_announced: Vec::new(),
                        flowspec_withdrawn: Vec::new(),
                        evpn_announced: Vec::new(),
                        evpn_withdrawn: Vec::new(),
                        validated_with: None,
                    });
                    drain_route_chunks(&mut arm.manager);
                }
            }
            5 => {
                // BGP-LS topology change: flip costs, withdraw, or restore.
                let action = rng.next(3);
                let (announced, withdrawn) = match action {
                    0 => {
                        topo_present = true;
                        (square_topology(ORR_FEED), Vec::new())
                    }
                    1 => {
                        topo_present = true;
                        (flipped_square_topology(ORR_FEED), Vec::new())
                    }
                    _ => {
                        let w = if topo_present {
                            topo_present = false;
                            square_topology(ORR_FEED)
                                .into_iter()
                                .map(|r| r.key())
                                .collect()
                        } else {
                            topo_present = true;
                            Vec::new()
                        };
                        let a = if w.is_empty() {
                            square_topology(ORR_FEED)
                        } else {
                            Vec::new()
                        };
                        (a, w)
                    }
                };
                for arm in [&mut paged, &mut reference] {
                    arm.manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                        session_id: 1,
                        peer: peer_v4(ORR_FEED),
                        announced: announced.clone(),
                        withdrawn: withdrawn.clone(),
                    });
                }
            }
            6 => {
                // Export policy change mid-pages.
                current_policy_kind = (current_policy_kind + 1 + rng.next(3)) % 4;
                let pol = oracle_policy(current_policy_kind);
                for arm in [&mut paged, &mut reference] {
                    let (reply, _rx) = oneshot::channel();
                    arm.manager
                        .handle_update(RibUpdate::ReplacePeerExportPolicy {
                            peer: client_peer,
                            expected_registration: None,
                            export_policy: pol.clone(),
                            reply,
                        });
                }
            }
            7 => {
                // Route Refresh or forced outbound resend mid-pages.
                if rng.next(2) == 0 {
                    for arm in [&mut paged, &mut reference] {
                        arm.manager.handle_update(RibUpdate::RouteRefreshRequest {
                            peer: client_peer,
                            session_id: arm.session_id,
                            afi: Afi::Ipv4,
                            safi: Safi::Unicast,
                            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                        });
                    }
                } else {
                    for arm in [&mut paged, &mut reference] {
                        let (reply, _rx) = oneshot::channel();
                        arm.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                            peer: client_peer,
                            reply,
                            done: None,
                        });
                    }
                }
            }
            8 if !v6_released => {
                // Release held IPv6 family during IPv4 pages!
                v6_released = true;
                for arm in [&mut paged, &mut reference] {
                    arm.manager.handle_update(RibUpdate::EndOfRib {
                        peer: peer_v4(V6_WAITER),
                        session_id: 1,
                        afi: Afi::Ipv6,
                        safi: Safi::Unicast,
                    });
                }
            }
            9 if step_idx % 7 == 3 => {
                // Client flap or vantage change (PeerDown + PeerUp, or superseding PeerUp).
                let pol = oracle_policy(current_policy_kind);
                let supersede = rng.next(2) == 0;
                let new_vantage = if mode.has_orr() {
                    [
                        Some(orr_vantage_b()),
                        Some(IpAddr::V4(Ipv4Addr::new(10, 0, A, X))),
                        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 99))),
                    ][rng.next(3)]
                } else {
                    vantage
                };
                for arm in [&mut paged, &mut reference] {
                    let old_sid = arm.session_id;
                    if !supersede {
                        arm.manager.handle_update(RibUpdate::PeerDown {
                            peer: client_peer,
                            session_id: old_sid,
                        });
                    }
                    arm.session_id += 1;
                    let (out_tx, out_rx) = mpsc::channel(arm.capacity);
                    arm.rx = Some(out_rx);
                    arm.wire = WireState::default();
                    arm.paused = false;
                    let mut up = rr_client_peer_up(
                        client_addr,
                        arm.session_id,
                        out_tx,
                        sendable.clone(),
                        new_vantage,
                        add_path.clone(),
                        pol.clone(),
                    );
                    if supersede && let RibUpdate::PeerUp { supersedes, .. } = &mut up {
                        *supersedes = std::num::NonZeroU64::new(old_sid);
                    }
                    arm.manager.handle_update(up);
                }
            }
            _ => {
                // Toggle an exempt local blackhole route (V4 or held V6).
                let prefix = if mode.dual_stack_held() && rng.next(2) == 0 {
                    v6_prefix(100)
                } else {
                    v4_prefix(100)
                };
                let add = rng.next(2) == 0;
                for arm in [&mut paged, &mut reference] {
                    if add {
                        let (reply, mut rx) = oneshot::channel();
                        arm.manager.handle_update(RibUpdate::InjectRoute {
                            route: local_blackhole_route(prefix),
                            reply,
                        });
                        let _ = rx.try_recv();
                    } else {
                        let (reply, mut rx) = oneshot::channel();
                        arm.manager.handle_update(RibUpdate::WithdrawInjected {
                            prefix,
                            path_id: 0,
                            allow_missing: true,
                            owner: String::new(),
                            override_owner: false,
                            reply,
                        });
                        let _ = rx.try_recv();
                    }
                }
            }
        }
    }

    // If V6 is still held, verify V4 converges and V6 EoR has NOT leaked yet,
    // then release V6 and verify full convergence!
    if !v6_released {
        paged.paused = false;
        for _ in 0..2_000 {
            paged.step(client_peer);
            reference.step(client_peer);
            if paged.wire.markers.get(&V4).copied().unwrap_or(0) >= 1
                && reference.wire.markers.get(&V4).copied().unwrap_or(0) >= 1
                && !paged.manager.loc_rib.first_table_open(client_peer)
                && !paged.manager.resync_tick_pending()
                && !reference.manager.resync_tick_pending()
            {
                break;
            }
        }
        assert_eq!(
            paged.wire.markers.get(&V6).copied().unwrap_or(0),
            0,
            "seed {seed} ({mode:?}): held V6 EoR leaked before release"
        );
        assert_eq!(
            paged.wire.path_sets(),
            reference.wire.path_sets(),
            "seed {seed} ({mode:?}): pre-release wire mismatch while V6 still held              (cap={}, tx_cap={:?}, first_table_open={}, dirty={}, dirty_due={}, partial_caught_up={}, resync_held={}, sel_resync_held={}, parked={}, op_live={}, force={}, tick_pending={}, owing={:?}, v4_eor={}, ref_v4_eor={})",
            paged.capacity,
            paged
                .manager
                .outbound_peers
                .get(&client_peer)
                .map(mpsc::Sender::capacity),
            paged.manager.loc_rib.first_table_open(client_peer),
            paged.manager.dirty_peers.contains(&client_peer),
            paged.manager.dirty_unit_due(client_peer),
            paged.manager.selection_partial_caught_up(client_peer),
            paged.manager.resync_unit_held(client_peer),
            paged.manager.selection_resync_held(client_peer),
            paged.manager.held_policy_retry_parked(client_peer),
            paged.manager.outbound_operation_live(client_peer),
            paged.manager.force_outbound_peers.contains(&client_peer),
            paged.manager.resync_tick_pending(),
            paged
                .manager
                .owing(client_peer)
                .map(super::super::outbound_owing::PeerOwing::rendered),
            paged.wire.markers.get(&V4).copied().unwrap_or(0),
            reference.wire.markers.get(&V4).copied().unwrap_or(0),
        );
        for arm in [&mut paged, &mut reference] {
            arm.manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(V6_WAITER),
                session_id: 1,
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
            });
        }
    }

    paged.settle(client_peer);
    reference.settle(client_peer);

    assert!(
        !paged.manager.loc_rib.first_table_open(client_peer),
        "seed {seed} ({mode:?}): paged scan stayed open (cap={}, tx_cap={:?}, dirty={}, dirty_due={}, op_live={}, force={}, tick_pending={}, owing={:?}, eor_pending={:?})",
        paged.capacity,
        paged
            .manager
            .outbound_peers
            .get(&client_peer)
            .map(mpsc::Sender::capacity),
        paged.manager.dirty_peers.contains(&client_peer),
        paged.manager.dirty_unit_due(client_peer),
        paged.manager.outbound_operation_live(client_peer),
        paged.manager.force_outbound_peers.contains(&client_peer),
        paged.manager.resync_tick_pending(),
        paged
            .manager
            .owing(client_peer)
            .map(super::super::outbound_owing::PeerOwing::rendered),
        paged.manager.eor_pending(client_peer),
    );
    assert!(
        !paged.manager.dirty_peers.contains(&client_peer),
        "seed {seed} ({mode:?}): paged peer stayed dirty"
    );
    assert!(
        paged.manager.owing(client_peer).is_none(),
        "seed {seed} ({mode:?}): paged peer kept owed state"
    );
    assert_eq!(
        paged.wire.path_sets(),
        reference.wire.path_sets(),
        "seed {seed} ({mode:?}): final wire routes diverged from one-step join"
    );
    assert_eq!(
        paged.wire.routes.len(),
        reference.wire.routes.len(),
        "seed {seed} ({mode:?}): final wire path count diverged"
    );
    let paged_out: BTreeMap<Prefix, BTreeSet<(PeerId, IpAddr)>> = paged
        .manager
        .adj_ribs_out
        .get(&client_peer)
        .map_or_else(BTreeMap::new, |out| {
            let mut m: BTreeMap<Prefix, BTreeSet<(PeerId, IpAddr)>> = BTreeMap::new();
            for r in out.iter() {
                m.entry(r.prefix).or_default().insert((r.peer, r.next_hop));
            }
            m
        });
    let ref_out: BTreeMap<Prefix, BTreeSet<(PeerId, IpAddr)>> = reference
        .manager
        .adj_ribs_out
        .get(&client_peer)
        .map_or_else(BTreeMap::new, |out| {
            let mut m: BTreeMap<Prefix, BTreeSet<(PeerId, IpAddr)>> = BTreeMap::new();
            for r in out.iter() {
                m.entry(r.prefix).or_default().insert((r.peer, r.next_hop));
            }
            m
        });
    assert_eq!(
        paged_out, ref_out,
        "seed {seed} ({mode:?}): final Adj-RIB-Out diverged"
    );
    let paged_denied: BTreeSet<_> = paged
        .manager
        .policy_filtered_routes
        .get(&client_peer)
        .into_iter()
        .flat_map(|m| {
            m.values()
                .flat_map(|s| s.iter().map(|k| (k.prefix, k.source_peer, k.path_id)))
        })
        .collect();
    let ref_denied: BTreeSet<_> = reference
        .manager
        .policy_filtered_routes
        .get(&client_peer)
        .into_iter()
        .flat_map(|m| {
            m.values()
                .flat_map(|s| s.iter().map(|k| (k.prefix, k.source_peer, k.path_id)))
        })
        .collect();
    assert_eq!(
        paged_denied, ref_denied,
        "seed {seed} ({mode:?}): policy_filtered_routes diverged"
    );
    for &family in &sendable {
        let paged_eors = paged.wire.markers.get(&family).copied().unwrap_or(0);
        let ref_eors = reference.wire.markers.get(&family).copied().unwrap_or(0);
        assert!(
            paged_eors >= 1 && ref_eors >= 1,
            "seed {seed} ({mode:?}): missing End-of-RIB for {family:?} (paged={paged_eors}, ref={ref_eors})"
        );
        assert!(
            paged_eors <= ref_eors,
            "seed {seed} ({mode:?}): paged emitted extra End-of-RIB for {family:?} (paged={paged_eors}, ref={ref_eors})"
        );
    }
}

#[test]
fn orr_and_held_first_table_random_histories_batch_0() {
    let _guard = PageSizeGuard::set(4, 16);
    for seed in 0..1_024u64 {
        run_oracle_seed(seed);
    }
}

#[test]
fn orr_and_held_first_table_random_histories_batch_1() {
    let _guard = PageSizeGuard::set(4, 16);
    for seed in 1_024..2_048u64 {
        run_oracle_seed(seed);
    }
}

#[test]
fn orr_and_held_first_table_random_histories_batch_2() {
    let _guard = PageSizeGuard::set(4, 16);
    for seed in 2_048..3_072u64 {
        run_oracle_seed(seed);
    }
}

/// Held-family deferral timer expiring while live IPv4 pages are still running:
/// IPv4 rows precede IPv4 End-of-RIB, IPv6 rows precede IPv6 End-of-RIB, and
/// both families converge cleanly without leaking End-of-RIB early.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "paused-time timer-expiry test verifies ordering and convergence across both families"
)]
async fn held_family_timer_expiry_during_live_pages_orders_routes_before_eor() {
    let _guard = PageSizeGuard::set(4, 16);
    let (tx, rx) = mpsc::channel(32);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(CLUSTER_ID),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(5),
        waiters: vec![
            SelectionDeferralWaiterConfig {
                peer: peer_v4(SRC_X).into(),
                families: vec![V4],
            },
            SelectionDeferralWaiterConfig {
                peer: peer_v4(V6_WAITER).into(),
                families: vec![V6],
            },
        ],
    });
    manager.initial_dump_defer_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    for src in [SRC_X, SRC_Y] {
        register_rr_source(&mut manager, src, 1);
        let announced = (0..40)
            .map(|i| ibgp_route(v4_prefix(i), src, IpAddr::V4(src), 100, Vec::new()))
            .collect();
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: peer_v4(src),
            announced,
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    register_rr_source_with_families(&mut manager, V6_WAITER, 1, vec![V4, V6]);
    let v6_routes: Vec<Route> = (0..20)
        .map(|i| {
            ibgp_route(
                v6_prefix(i),
                V6_WAITER,
                IpAddr::V4(V6_WAITER),
                100,
                Vec::new(),
            )
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 1,
        peer: peer_v4(V6_WAITER),
        announced: v6_routes,
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(SRC_X),
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    drain_unicast_release(&mut manager);
    assert!(!manager.selection_deferred(V4));
    assert!(manager.selection_deferred(V6));
    manager.flush_poll_budget = Duration::ZERO;

    let client_addr = Ipv4Addr::new(10, 204, 0, 1);
    let (out_tx, mut out_rx) = mpsc::channel(4096);
    tx.try_send(rr_client_peer_up(
        client_addr,
        1,
        out_tx,
        vec![V4, V6],
        None,
        vec![(V4, 2), (V6, 2)],
        None,
    ))
    .unwrap();

    let mut actor = Box::pin(manager.run_actor());
    let mut seen_v4 = HashSet::new();
    let mut seen_v6 = HashSet::new();
    let mut eor_v4 = false;
    let mut eor_v6 = false;
    let mut timer_fired = false;

    for _ in 0..20_000 {
        poll_fn(|context| {
            assert!(actor.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        while let Ok(update) = out_rx.try_recv() {
            for route in update.announce.iter() {
                match route.prefix {
                    Prefix::V4(_) => {
                        assert!(!eor_v4, "IPv4 route arrived after IPv4 End-of-RIB");
                        seen_v4.insert((route.prefix, route.path_id));
                    }
                    Prefix::V6(_) => {
                        assert!(!eor_v6, "IPv6 route arrived after IPv6 End-of-RIB");
                        seen_v6.insert((route.prefix, route.path_id));
                    }
                }
            }
            if update.end_of_rib.contains(&V4) {
                assert!(!eor_v4, "duplicate IPv4 EoR");
                assert_eq!(seen_v4.len(), 80, "IPv4 EoR arrived before all IPv4 routes");
                eor_v4 = true;
            }
            if update.end_of_rib.contains(&V6) {
                assert!(!eor_v6, "duplicate IPv6 EoR");
                assert_eq!(seen_v6.len(), 20, "IPv6 EoR arrived before all IPv6 routes");
                eor_v6 = true;
            }
        }
        // Expire the IPv6 selection-deferral timer mid-IPv4-pages!
        if !timer_fired && !seen_v4.is_empty() && !eor_v4 {
            timer_fired = true;
            tokio::time::advance(Duration::from_secs(6)).await;
        } else if eor_v4 && eor_v6 {
            break;
        } else {
            tokio::time::advance(Duration::from_millis(5)).await;
        }
    }
    assert!(
        eor_v4 && eor_v6,
        "both families must finish with routes strictly before EoR"
    );
    assert!(
        timer_fired,
        "timer must have fired while IPv4 pages were still in flight"
    );
}

/// Superseding `PeerUp` changing or clearing `orr_vantage` mid-pages must
/// switch selection cleanly, deliver routes before End-of-RIB, and release the
/// old vantage when no other peer uses it.
#[test]
fn superseding_orr_vantage_change_mid_pages_rebinds_and_cleans_old_vantage() {
    let _guard = PageSizeGuard::set(4, 16);
    let (_tx, rx) = mpsc::channel(32);
    let mut manager = orr_seeded_manager(rx, 24);
    let client_addr = Ipv4Addr::new(10, 205, 0, 1);
    let client_peer = peer_v4(client_addr);
    let vantage_a = IpAddr::V4(Ipv4Addr::new(10, 0, A, X));
    let vantage_b = orr_vantage_b();

    let (out1_tx, mut out1_rx) = mpsc::channel(64);
    manager.handle_update(rr_client_peer_up(
        client_addr,
        1,
        out1_tx,
        vec![V4],
        Some(vantage_b),
        Vec::new(),
        None,
    ));
    assert!(manager.loc_rib.first_table_open(client_peer));
    // Run one page under vantage B (expects next-hop Y).
    let _ = manager.resync_dirty_peers(true);
    let mut page1_rows = 0usize;
    while let Ok(u) = out1_rx.try_recv() {
        for r in u.announce.iter() {
            assert_eq!(r.next_hop, orr_nh_y());
            page1_rows += 1;
        }
        assert_eq!(u.end_of_rib.as_slice(), &[]);
    }
    assert!(page1_rows > 0 && page1_rows < 24);
    assert!(manager.orr.resolved.contains_key(&vantage_b));

    // Supersede session 1 with session 2 bound to vantage A (prefers next-hop X).
    let (out2_tx, mut out2_rx) = mpsc::channel(64);
    let mut up2 = rr_client_peer_up(
        client_addr,
        2,
        out2_tx,
        vec![V4],
        Some(vantage_a),
        Vec::new(),
        None,
    );
    if let RibUpdate::PeerUp { supersedes, .. } = &mut up2 {
        *supersedes = std::num::NonZeroU64::new(1);
    }
    manager.handle_update(up2);
    assert!(
        !manager.orr.resolved.contains_key(&vantage_b),
        "old vantage B must be dropped once superseded"
    );
    assert!(manager.orr.resolved.contains_key(&vantage_a));

    let mut rows2 = HashMap::new();
    let mut eor2 = 0usize;
    for _ in 0..500 {
        let _ = manager.resync_dirty_peers(true);
        while let Ok(u) = out2_rx.try_recv() {
            for r in u.announce.iter() {
                assert_eq!(eor2, 0, "route arrived after End-of-RIB on session 2");
                rows2.insert(r.prefix, r.next_hop);
            }
            if u.end_of_rib.contains(&V4) {
                eor2 += 1;
            }
        }
        if eor2 > 0 && !manager.loc_rib.first_table_open(client_peer) {
            break;
        }
    }
    assert_eq!(eor2, 1);
    assert_eq!(rows2.len(), 24);
    assert!(
        rows2.values().all(|&nh| nh == orr_nh_x()),
        "vantage A must select next-hop X for all 24 prefixes"
    );

    // Supersede session 2 with session 3 having `orr_vantage: None`.
    let (out3_tx, _out3_rx) = mpsc::channel(64);
    let mut up3 = rr_client_peer_up(client_addr, 3, out3_tx, vec![V4], None, Vec::new(), None);
    if let RibUpdate::PeerUp { supersedes, .. } = &mut up3 {
        *supersedes = std::num::NonZeroU64::new(2);
    }
    manager.handle_update(up3);
    assert!(
        !manager.peer_orr_vantage.contains_key(&client_peer) && manager.orr.is_empty(),
        "clearing orr_vantage on superseding PeerUp must unbind the previous vantage"
    );
}
