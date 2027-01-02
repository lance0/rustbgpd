//! Paged private first tables for RFC 9107 ORR clients (without Add-Path),
//! dual-stack clients beside a held sibling unicast family, and candidate-
//! bounded first-table pages.

use std::future::{Future, poll_fn};
use std::task::Poll;

use super::super::outbound_owing::PeerOwing;
use super::exportability::refuse_prefixes;
use super::own_policy_first_table::run_jobs;
use super::*;
use crate::event::RouteEventType;
use crate::loc_rib::{
    PAGE_CANDIDATE_BUDGET, REGISTRATION_PAGE_SIZE, TEST_PAGE_CANDIDATES, TEST_PAGE_ROWS,
};
use crate::orr::fixtures::{A, B, X, Y, link_route, square_topology, v4_interface, v4_neighbor};
use crate::route::RouteOrigin;

pub(super) const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
pub(super) const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
pub(super) const CLUSTER_ID: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);
pub(super) const ORR_FEED: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 250);
pub(super) const SRC_X: Ipv4Addr = Ipv4Addr::new(10, 255, 1, 1);
pub(super) const SRC_Y: Ipv4Addr = Ipv4Addr::new(10, 255, 1, 2);
pub(super) const V6_WAITER: Ipv4Addr = Ipv4Addr::new(10, 255, 2, 1);

pub(super) struct PageSizeGuard {
    rows: usize,
    candidates: usize,
}

impl PageSizeGuard {
    pub(super) fn set(rows: usize, candidates: usize) -> Self {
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

pub(super) fn orr_nh_x() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, X, A))
}

pub(super) fn orr_nh_y() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, Y, A))
}

pub(super) fn orr_vantage_b() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, B, X))
}

pub(super) fn flipped_square_topology(peer: Ipv4Addr) -> Vec<BgpLsRibRoute> {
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

pub(super) fn v4_prefix(index: usize) -> Prefix {
    let index = u32::try_from(index).unwrap();
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a10_0000 + index), 32))
}

pub(super) fn v6_prefix(index: usize) -> Prefix {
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

pub(super) fn ibgp_route(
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
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

pub(super) fn local_blackhole_route(prefix: Prefix) -> Route {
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
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

pub(super) fn register_rr_source(manager: &mut RibManager, addr: Ipv4Addr, session_id: u64) {
    register_rr_source_with_families(manager, addr, session_id, Vec::new());
}

pub(super) fn register_rr_source_with_families(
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
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
}

pub(super) fn rr_client_peer_up(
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
        sole_neighbor: false,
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

/// ORR without Add-Path: the most candidates read in one step stay flat across
/// table size and client count.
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

/// A dual-stack Add-Path client while IPv6 is held after a restart reads one
/// page per step.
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
/// prefix.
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

/// A long run chooses the histories itself: `HOLD_FIRST=1000 HOLD_SEEDS=3000
/// cargo test --release -p rustbgpd-rib --lib one_turn_join`.
pub(super) fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |text| text.parse().unwrap())
}

pub(super) struct Rng(u64);

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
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

    pub(super) fn next(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
    }
}

pub(super) const LATE_WAITER: Ipv4Addr = Ipv4Addr::new(10, 255, 2, 2);
const FLAPPER: Ipv4Addr = Ipv4Addr::new(10, 255, 1, 3);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 210, 0, 1);
const FRESH: Ipv4Addr = Ipv4Addr::new(10, 211, 0, 1);

type Row = (PeerId, IpAddr, Vec<PathAttribute>);

#[derive(Default)]
pub(super) struct Reader {
    rows: BTreeMap<(Prefix, u32), Row>,
    pub(super) markers: HashMap<(Afi, Safi), usize>,
    /// Rows received although held as they were.
    pub(super) repeats: Vec<Prefix>,
}

fn family(prefix: &Prefix) -> (Afi, Safi) {
    if matches!(prefix, Prefix::V4(_)) {
        V4
    } else {
        V6
    }
}

impl Reader {
    /// The number of rows of `f` sent again as they were.
    pub(super) fn resent(&self, f: (Afi, Safi)) -> usize {
        self.repeats.iter().filter(|p| family(p) == f).count()
    }

    pub(super) fn take(&mut self, update: &OutboundRouteUpdate, due: &dyn Fn((Afi, Safi), &Self)) {
        for key in update.withdraw.iter().chain(update.shared_withdraw.iter()) {
            self.rows.remove(key);
        }
        for route in update.announce.iter() {
            let row: Row = (
                route.peer,
                route.next_hop,
                route.attributes.iter().cloned().collect(),
            );
            let old = self.rows.insert((route.prefix, route.path_id), row.clone());
            if old == Some(row) {
                self.repeats.push(route.prefix);
            }
        }
        if update.refresh_markers.is_empty() {
            for &f in &update.end_of_rib {
                *self.markers.entry(f).or_default() += 1;
                due(f, self);
            }
        }
    }

    pub(super) fn paths(&self, families: &[(Afi, Safi)]) -> BTreeMap<Prefix, Vec<String>> {
        let mut by: BTreeMap<Prefix, Vec<String>> = BTreeMap::new();
        for ((prefix, _), row) in &self.rows {
            if families.contains(&family(prefix)) {
                by.entry(*prefix).or_default().push(format!("{row:?}"));
            }
        }
        for rows in by.values_mut() {
            rows.sort();
        }
        by
    }
}

pub(super) fn received(
    peer: Ipv4Addr,
    session_id: u64,
    announced: Vec<Route>,
    withdrawn: Vec<(Prefix, u32)>,
) -> RibUpdate {
    RibUpdate::RoutesReceived {
        session_id,
        peer: peer_v4(peer),
        announced,
        withdrawn,
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    }
}

pub(super) fn install_limits(
    manager: &mut RibManager,
    txn: u64,
    peer: PeerId,
    ipv4: u32,
    ipv6: u32,
) {
    install_limits_of(manager, txn, &[peer], ipv4, ipv6);
}

pub(super) fn install_limits_of(
    manager: &mut RibManager,
    txn: u64,
    peers: &[PeerId],
    ipv4: u32,
    ipv6: u32,
) {
    let pair = crate::update::OutboundPrefixLimitPair {
        ipv4: std::num::NonZeroU32::new(ipv4),
        ipv6: std::num::NonZeroU32::new(ipv6),
    };
    let config = crate::update::OutboundPrefixLimitConfig {
        neighbors: peers.iter().map(|p| (p.addr().into(), pair)).collect(),
        interfaces: HashMap::new(),
        groups: HashMap::new(),
    };
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareOutboundPrefixLimits { txn, config, reply });
    if !matches!(rx.try_recv(), Ok(Ok(()))) {
        return;
    }
    let (reply, _rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ApplyOutboundPrefixLimits {
        txn,
        activate: true,
        reply,
    });
}

struct Session {
    manager: RibManager,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    reader: Reader,
    id: u64,
    capacity: usize,
    paused: bool,
    /// The step of the last change of each prefix.
    changed: HashMap<Prefix, usize>,
    joined: usize,
    now: usize,
    faults: Vec<String>,
    /// The export policy or a limit changed since the join.
    judged: bool,
}

fn client() -> PeerId {
    peer_v4(CLIENT)
}

impl Session {
    fn new(manager: RibManager, capacity: usize) -> Self {
        Self {
            manager,
            rx: mpsc::channel(1).1,
            reader: Reader::default(),
            id: 0,
            capacity,
            paused: false,
            changed: HashMap::new(),
            joined: 0,
            now: 0,
            faults: Vec::new(),
            judged: false,
        }
    }

    fn read(&mut self) {
        if self.paused {
            return;
        }
        let faults = std::cell::RefCell::new(Vec::new());
        while let Ok(update) = self.rx.try_recv() {
            let due = |f: (Afi, Safi), reader: &Reader| {
                if reader.markers[&f] > 1 {
                    faults
                        .borrow_mut()
                        .push(format!("second End-of-RIB of {f:?}"));
                    return;
                }
                if self.judged {
                    return;
                }
                let held: HashSet<Prefix> = reader.rows.keys().map(|(p, _)| *p).collect();
                let denied = self.manager.policy_filtered_routes.get(&client());
                let refused = self.manager.peer_unexportable.get(&client());
                let refused = |prefix| {
                    let key = |id| ExactExportKey::Unicast(prefix, id);
                    refused.is_some_and(|keys| (0..8).any(|id| keys.contains(&key(id))))
                };
                for route in self.manager.loc_rib.iter() {
                    let quiet = self
                        .changed
                        .get(&route.prefix)
                        .is_none_or(|&at| at < self.joined);
                    if family(&route.prefix) == f
                        && quiet
                        && !held.contains(&route.prefix)
                        && !denied.is_some_and(|denied| denied.contains_key(&route.prefix))
                        && !refused(route.prefix)
                    {
                        faults
                            .borrow_mut()
                            .push(format!("End-of-RIB of {f:?} before {:?}", route.prefix));
                    }
                }
            };
            self.reader.take(&update, &due);
        }
        self.faults.extend(faults.into_inner());
    }

    fn step(&mut self) {
        self.read();
        self.manager.settle_orr_rebuild();
        self.manager.wake_initial_member_replay();
        run_jobs(&mut self.manager, client());
        self.read();
    }

    fn quiet(&self) -> bool {
        !self.manager.loc_rib.first_table_open(client())
            && self.manager.first_group_build.is_none()
            && !self.manager.is_initial_member_replay(client())
            && self.manager.source_departure.is_none()
            && !self.manager.unicast_release_runnable()
            && !self.manager.resync_tick_pending()
            && !self.manager.eor_retry_pending(client())
    }

    fn settle(&mut self, steps: usize) -> bool {
        self.paused = false;
        for _ in 0..steps {
            self.step();
            drain_route_chunks(&mut self.manager);
            if self.quiet() {
                self.read();
                return true;
            }
        }
        false
    }

    fn change(
        &mut self,
        source: Ipv4Addr,
        id: u64,
        announced: Vec<Route>,
        withdrawn: Vec<(Prefix, u32)>,
    ) {
        let gone = withdrawn.iter().map(|w| w.0);
        for prefix in announced.iter().map(|r| r.prefix).chain(gone) {
            self.changed.insert(prefix, self.now);
        }
        self.manager
            .handle_update(received(source, id, announced, withdrawn));
        drain_route_chunks(&mut self.manager);
    }

    fn markers(&self, f: (Afi, Safi)) -> usize {
        self.reader.markers.get(&f).copied().unwrap_or(0)
    }

    fn state(&self) -> String {
        format!(
            "open {} dirty {} force {} deferred {:?} may hold {:?} rows {} markers {:?} owing {:?}",
            self.manager.loc_rib.first_table_open(client()),
            self.manager.dirty_peers.contains(&client()),
            self.manager.force_outbound_peers.contains(&client()),
            [V4, V6].map(|f| self.manager.selection_deferred(f)),
            [V4, V6].map(|f| self
                .manager
                .selection_deferral
                .as_ref()
                .is_some_and(|d| d.may_hold_family(f))),
            self.reader.rows.len(),
            self.reader.markers,
            self.manager.owing(client()).map(PeerOwing::rendered),
        )
    }
}

pub(super) fn next_hop_of(source: Ipv4Addr) -> IpAddr {
    if source == SRC_Y {
        orr_nh_y()
    } else {
        orr_nh_x()
    }
}

struct Shape {
    orr: bool,
    add_path: u32,
    dual: bool,
    /// The family a hold keeps back, if any.
    held: Option<(Afi, Safi)>,
}

fn shape(seed: u64) -> Shape {
    let (orr, add_path) =
        [(true, 0), (false, 2), (true, 2), (false, u32::MAX)][usize::try_from(seed % 4).unwrap()];
    let held = [None, Some(V6), Some(V4), Some(V6)][usize::try_from(seed / 4 % 4).unwrap()];
    Shape {
        orr,
        add_path,
        dual: held.is_some() || seed.is_multiple_of(3),
        held,
    }
}

pub(super) fn waiter_up(manager: &mut RibManager, addr: Ipv4Addr, id: u64, f: (Afi, Safi)) {
    for update in receive_only_waiter(peer_v4(addr), id, &[f]) {
        manager.handle_update(update);
    }
}

pub(super) fn eor(peer: Ipv4Addr, session_id: u64, f: (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(peer),
        session_id,
        afi: f.0,
        safi: f.1,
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

/// Let one step read pages until `credit` rows are queued.
pub(super) fn join_pages(manager: &mut RibManager, credit: usize) {
    manager.flush_poll_budget = Duration::from_mins(1);
    manager.outbound_row_credit_override = Some(credit);
}

#[expect(
    clippy::too_many_lines,
    reason = "one random history with every event, and its checks"
)]
fn history(seed: u64, joined: bool) {
    let shape = shape(seed);
    let mut rng = Rng::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
    let capacity = [1, 2, 3, 64][rng.next(4)];
    let (_tx, rib_rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rib_rx,
        dummy_query_rx(),
        None,
        Some(CLUSTER_ID),
        BgpMetrics::new(),
    );
    if let Some(held) = shape.held {
        let waiter = |addr: Ipv4Addr| SelectionDeferralWaiterConfig {
            peer: peer_v4(addr).into(),
            families: vec![held],
        };
        manager = manager.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(5),
            waiters: vec![waiter(V6_WAITER), waiter(LATE_WAITER)],
        });
    }
    manager.initial_dump_defer_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    manager.flush_poll_budget = Duration::ZERO;
    register_rr_source(&mut manager, ORR_FEED, 1);
    for source in [SRC_X, SRC_Y, FLAPPER] {
        register_rr_source(&mut manager, source, 1);
    }
    if let Some(held) = shape.held {
        waiter_up(&mut manager, V6_WAITER, 1, held);
        assert!(manager.selection_deferred(held));
    }
    if rng.next(4) != 0 {
        manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            session_id: 1,
            peer: peer_v4(ORR_FEED),
            announced: square_topology(ORR_FEED),
            withdrawn: Vec::new(),
        });
    }
    let sendable = if shape.dual { vec![V4, V6] } else { vec![V4] };
    let any_prefix = |rng: &mut Rng, bound: usize| {
        let index = rng.next(bound);
        if shape.dual && rng.next(2) == 0 {
            v6_prefix(index)
        } else {
            v4_prefix(index)
        }
    };
    let mut s = Session::new(manager, capacity);
    if joined {
        join_pages(&mut s.manager, 4 + usize::try_from(seed % 5).unwrap() * 6);
    }
    for source in [SRC_X, SRC_Y, FLAPPER] {
        let mut routes = Vec::new();
        for i in 0..24 {
            let v6 = shape.dual.then(|| v6_prefix(i));
            for prefix in [Some(v4_prefix(i)), v6].into_iter().flatten() {
                if rng.next(4) != 0 {
                    let next_hop = next_hop_of(source);
                    routes.push(ibgp_route(prefix, source, next_hop, 100, Vec::new()));
                }
            }
        }
        s.change(source, 1, routes, Vec::new());
    }
    let mut policy = oracle_policy(rng.next(4));
    let mut vantage = shape.orr.then(orr_vantage_b);
    let add_path: Vec<_> = if shape.add_path > 0 {
        sendable.iter().map(|&f| (f, shape.add_path)).collect()
    } else {
        Vec::new()
    };
    let waiter_id = 1;
    let mut late = false;
    let mut flapper_id = 1;
    let mut txn = 0;
    let mut limited = false;
    let mut free_repeats = false;
    // The clients of every second block of seeds can't be sent these.
    let refused: Vec<_> = (0..90)
        .filter(|i| seed / 16 % 2 == 1 && i % 5 == 3)
        .flat_map(|i| [v4_prefix(i), v6_prefix(i)])
        .collect();
    let connect = |s: &mut Session,
                   policy: &Option<rustbgpd_policy::PolicyChain>,
                   vantage: Option<IpAddr>,
                   supersede: bool| {
        let old = s.id;
        if old != 0 && !supersede {
            s.manager.handle_update(RibUpdate::PeerDown {
                peer: client(),
                session_id: old,
            });
        }
        s.id += 1;
        s.now += 1;
        let (out_tx, out_rx) = mpsc::channel(s.capacity);
        s.rx = out_rx;
        s.reader = Reader::default();
        s.paused = false;
        s.joined = s.now;
        s.judged = false;
        let mut up = rr_client_peer_up(
            CLIENT,
            s.id,
            out_tx,
            sendable.clone(),
            vantage,
            add_path.clone(),
            policy.clone(),
        );
        if supersede && let RibUpdate::PeerUp { supersedes, .. } = &mut up {
            *supersedes = std::num::NonZeroU64::new(old);
        }
        s.manager
            .handle_update(refuse_prefixes(client(), s.id, refused.clone()));
        s.manager.handle_update(up);
    };
    connect(&mut s, &policy, vantage, false);
    assert!(
        s.manager.loc_rib.first_table_open(client()),
        "seed {seed}: no pages"
    );
    for _ in 0..30 {
        for _ in 0..rng.next(3) {
            s.step();
        }
        s.now += 1;
        if rng.next(6) == 0 {
            s.paused = !s.paused;
        }
        let op = rng.next(20);
        match op {
            0..=3 => {
                let source = [SRC_X, SRC_Y, FLAPPER][rng.next(3)];
                let id = if source == FLAPPER { flapper_id } else { 1 };
                let lp = [90, 100, 110][rng.next(3)];
                let count = [1, 1, 3, 12][rng.next(4)];
                let bound = [26, 26, 90][rng.next(3)];
                let next_hop = next_hop_of(source);
                let routes = (0..count)
                    .map(|_| any_prefix(&mut rng, bound))
                    .map(|prefix| ibgp_route(prefix, source, next_hop, lp, Vec::new()))
                    .collect();
                s.change(source, id, routes, Vec::new());
            }
            4..=6 => {
                let source = [SRC_X, SRC_Y, FLAPPER][rng.next(3)];
                let id = if source == FLAPPER { flapper_id } else { 1 };
                let count = [1, 1, 5][rng.next(3)];
                let gone = (0..count).map(|_| (any_prefix(&mut rng, 26), 0)).collect();
                s.change(source, id, Vec::new(), gone);
            }
            7 | 8 => {
                let (announced, withdrawn) = match rng.next(4) {
                    0 => (square_topology(ORR_FEED), Vec::new()),
                    1 | 2 => (flipped_square_topology(ORR_FEED), Vec::new()),
                    _ => (
                        Vec::new(),
                        square_topology(ORR_FEED)
                            .into_iter()
                            .map(|r| r.key())
                            .collect(),
                    ),
                };
                s.manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                    session_id: 1,
                    peer: peer_v4(ORR_FEED),
                    announced,
                    withdrawn,
                });
            }
            9 => {
                policy = oracle_policy(rng.next(4));
                s.judged = true;
                let (reply, _rx) = oneshot::channel();
                s.manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    peer: client(),
                    expected_registration: None,
                    export_policy: policy.clone(),
                    reply,
                });
            }
            10 => {
                free_repeats = true;
                if rng.next(2) == 0 {
                    s.manager.handle_update(RibUpdate::RouteRefreshRequest {
                        peer: client(),
                        session_id: s.id,
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                    });
                } else {
                    let (reply, _rx) = oneshot::channel();
                    s.manager.handle_update(RibUpdate::RefreshPeerOutbound {
                        peer: client(),
                        reply,
                        done: None,
                    });
                }
            }
            11 | 12 => {
                // The hold: its End-of-RIB, a session collision that leaves
                // only a refresh to wait for, a second waiter that arms it
                // again, or the timer.
                let Some(held) = shape.held else { continue };
                match rng.next(7) {
                    0 | 1 => s.manager.handle_update(eor(V6_WAITER, waiter_id, held)),
                    2 | 3 => {
                        waiter_up(&mut s.manager, V6_WAITER, waiter_id + 1, held);
                        s.manager.handle_update(RibUpdate::PeerDown {
                            peer: peer_v4(V6_WAITER),
                            session_id: waiter_id + 1,
                        });
                    }
                    4 | 5 if !late => {
                        late = true;
                        waiter_up(&mut s.manager, LATE_WAITER, 1, held);
                    }
                    4 | 5 => s.manager.handle_update(eor(LATE_WAITER, 1, held)),
                    _ => s.manager.expire_selection_deferral(),
                }
            }
            13 => {
                let supersede = rng.next(2) == 0;
                if shape.orr {
                    vantage = Some(
                        [
                            orr_vantage_b(),
                            IpAddr::V4(Ipv4Addr::new(10, 0, A, X)),
                            IpAddr::V4(Ipv4Addr::new(10, 0, 99, 99)),
                        ][rng.next(3)],
                    );
                }
                if limited {
                    txn += 1;
                    install_limits(&mut s.manager, txn, client(), 0, 0);
                    limited = false;
                }
                free_repeats = false;
                connect(&mut s, &policy, vantage, supersede);
            }
            14 | 15 => {
                let index = rng.next(3) * 13;
                let prefix = if shape.dual && rng.next(2) == 0 {
                    v6_prefix(index)
                } else {
                    v4_prefix(index)
                };
                s.changed.insert(prefix, s.now);
                if rng.next(3) != 0 {
                    let (reply, _rx) = oneshot::channel();
                    s.manager.handle_update(RibUpdate::InjectRoute {
                        route: local_blackhole_route(prefix),
                        reply,
                    });
                } else {
                    let (reply, _rx) = oneshot::channel();
                    s.manager.handle_update(RibUpdate::WithdrawInjected {
                        prefix,
                        path_id: 0,
                        allow_missing: true,
                        owner: String::new(),
                        override_owner: false,
                        reply,
                    });
                }
            }
            16 => {
                // A source leaves; its routes go in pages.
                for i in 0..90 {
                    s.changed.insert(v4_prefix(i), s.now);
                    s.changed.insert(v6_prefix(i), s.now);
                }
                s.manager.handle_update(RibUpdate::PeerDown {
                    peer: peer_v4(FLAPPER),
                    session_id: flapper_id,
                });
                for _ in 0..rng.next(3) {
                    s.step();
                }
                drain_source_departure(&mut s.manager);
                flapper_id += 1;
                register_rr_source(&mut s.manager, FLAPPER, flapper_id);
                drain_route_chunks(&mut s.manager);
            }
            _ => {
                txn += 1;
                s.judged = true;
                let v4 = [0, 0, 5, 20, 400][rng.next(5)];
                let v6 = [0, 0, 5, 20, 400][rng.next(5)];
                let v6 = if shape.dual { v6 } else { 0 };
                limited = (v4, v6) != (0, 0);
                install_limits(&mut s.manager, txn, client(), v4, v6);
            }
        }
        s.read();
    }
    if limited {
        txn += 1;
        install_limits(&mut s.manager, txn, client(), 0, 0);
    }
    let compare = |s: &mut Session, families: &[(Afi, Safi)], when: &str| {
        let was = s
            .manager
            .initial_member_replays
            .min_routes
            .replace(usize::MAX);
        let (tx, mut rx) = mpsc::channel(4096);
        let encoder = refuse_prefixes(peer_v4(FRESH), 1, refused.clone());
        s.manager.handle_update(encoder);
        s.manager.handle_update(rr_client_peer_up(
            FRESH,
            1,
            tx,
            sendable.clone(),
            vantage,
            add_path.clone(),
            policy.clone(),
        ));
        s.manager.complete_outbound_registration(peer_v4(FRESH));
        assert!(!s.manager.loc_rib.first_table_open(peer_v4(FRESH)));
        for _ in 0..200 {
            if s.quiet() {
                break;
            }
            s.step();
        }
        let mut fresh = Reader::default();
        while let Ok(update) = rx.try_recv() {
            fresh.take(&update, &|_, _| ());
        }
        let (got, want) = (s.reader.paths(families), fresh.paths(families));
        for prefix in got.keys().chain(want.keys()) {
            assert_eq!(
                got.get(prefix),
                want.get(prefix),
                "seed {seed} {when}: {prefix:?}, client | one turn; {}",
                s.state()
            );
        }
        let denied = |s: &Session, peer| -> BTreeSet<_> {
            let of = s.manager.policy_filtered_routes.get(&peer).into_iter();
            of.flat_map(|m| m.values())
                .flat_map(super::super::PolicyFilteredBucket::iter)
                .map(|k| (k.prefix, k.source_peer))
                .filter(|(p, _)| families.contains(&family(p)))
                .collect()
        };
        assert_eq!(
            denied(s, client()),
            denied(s, peer_v4(FRESH)),
            "seed {seed} {when}: denials"
        );
        let refusals = |s: &Session, peer| -> BTreeSet<_> {
            let of = s.manager.peer_unexportable.get(&peer).into_iter();
            of.flatten()
                .filter_map(|key| match key {
                    ExactExportKey::Unicast(prefix, id) => Some((*prefix, *id)),
                    _ => None,
                })
                .filter(|(p, _)| families.contains(&family(p)))
                .collect()
        };
        assert_eq!(
            refusals(s, client()),
            refusals(s, peer_v4(FRESH)),
            "seed {seed} {when}: refused routes"
        );
        s.manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(FRESH),
            session_id: 1,
        });
        s.manager.initial_member_replays.min_routes = was;
    };
    let may_hold = |s: &Session, held| {
        let deferral = s.manager.selection_deferral.as_ref();
        deferral.is_some_and(|d| d.may_hold_family(held))
    };
    assert!(
        s.settle(3_000),
        "seed {seed}: does not settle in the hold; {}",
        s.state()
    );
    if let Some(held) = shape.held.filter(|&held| may_hold(&s, held)) {
        let live = if held == V4 { V6 } else { V4 };
        assert_eq!(
            s.markers(live),
            1,
            "seed {seed}: live marker in the hold; {}",
            s.state()
        );
        assert_eq!(s.markers(held), 0, "seed {seed}: held marker");
        // Of the held family only the injected routes go out in the hold.
        let sent: BTreeSet<_> = s
            .reader
            .rows
            .iter()
            .filter(|((p, _), row)| family(p) == held && row.0 == LOCAL_PEER)
            .map(|((p, _), _)| *p)
            .collect();
        let injected: BTreeSet<_> = [0, 13, 26]
            .map(|i| {
                if held == V4 {
                    v4_prefix(i)
                } else {
                    v6_prefix(i)
                }
            })
            .into_iter()
            .filter(|p| {
                let rib = s.manager.ribs.get(&LOCAL_PEER);
                rib.is_some_and(|rib| rib.iter_prefix(p).next().is_some())
            })
            .filter(|p| {
                let denied = s.manager.policy_filtered_routes.get(&client());
                !denied.is_some_and(|denied| denied.contains_key(p)) && !refused.contains(p)
            })
            .collect();
        // A family that is selected but waits for a refresh sends its routes.
        // Rows that a limit withheld follow only after that refresh.
        // A limit removed in the hold recovers after it, so the client can
        // still lack an injected route that the limit withheld.
        if s.manager.selection_deferred(held) {
            let withheld: Vec<_> = injected.difference(&sent).collect();
            assert!(
                sent.is_subset(&injected)
                    && (withheld.is_empty()
                        || s.manager
                            .outbound_limit_recovery_for(client())
                            .contains(&held.0)),
                "seed {seed}: injected routes in the hold: {sent:?}, not {injected:?}; {}",
                s.state()
            );
            compare(&mut s, &[live], "in the hold");
        } else if txn == 0 {
            compare(&mut s, &sendable.clone(), "before the refresh");
        }
        s.manager.expire_selection_deferral();
    }
    assert!(
        s.settle(6_000),
        "seed {seed}: does not settle; {}",
        s.state()
    );
    assert!(
        s.manager.owing(client()).is_none()
            && !s.manager.dirty_peers.contains(&client())
            && !s.manager.outbound_limit_recovery_pending(),
        "seed {seed}: work is left; {}",
        s.state()
    );
    compare(&mut s, &sendable.clone(), "at the end");
    for &f in &sendable {
        assert_eq!(s.markers(f), 1, "seed {seed}: End-of-RIB of {f:?}");
    }
    assert_eq!(s.faults, Vec::<String>::new(), "seed {seed}");
    if !free_repeats && txn == 0 {
        assert_eq!(
            s.reader.repeats,
            Vec::<Prefix>::new(),
            "seed {seed}: sent again; {}",
            s.state()
        );
    }
}

/// The client ends with what a client that joins in one turn gets, in the hold
/// and after it, the same routes count as refused, and no End-of-RIB comes
/// early, twice or never.
#[test]
fn random_histories_match_a_one_turn_join() {
    // A limit withholds an injected route until the hold ends.
    const WITHHELD: [u64; 4] = [8986, 12463, 31385, 33277];
    let _guard = PageSizeGuard::set(4, 16);
    let both = |seed| {
        for joined in [false, true] {
            history(seed, joined);
        }
    };
    let first = setting("HOLD_FIRST", 0);
    match setting("HOLD_SEEDS", 0) {
        0 => (0..200).chain(WITHHELD).for_each(both),
        count => (first..first + count).for_each(both),
    }
}

/// A random history in which a resend waited for a release that a second
/// restarting neighbor ended. Nothing ran the resend, and it held the pages
/// back.
#[test]
fn history_38075_settles_in_the_hold() {
    let _guard = PageSizeGuard::set(4, 16);
    history(38_075, false);
    history(38_075, true);
}

/// How the client of [`resend_during_a_release`] gets its table.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Client {
    InPages,
    OwnTable,
    Grouped,
    /// It joined a group while IPv6 was being released, and gets the IPv6
    /// table in pages beside the hold of IPv4.
    GroupInPages,
}

/// Sends a client its routes again after `turns` of the release of IPv4, and
/// lets another restarting neighbor hold IPv4 again if `again`. Returns
/// whether the release was still running.
#[expect(
    clippy::too_many_lines,
    reason = "one ordered history for every shape of the client"
)]
fn resend_during_a_release(shape: Client, turns: usize, again: bool) -> bool {
    const ROUTES: usize = 24;
    let case = format!("{shape:?}, {turns} turns, held again {again}");
    let group_in_pages = shape == Client::GroupInPages;
    let grouped = shape == Client::Grouped || group_in_pages;
    let in_pages = shape == Client::InPages || group_in_pages;
    let (_tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let waiter = |addr, family| SelectionDeferralWaiterConfig {
        peer: peer_v4(addr).into(),
        families: vec![family],
    };
    let mut waiters = vec![waiter(V6_WAITER, V4), waiter(LATE_WAITER, V4)];
    if group_in_pages {
        waiters.push(waiter(FLAPPER, V6));
    }
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, Some(CLUSTER_ID), metrics)
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(5),
            waiters,
        });
    manager.flush_poll_budget = Duration::ZERO;
    register_rr_source(&mut manager, SRC_X, 1);
    waiter_up(&mut manager, V6_WAITER, 1, V4);
    if group_in_pages {
        waiter_up(&mut manager, FLAPPER, 1, V6);
    }
    let mut s = Session::new(manager, 64);
    let routes = (0..ROUTES)
        .flat_map(|i| [v4_prefix(i), v6_prefix(i)])
        .map(|prefix| ibgp_route(prefix, SRC_X, orr_nh_x(), 100, Vec::new()))
        .collect();
    s.change(SRC_X, 1, routes, Vec::new());
    let _member = group_in_pages.then(|| {
        let (tx, rx) = mpsc::channel(64);
        let up = rr_client_peer_up(FRESH, 1, tx, vec![V4, V6], None, Vec::new(), None);
        s.manager.handle_update(up);
        s.manager.complete_outbound_registration(peer_v4(FRESH));
        s.manager.handle_update(eor(FLAPPER, 1, V6));
        for _ in 0..5 {
            s.manager.advance_unicast_release();
        }
        rx
    });
    let min_routes = if in_pages { 1 } else { usize::MAX };
    s.manager.initial_dump_defer_min_routes = min_routes;
    s.manager.initial_member_replays.min_routes = Some(min_routes);
    let (tx, rx) = mpsc::channel(s.capacity);
    (s.id, s.now, s.joined, s.rx) = (1, 1, 1, rx);
    let add_path = if grouped {
        Vec::new()
    } else {
        vec![(V4, 2), (V6, 2)]
    };
    s.manager.handle_update(rr_client_peer_up(
        CLIENT,
        1,
        tx,
        vec![V4, V6],
        None,
        add_path,
        None,
    ));
    if group_in_pages {
        s.manager.complete_outbound_registration(client());
        drain_unicast_release(&mut s.manager);
        let _ = s.manager.resync_dirty_peers(true);
        assert!(
            s.manager.is_initial_member_replay(client()),
            "{case} {}",
            s.state()
        );
    } else if in_pages {
        assert!(s.manager.loc_rib.first_table_open(client()), "{case}");
    } else {
        assert!(s.settle(100), "{case}: join");
        assert_eq!(s.reader.rows.len(), ROUTES, "{case}");
    }
    assert_eq!(
        s.manager.grouped_member_of(client()).is_some(),
        grouped,
        "{case}"
    );
    // The first neighbor comes back on the session that a collision left,
    // and only its refresh is still due.
    waiter_up(&mut s.manager, V6_WAITER, 2, V4);
    s.manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(V6_WAITER),
        session_id: 2,
    });
    for _ in 0..turns {
        s.manager.advance_unicast_release();
        drain_route_chunks(&mut s.manager);
    }
    assert!(!s.manager.selection_deferred(V4), "{case}");
    if !s.manager.unicast_release_in_progress(Afi::Ipv4) {
        return false;
    }
    let (reply, _rx) = oneshot::channel();
    s.manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: client(),
        reply,
        done: None,
    });
    if again {
        waiter_up(&mut s.manager, LATE_WAITER, 1, V4);
        assert!(s.manager.selection_deferred(V4), "{case}");
    }
    assert!(
        s.settle(500),
        "{case}: does not settle in the hold; {}",
        s.state()
    );
    assert_eq!((s.markers(V6), s.markers(V4)), (1, 0), "{case}");
    // A release that did not finish can have sent a part of its routes.
    let sent: BTreeSet<_> = s.reader.rows.keys().map(|key| key.0).collect();
    let live: BTreeSet<_> = (0..ROUTES).map(v6_prefix).collect();
    assert!(sent.is_superset(&live), "{case}: {}", sent.len());
    if !again {
        assert_eq!(sent.len(), 2 * ROUTES, "{case}: released routes");
    }
    if !in_pages {
        let repeats: BTreeSet<_> = s.reader.repeats.iter().copied().collect();
        assert!(repeats.is_superset(&live), "{case}: not sent again");
    }
    s.manager.expire_selection_deferral();
    assert!(s.settle(500), "{case}: {}", s.state());
    assert_eq!((s.markers(V6), s.markers(V4)), (1, 1), "{case}");
    assert_eq!(s.reader.rows.len(), 2 * ROUTES, "{case}");
    assert!(!s.manager.resync_pending(client()), "{case}");
    assert_eq!(s.faults, Vec::<String>::new(), "{case}");
    true
}

/// A client is sent its routes again at any turn while a family is being
/// released. Whether that release finishes or another restarting neighbor
/// starts the hold again, the resend runs, the client has the released routes,
/// and a first table that still goes out in pages ends.
#[test]
fn a_resend_during_a_release_does_not_wait_for_the_next_one() {
    let _guard = PageSizeGuard::set(4, 64);
    for shape in [
        Client::InPages,
        Client::OwnTable,
        Client::Grouped,
        Client::GroupInPages,
    ] {
        for again in [true, false] {
            let turns = (0..1_000)
                .take_while(|&turns| resend_during_a_release(shape, turns, again))
                .count();
            assert!(
                (7..1_000).contains(&turns),
                "{shape:?}: a release of {turns} turns"
            );
        }
    }
}

/// An ORR client that waits behind another one for its first page gets a
/// change ahead of its resync, and that change is denied or role-blocked for
/// it. The route leaves before the first page, and its record with it.
#[test]
fn a_denial_before_the_first_page_ends_with_its_route() {
    let _guard = PageSizeGuard::set(1, 16);
    for role in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = orr_seeded_manager(rx, 4);
        manager.handle_update(RibUpdate::SetPeerExportContext {
            peer: client(),
            session_id: 1,
            local_role: role.then_some(rustbgpd_wire::BgpRole::Customer),
        });
        let mut join = |address, policy| {
            let (outbound_tx, output) = mpsc::channel(4096);
            let vantage = Some(orr_vantage_b());
            manager.handle_update(rr_client_peer_up(
                address,
                1,
                outbound_tx,
                vec![V4],
                vantage,
                Vec::new(),
                policy,
            ));
            output
        };
        let _ahead = join(Ipv4Addr::new(10, 210, 0, 9), None);
        let policy = (!role).then(|| deny_prefixes_chain(&[v4_prefix(0)]));
        let mut output = join(CLIENT, policy);
        // As after a change of the topology.
        manager.mark_outbound_dirty(client());
        let announce = |manager: &mut RibManager| {
            let mut route = ibgp_route(v4_prefix(0), SRC_Y, orr_nh_y(), 110, Vec::new());
            AttrSet::edit(&mut route.attributes, |attributes| {
                attributes.push(PathAttribute::OnlyToCustomer(65_001));
            });
            manager.handle_update(received(SRC_Y, 1, vec![route], Vec::new()));
            drain_route_chunks(manager);
        };
        announce(&mut manager);
        let recorded = |manager: &RibManager| {
            let denied = manager.policy_filtered_routes.get(&client());
            let blocked = manager.peer_otc_blocked.get(&client());
            let count = denied.map_or(0, BTreeMap::len) + blocked.map_or(0, BTreeMap::len);
            (count, manager.loc_rib.first_table_unread(client()))
        };
        assert_eq!(recorded(&manager), (1, true), "role {role}");
        let _ = manager.resync_dirty_peers(true);
        assert!(!manager.dirty_peers.contains(&client()));
        for source in [SRC_X, SRC_Y] {
            let gone = vec![(v4_prefix(0), 0)];
            manager.handle_update(received(source, 1, Vec::new(), gone));
            drain_route_chunks(&mut manager);
        }
        assert_eq!(recorded(&manager), (1, true), "role {role}");

        for _ in 0..50 {
            if manager.resync_tick_pending() {
                let _ = manager.resync_dirty_peers(true);
            }
        }
        assert!(!manager.loc_rib.first_table_open(client()));
        let updates = std::iter::from_fn(|| output.try_recv().ok());
        assert_eq!(
            updates.map(|update| update.announce.len()).sum::<usize>(),
            3
        );
        assert_eq!(recorded(&manager), (0, false), "role {role}");
        // So the denial of the next route is reported as well.
        announce(&mut manager);
        let events = manager.route_event_history.iter();
        let denials = events.filter(|event| event.event_type == RouteEventType::PolicyFiltered);
        assert_eq!(denials.count(), if role { 0 } else { 2 });
    }
}
