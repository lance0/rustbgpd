//! Bounded, resumable paged route queries (`QueryRoutesPage`): page
//! unions match the single-shot queries across page sizes, filters run
//! inside the actor, and a canceled query (dropped reply receiver)
//! skips the scan entirely.

use crate::PeerId;
use crate::test_support::peer_v4;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::update::{
    RoutePage, RouteQueryFilter, RouteQueryKey, RouteQueryScope, ordered_route_query_filter,
    route_query_key,
};

mod received_fence;

async fn query_page(
    tx: &mpsc::Sender<RibUpdate>,
    scope: RouteQueryScope,
    filter: Option<RouteQueryFilter>,
    after: Option<RouteQueryKey>,
    page_size: usize,
) -> RoutePage {
    query_page_at(tx, scope, filter, after, None, page_size)
        .await
        .unwrap()
}

async fn query_page_at(
    tx: &mpsc::Sender<RibUpdate>,
    scope: RouteQueryScope,
    filter: Option<RouteQueryFilter>,
    after: Option<RouteQueryKey>,
    expected_version: Option<RoutePageVersion>,
    page_size: usize,
) -> Result<RoutePage, RoutePageError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope,
        filter,
        after,
        expected_version,
        page_size,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap()
}

#[test]
fn public_route_query_filter_and_command_remain_closure_compatible() {
    let f: RouteQueryFilter = Box::new(|_: &Route| true);
    let (reply, _receiver) = oneshot::channel();
    let _query = RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope: RouteQueryScope::Best,
        filter: Some(f),
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    };
}

/// Drive the resumable loop: follow `has_more` + last-key cursors until
/// the listing completes, returning the union of all pages.
async fn collect_pages(
    tx: &mpsc::Sender<RibUpdate>,
    scope: RouteQueryScope,
    page_size: usize,
) -> Vec<Route> {
    let mut out: Vec<Route> = Vec::new();
    let mut after = None;
    let mut expected_version = None;
    loop {
        let page = query_page_at(tx, scope, None, after, expected_version, page_size)
            .await
            .unwrap();
        assert!(
            page.routes.len() <= page_size,
            "page exceeded requested size"
        );
        let has_more = page.has_more;
        expected_version = Some(page.version);
        after = page.routes.last().map(route_query_key);
        out.extend(page.routes);
        if !has_more {
            return out;
        }
    }
}

async fn collect_pages_matching_prefix(
    tx: &mpsc::Sender<RibUpdate>,
    scope: RouteQueryScope,
    page_size: usize,
    wanted: Prefix,
) -> Vec<Route> {
    let mut out = Vec::new();
    let mut after = None;
    let mut expected_version = None;
    let mut reported_total = None;
    loop {
        let page = query_page_at(
            tx,
            scope,
            Some(Box::new(move |route: &Route| route.prefix == wanted)),
            after,
            expected_version,
            page_size,
        )
        .await
        .unwrap();
        assert_eq!(
            *reported_total.get_or_insert(page.total),
            page.total,
            "unchanged fixture must report one cursor-independent total"
        );
        let has_more = page.has_more;
        expected_version = Some(page.version);
        after = page.routes.last().map(route_query_key);
        out.extend(page.routes);
        if !has_more {
            assert_eq!(reported_total, Some(u64::try_from(out.len()).unwrap()));
            return out;
        }
    }
}

fn keys(routes: &[Route]) -> Vec<RouteQueryKey> {
    routes.iter().map(route_query_key).collect()
}

fn sorted_keys(routes: &[Route]) -> Vec<RouteQueryKey> {
    let mut keys = keys(routes);
    keys.sort_unstable();
    keys
}

fn direct_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<RouteQueryKey>,
    page_size: usize,
) -> RoutePage {
    direct_page_at(manager, scope, after, None, page_size).unwrap()
}

fn direct_page_at(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<RouteQueryKey>,
    expected_version: Option<RoutePageVersion>,
    page_size: usize,
) -> Result<RoutePage, RoutePageError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_versioned(
        scope,
        None,
        after,
        expected_version,
        page_size,
        reply,
    );
    response
        .try_recv()
        .expect("route page handler replies synchronously")
}

fn direct_advertised_snapshot(manager: &mut RibManager, peer: PeerId) -> Vec<Route> {
    let mut routes = Vec::new();
    let mut after = None;
    let mut version = None;
    loop {
        let page = direct_page_at(
            manager,
            RouteQueryScope::Advertised { peer },
            after,
            version,
            2,
        )
        .unwrap();
        after = page.routes.last().map(route_query_key);
        version = Some(page.version);
        routes.extend(page.routes);
        if !page.has_more {
            return routes;
        }
    }
}

fn peer_up_direct(manager: &mut RibManager, peer: PeerId) -> mpsc::Receiver<OutboundRouteUpdate> {
    peer_up_direct_with_negotiated_orf(manager, peer, vec![])
}

fn peer_up_direct_with_negotiated_orf(
    manager: &mut RibManager,
    peer: PeerId,
    negotiated_orf_recv: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    peer_up_direct_with_options(manager, peer, 0, negotiated_orf_recv)
}

fn peer_up_direct_with_options(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    negotiated_orf_recv: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv,
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

fn receive_direct(
    manager: &mut RibManager,
    peer: PeerId,
    announced: Vec<Route>,
    withdrawn: Vec<(Prefix, u32)>,
) {
    register_test_peer(manager, peer, 0);

    let session_id = manager
        .outbound_session_ids
        .get(&peer)
        .copied()
        .unwrap_or(0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

/// Seed a running manager with 3 peers × 4 prefixes = 12 received routes
/// (4 distinct Loc-RIB bests) and register one outbound target peer, so
/// all three scopes have content.
async fn seeded_manager() -> (
    mpsc::Sender<RibUpdate>,
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 99));
    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    for peer_octet in 1..=3u8 {
        let peer_addr = Ipv4Addr::new(10, 0, 0, peer_octet);
        let announced = (0..4u8)
            .map(|p| {
                make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(192, 168, p, 0), 24),
                    peer_addr,
                )
            })
            .collect();
        tx.send(registering_peer_up(peer_v4(peer_addr), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(peer_addr),
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }

    (tx, target, out_rx, handle)
}

#[tokio::test]
async fn paged_union_matches_single_shot_across_page_sizes() {
    let (tx, target, _out_rx, handle) = seeded_manager().await;

    // Build the oracle from the fixture, independently of the paging path.
    let full_received: Vec<_> = (1..=3u8)
        .flat_map(|peer| {
            (0..4u8).map(move |prefix| {
                make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(192, 168, prefix, 0), 24),
                    Ipv4Addr::new(10, 0, 0, peer),
                )
            })
        })
        .collect();
    let one_peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let full_one_peer: Vec<_> = full_received
        .iter()
        .filter(|route| route.peer == one_peer)
        .cloned()
        .collect();
    let full_best: Vec<_> = full_received
        .iter()
        .filter(|route| route.peer == peer_v4(Ipv4Addr::new(10, 0, 0, 1)))
        .cloned()
        .collect();
    let full_advertised = full_best.clone();

    for page_size in [1, 2, 3, 5, 100] {
        let scopes: [(RouteQueryScope, &[Route]); 4] = [
            (RouteQueryScope::Received { peer: None }, &full_received),
            (
                RouteQueryScope::Received {
                    peer: Some(one_peer),
                },
                &full_one_peer,
            ),
            (RouteQueryScope::Best, &full_best),
            (
                RouteQueryScope::Advertised { peer: target },
                &full_advertised,
            ),
        ];
        for (scope, full) in scopes {
            let paged = collect_pages(&tx, scope, page_size).await;
            assert_eq!(
                keys(&paged),
                sorted_keys(full),
                "paged union diverged for {scope:?} at page_size {page_size}"
            );
        }
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn paged_query_reports_total_and_has_more() {
    let (tx, _target, _out_rx, handle) = seeded_manager().await;

    let first = query_page(&tx, RouteQueryScope::Received { peer: None }, None, None, 5).await;
    assert_eq!(first.total, 12);
    assert!(first.has_more);
    assert_eq!(first.routes.len(), 5);

    // Resuming from the final key reports completion.
    let all = query_page(
        &tx,
        RouteQueryScope::Received { peer: None },
        None,
        None,
        100,
    )
    .await;
    assert!(!all.has_more);
    let last = query_page_at(
        &tx,
        RouteQueryScope::Received { peer: None },
        None,
        all.routes.last().map(route_query_key),
        Some(all.version),
        100,
    )
    .await
    .unwrap();
    assert!(last.routes.is_empty());
    assert!(!last.has_more);
    assert_eq!(last.total, 12, "total stays cursor-independent");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn paged_query_filters_inside_the_actor() {
    let (tx, _target, _out_rx, handle) = seeded_manager().await;

    // Keep only one prefix; total and pages both reflect the filter.
    let wanted = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24));
    let mut after = None;
    let mut expected_version = None;
    let mut got = Vec::new();
    loop {
        let page = query_page_at(
            &tx,
            RouteQueryScope::Received { peer: None },
            Some(Box::new(move |route: &Route| route.prefix == wanted)),
            after,
            expected_version,
            2,
        )
        .await
        .unwrap();
        assert_eq!(page.total, 3, "one route per peer matches the filter");
        let has_more = page.has_more;
        expected_version = Some(page.version);
        after = page.routes.last().map(route_query_key);
        got.extend(page.routes);
        if !has_more {
            break;
        }
    }
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|route| route.prefix == wanted));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn filtered_page_unions_match_authoritative_snapshots_for_every_scope() {
    let (tx, target, _out_rx, handle) = seeded_manager().await;
    let wanted = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24));
    let one_peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));

    let scopes = [
        RouteQueryScope::Received { peer: None },
        RouteQueryScope::Received {
            peer: Some(one_peer),
        },
        RouteQueryScope::Best,
        RouteQueryScope::Advertised { peer: target },
    ];
    for page_size in [1, 2, 1_000, usize::MAX] {
        for scope in scopes {
            let actual = collect_pages_matching_prefix(&tx, scope, page_size, wanted).await;
            assert!(actual.iter().all(|route| route.prefix == wanted));
            assert!(
                actual
                    .windows(2)
                    .all(|rows| { route_query_key(&rows[0]) < route_query_key(&rows[1]) }),
                "filtered {scope:?} page union must stay strictly ordered"
            );
        }
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn empty_scopes_return_a_terminal_zero_total_page() {
    let (tx, _target, _out_rx, handle) = seeded_manager().await;
    let missing = peer_v4(Ipv4Addr::new(203, 0, 113, 250));
    let received = query_page(&tx, RouteQueryScope::Received { peer: None }, None, None, 1).await;
    let best = query_page(&tx, RouteQueryScope::Best, None, None, 1).await;
    assert_eq!(
        received.version, best.version,
        "Received and Best share one table generation"
    );

    for scope in [
        RouteQueryScope::Received {
            peer: Some(missing),
        },
        RouteQueryScope::Advertised { peer: missing },
    ] {
        for page_size in [0, 1, 1_000, usize::MAX] {
            let page = query_page(&tx, scope, None, None, page_size).await;
            assert!(page.routes.is_empty(), "empty {scope:?}");
            assert_eq!(page.total, 0, "empty {scope:?}");
            assert!(!page.has_more, "empty {scope:?}");
        }
    }

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn page_core_matches_full_sort_for_adversarial_order_filters_and_cursors() {
    let peer_a = Ipv4Addr::new(192, 0, 2, 1);
    let peer_b = Ipv4Addr::new(192, 0, 2, 2);
    let mut routes = Vec::new();
    for last in (0..=63u8).rev() {
        let mut route = make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, last), 32),
            if last % 2 == 0 { peer_a } else { peer_b },
        );
        route.path_id = u32::from(last % 3);
        routes.push(route);
    }

    let cursor_cases = [
        None,
        routes.get(48).map(route_query_key),
        Some((
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 31), 32)),
            crate::update::PageSource::of(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                192, 0, 2, 99,
            )))),
            99,
        )),
    ];
    for after in cursor_cases {
        for page_size in [0, 1, 7, 1_000, usize::MAX] {
            for filtered in [false, true] {
                let filter: Option<RouteQueryFilter> = filtered
                    .then(|| Box::new(|route: &Route| route.path_id != 1) as RouteQueryFilter);
                let page = page_routes(routes.iter(), filter.as_ref(), after, page_size, || false)
                    .unwrap();

                let mut authoritative: Vec<_> = routes
                    .iter()
                    .filter(|route| filter.as_ref().is_none_or(|f| f(route)))
                    .cloned()
                    .collect();
                authoritative.sort_unstable_by_key(route_query_key);
                let total = authoritative.len();
                let eligible: Vec<_> = authoritative
                    .into_iter()
                    .filter(|route| after.is_none_or(|cursor| route_query_key(route) > cursor))
                    .collect();
                let cap = page_size.clamp(1, ROUTE_QUERY_MAX_PAGE_SIZE);
                assert_eq!(page.total, u64::try_from(total).unwrap());
                assert_eq!(
                    keys(&page.routes),
                    keys(&eligible[..eligible.len().min(cap)])
                );
                assert_eq!(page.has_more, eligible.len() > cap);
            }
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one differential fixture checks both ordered table implementations across mixed families and Add-Path replacement"
)]
fn ordered_table_indices_match_full_sort_across_add_path_and_replacement() {
    let peer_a = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let peer_b = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let make = |peer: PeerId, path_id: u32| {
        let IpAddr::V4(peer) = peer.addr() else {
            unreachable!()
        };
        let mut route = make_route(prefix, peer);
        route.path_id = path_id;
        route
    };

    let inserted = vec![
        make(peer_b, 9),
        make(peer_a, 7),
        make(peer_b, 1),
        make(peer_a, 3),
    ];

    let mut inbound = AdjRibIn::new(peer_a);
    for mut route in inserted.clone() {
        set_peer(&mut route, peer_a);
        inbound.insert(route);
    }
    let mut inbound_expected: Vec<_> = inbound.iter().map(route_query_key).collect();
    inbound_expected.sort_unstable();
    assert_eq!(
        inbound
            .iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        inbound_expected
    );
    let inbound_cursor = inbound_expected[1];
    assert_eq!(
        inbound
            .iter_ordered_from(Some(inbound_cursor))
            .map(route_query_key)
            .collect::<Vec<_>>(),
        inbound_expected[2..]
    );

    let mut outbound = AdjRibOut::new(peer_a);
    for route in inserted {
        outbound.insert(route);
    }
    let mut outbound_expected: Vec<_> = outbound.iter().map(route_query_key).collect();
    outbound_expected.sort_unstable();
    assert_eq!(
        outbound
            .iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        outbound_expected
    );
    let replacement = make(peer_a, 9);
    outbound.insert(replacement);
    outbound_expected = outbound.iter().map(route_query_key).collect();
    outbound_expected.sort_unstable();
    assert_eq!(
        outbound
            .iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        outbound_expected,
        "replacing a path with a different source peer reorders its identity"
    );
    assert!(outbound.withdraw(&Prefix::V4(prefix), 3));
    outbound_expected = outbound.iter().map(route_query_key).collect();
    outbound_expected.sort_unstable();
    assert_eq!(
        outbound
            .iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        outbound_expected,
        "withdraw removes the ordered-index row"
    );

    let mut loc = LocRib::new();
    let best_a = make(peer_a, 0);
    assert!(loc.recompute(best_a.prefix, std::iter::once(&best_a)));
    assert_eq!(
        loc.iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        vec![route_query_key(&best_a)]
    );
    let best_b = make(peer_b, 0);
    assert!(loc.recompute(best_b.prefix, std::iter::once(&best_b)));
    assert_eq!(
        loc.iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        vec![route_query_key(&best_b)],
        "best replacement updates the route body without duplicating the prefix index"
    );
    assert!(loc.recompute(best_b.prefix, std::iter::empty()));
    assert!(loc.iter_ordered_from(None).next().is_none());

    for step in 0..64u32 {
        let mut route = make(if step % 2 == 0 { peer_a } else { peer_b }, step % 5);
        route.prefix = if step % 3 == 0 {
            Prefix::V6(Ipv6Prefix::new(
                format!("2001:db8:{:x}::", step % 7).parse().unwrap(),
                48,
            ))
        } else {
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(10, 0, u8::try_from(step % 7).unwrap(), 0),
                24,
            ))
        };
        assert!(loc.recompute(route.prefix, std::iter::once(&route)));
        if step % 5 == 4 {
            assert!(loc.recompute(route.prefix, std::iter::empty()));
        }
        let mut authoritative: Vec<_> = loc.iter().map(route_query_key).collect();
        authoritative.sort_unstable();
        assert_eq!(
            loc.iter_ordered_from(None)
                .map(route_query_key)
                .collect::<Vec<_>>(),
            authoritative,
            "Loc-RIB prefix-index parity after source flip step {step}"
        );
    }
}

/// Ordered keys the Loc-RIB's lazily synced index must produce: the
/// authoritative hash table's keys, fully sorted.
fn loc_rib_sorted_keys(loc: &LocRib) -> Vec<RouteQueryKey> {
    let mut expected: Vec<_> = loc.iter().map(route_query_key).collect();
    expected.sort_unstable();
    expected
}

#[test]
fn loc_rib_ordered_listing_replays_journaled_membership_changes() {
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    let prefix_at = |octet: u8| Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24);
    let route_at = |octet: u8| make_route(prefix_at(octet), peer);

    let mut loc = LocRib::new();
    for octet in 0..5u8 {
        let route = route_at(octet);
        assert!(loc.recompute(route.prefix, std::iter::once(&route)));
    }
    // Force a sync so the later mutations exercise journal replay, not the
    // initial population.
    assert_eq!(
        loc.iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        loc_rib_sorted_keys(&loc)
    );

    // Without listing in between: remove one prefix, remove-then-readd
    // another (two journal entries resolving to present), add a new one.
    assert!(loc.recompute(Prefix::V4(prefix_at(1)), std::iter::empty()));
    assert!(loc.recompute(Prefix::V4(prefix_at(3)), std::iter::empty()));
    let readded = route_at(3);
    assert!(loc.recompute(readded.prefix, std::iter::once(&readded)));
    let fresh = route_at(9);
    assert!(loc.recompute(fresh.prefix, std::iter::once(&fresh)));

    let listed: Vec<_> = loc.iter_ordered_from(None).map(route_query_key).collect();
    assert_eq!(listed, loc_rib_sorted_keys(&loc));
    assert_eq!(
        listed
            .iter()
            .filter(|(prefix, _, _)| *prefix == Prefix::V4(prefix_at(3)))
            .count(),
        1,
        "removed-then-readded prefix must appear exactly once"
    );
}

#[test]
fn loc_rib_ordered_listing_rebuilds_after_journal_cap_and_resyncs() {
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    let prefix_at = |octet: u8| Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24);
    let route_at = |octet: u8| make_route(prefix_at(octet), peer);

    let mut loc = LocRib::new();
    for octet in 0..4u8 {
        let route = route_at(octet);
        assert!(loc.recompute(route.prefix, std::iter::once(&route)));
    }
    // Flap one prefix's membership past the journal floor (64 entries) with
    // no listing running, tripping the full-rebuild path.
    let flapper = route_at(0);
    for _ in 0..40 {
        assert!(loc.recompute(flapper.prefix, std::iter::empty()));
        assert!(loc.recompute(flapper.prefix, std::iter::once(&flapper)));
    }
    assert_eq!(
        loc.iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        loc_rib_sorted_keys(&loc)
    );

    // The index must keep tracking mutations after a rebuild consumed the
    // flag: mutate again and list a second time.
    assert!(loc.recompute(Prefix::V4(prefix_at(2)), std::iter::empty()));
    let fresh = route_at(7);
    assert!(loc.recompute(fresh.prefix, std::iter::once(&fresh)));
    assert_eq!(
        loc.iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        loc_rib_sorted_keys(&loc)
    );
}

#[test]
fn randomized_mixed_family_add_path_continuations_match_full_key_sort() {
    let mut outbound = AdjRibOut::new(peer_v4(Ipv4Addr::new(203, 0, 113, 1)));
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for index in 0..512u32 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let mut route = make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 32),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        route.prefix = if state & 1 == 0 {
            let len = u8::try_from(8 + ((state >> 8) % 25)).unwrap();
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(u32::try_from((state >> 16) & u64::from(u32::MAX)).unwrap()),
                len,
            ))
        } else {
            let len = u8::try_from(16 + ((state >> 8) % 113)).unwrap();
            let high = u128::from(state) << 64;
            let low = u128::from(index).wrapping_mul(0x0001_0001_0001_0001);
            Prefix::V6(Ipv6Prefix::new(Ipv6Addr::from(high | low), len))
        };
        let peer = if state & 2 == 0 {
            IpAddr::V4(Ipv4Addr::from(
                0xc000_0200u32 | u32::try_from((state >> 32) & 0xff).unwrap(),
            ))
        } else {
            IpAddr::V6(Ipv6Addr::from(
                0x2001_0db8_ffff_0000_0000_0000_0000_0000u128 | u128::from(index % 251),
            ))
        };
        set_peer(&mut route, PeerId::from_addr(peer));
        route.path_id = u32::try_from((state >> 40) & 0x0f).unwrap();
        outbound.insert(route);
    }

    let mut authoritative: Vec<_> = outbound.iter().map(route_query_key).collect();
    authoritative.sort_unstable();
    authoritative.dedup();
    assert_eq!(
        outbound
            .iter_ordered_from(None)
            .map(route_query_key)
            .collect::<Vec<_>>(),
        authoritative
    );

    let absent_cursors = [
        (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(127, 1, 2, 0), 24)),
            crate::update::PageSource::of(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                198, 51, 100, 250,
            )))),
            77,
        ),
        (
            Prefix::V6(Ipv6Prefix::new("2001:db8:abcd::".parse().unwrap(), 64)),
            crate::update::PageSource::of(PeerId::from_addr(IpAddr::V6(
                "2001:db8::ffff".parse().unwrap(),
            ))),
            99,
        ),
    ];
    for cursor in authoritative.iter().copied().chain(absent_cursors) {
        let expected: Vec<_> = authoritative
            .iter()
            .copied()
            .filter(|key| *key > cursor)
            .collect();
        let actual: Vec<_> = outbound
            .iter_ordered_from(Some(cursor))
            .map(route_query_key)
            .collect();
        assert_eq!(actual, expected, "cursor {cursor:?}");
    }
}

#[tokio::test]
async fn canceled_paged_query_skips_the_scan() {
    let (tx, _target, _out_rx, handle) = seeded_manager().await;

    // Probe: the filter runs once per scanned route, so zero calls
    // proves the actor skipped the scan for the abandoned query.
    let probe = Arc::new(AtomicUsize::new(0));
    let probe_in_filter = Arc::clone(&probe);
    let (reply_tx, reply_rx) = oneshot::channel();
    drop(reply_rx); // caller gone before the actor dequeues the query
    tx.send(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope: RouteQueryScope::Received { peer: None },
        filter: Some(Box::new(move |_: &Route| {
            probe_in_filter.fetch_add(1, Ordering::Relaxed);
            true
        })),
        after: None,
        expected_version: None,
        page_size: 100,
        reply: reply_tx,
    })
    .await
    .unwrap();

    // A follow-up live query proves the canceled one was processed
    // (single actor, in-order) and still answers normally.
    let live = query_page(
        &tx,
        RouteQueryScope::Received { peer: None },
        None,
        None,
        100,
    )
    .await;
    assert_eq!(live.routes.len(), 12);
    assert_eq!(
        probe.load(Ordering::Relaxed),
        0,
        "canceled query must not scan any route"
    );

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn dropped_reply_stops_a_filtered_page_mid_scan() {
    for blocks in [8, 32] {
        let (mut manager, _) = refresh_test_manager();
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(source);
        let mut inbound = AdjRibIn::new(peer);
        for n in 0..blocks * 256 {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + n), 32);
            inbound.insert(make_route(prefix, source));
        }
        manager.ribs.insert(peer, inbound);
        let (reply, receiver) = oneshot::channel();
        let receiver = std::sync::Mutex::new(Some(receiver));
        let visits = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&visits);
        let predicate: RouteQueryFilter = Box::new(move |_| {
            if count.fetch_add(1, Ordering::Relaxed) == 0 {
                drop(receiver.lock().unwrap().take());
            }
            false
        });
        manager.handle_query_routes_page_versioned(
            RouteQueryScope::Received { peer: Some(peer) },
            Some(&predicate),
            None,
            None,
            1,
            reply,
        );
        assert!((1..=256).contains(&visits.load(Ordering::Relaxed)));
    }
}

#[tokio::test]
async fn custom_predicate_continuation_preserves_filter_semantics() {
    let (tx, _target, _out_rx, handle) = seeded_manager().await;
    let scope = RouteQueryScope::Received { peer: None };

    tx.send(registering_peer_up(
        PeerId::from_addr("2001:db8::1".parse().unwrap()),
        0,
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: PeerId::from_addr("2001:db8::1".parse().unwrap()),
        session_id: 0,
        announced: vec![make_v6_route(
            Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48),
            "2001:db8::1".parse().unwrap(),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let all = query_page(&tx, scope, None, None, 100).await;

    let wanted_peer = PeerId::from_addr("10.0.0.2".parse().unwrap());
    let expected: Vec<_> = all
        .routes
        .iter()
        .filter(|route| route.peer == wanted_peer)
        .cloned()
        .collect();
    let cursor = route_query_key(&expected[0]);
    let full_scan_calls = Arc::new(AtomicUsize::new(0));
    let full_scan_probe = Arc::clone(&full_scan_calls);
    let page = query_page_at(
        &tx,
        scope,
        Some(Box::new(move |route: &Route| {
            full_scan_probe.fetch_add(1, Ordering::Relaxed);
            route.peer == wanted_peer
        })),
        Some(cursor),
        Some(all.version),
        2,
    )
    .await
    .unwrap();

    assert_eq!(keys(&page.routes), keys(&expected[1..3]));
    assert!(page.has_more);
    assert_eq!(page.total, 4);
    assert_eq!(
        full_scan_calls.load(Ordering::Relaxed),
        usize::try_from(all.total).unwrap()
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn paged_query_page_size_is_capped() {
    let (tx, _target, _out_rx, handle) = seeded_manager().await;

    // A zero page size is clamped up to 1 rather than looping forever.
    let page = query_page(&tx, RouteQueryScope::Received { peer: None }, None, None, 0).await;
    assert_eq!(page.routes.len(), 1);
    assert!(page.has_more);

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn grouped_pages_match_snapshot_with_split_horizon_and_exact_rejection() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target_v4 = Ipv4Addr::new(10, 0, 0, 1);
    let source_v4 = Ipv4Addr::new(192, 0, 2, 100);
    let target = peer_v4(target_v4);
    let sibling = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let source = peer_v4(source_v4);
    let _target_rx = peer_up_direct(&mut manager, target);
    let _sibling_rx = peer_up_direct(&mut manager, sibling);

    let external_base = u32::from(Ipv4Addr::new(203, 0, 0, 0));
    let external_routes: Vec<_> = (0..1_002u32)
        .map(|offset| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::from(external_base + offset), 32),
                source_v4,
            )
        })
        .collect();
    receive_direct(&mut manager, source, external_routes.clone(), vec![]);
    let own_route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
        target_v4,
    );
    receive_direct(&mut manager, target, vec![own_route.clone()], vec![]);

    let rejected = &external_routes[500];
    manager.set_exact_export_rejection(
        target,
        ExactExportKey::Unicast(rejected.prefix, rejected.path_id),
        true,
    );
    assert!(
        manager.grouped_member_of(target).is_some(),
        "identical peers share a grouped advertised view"
    );
    let snapshot = direct_advertised_snapshot(&mut manager, target);
    let expected = sorted_keys(&snapshot);
    assert_eq!(expected.len(), 1_001);
    assert!(!expected.contains(&route_query_key(&own_route)));
    assert!(!expected.contains(&route_query_key(rejected)));

    for page_size in [1, 100, 1_000] {
        let mut actual = Vec::new();
        let mut after = None;
        let mut expected_version = None;
        loop {
            let page = direct_page_at(
                &mut manager,
                RouteQueryScope::Advertised { peer: target },
                after,
                expected_version,
                page_size,
            )
            .unwrap();
            assert_eq!(page.total, expected.len() as u64);
            assert!(page.routes.len() <= page_size);
            actual.extend(page.routes.iter().map(route_query_key));
            expected_version = Some(page.version);
            after = page.routes.last().map(route_query_key);
            if !page.has_more {
                break;
            }
        }
        assert_eq!(actual, expected, "grouped page size {page_size}");
    }
}

#[test]
fn grouped_family_and_unfiltered_continuations_reuse_total_without_count_walk() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let _target_rx = peer_up_direct(&mut manager, target);
    let _sibling_rx = peer_up_direct(&mut manager, sibling);
    let routes: Vec<_> = (1..=4)
        .map(|octet| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32),
                source,
            )
        })
        .collect();
    receive_direct(&mut manager, peer_v4(source), routes.clone(), vec![]);
    manager.set_exact_export_rejection(
        target,
        ExactExportKey::Unicast(routes[1].prefix, routes[1].path_id),
        true,
    );

    let scope = RouteQueryScope::Advertised { peer: target };
    manager
        .grouped_advertised_count_calls
        .store(0, Ordering::Relaxed);
    let first = direct_page(&mut manager, scope, None, 1);
    assert_eq!((first.total, first.has_more), (3, true));
    assert_eq!(
        manager
            .grouped_advertised_count_calls
            .load(Ordering::Relaxed),
        1
    );
    manager
        .grouped_advertised_count_calls
        .store(0, Ordering::Relaxed);

    let filter = ordered_route_query_filter(Some(Afi::Ipv4), Some(first.total));
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_versioned(
        scope,
        Some(&filter),
        first.routes.last().map(route_query_key),
        Some(first.version),
        1,
        reply,
    );
    let page = response
        .try_recv()
        .expect("route page handler replies synchronously")
        .unwrap();
    assert_eq!(page.total, first.total);
    assert_eq!(
        manager
            .grouped_advertised_count_calls
            .load(Ordering::Relaxed),
        0
    );

    let filter = ordered_route_query_filter(None, Some(first.total));
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_versioned(
        scope,
        Some(&filter),
        first.routes.last().map(route_query_key),
        Some(first.version),
        1,
        reply,
    );
    let page = response
        .try_recv()
        .expect("route page handler replies synchronously")
        .unwrap();
    assert_eq!(page.total, first.total);
    assert_eq!(
        manager
            .grouped_advertised_count_calls
            .load(Ordering::Relaxed),
        0
    );
}

#[test]
fn grouped_high_exclusion_pages_match_snapshot_and_terminal_empty_view() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target_v4 = Ipv4Addr::new(10, 0, 0, 1);
    let target = peer_v4(target_v4);
    let sibling = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let external_v4 = Ipv4Addr::new(192, 0, 2, 100);
    let external = peer_v4(external_v4);
    let _target_rx = peer_up_direct(&mut manager, target);
    let _sibling_rx = peer_up_direct(&mut manager, sibling);

    // Put 1,024 target-sourced rows ahead of the sole eligible row. The
    // grouped iterator resumes from its ordered index but must stream past
    // member-local split-horizon exclusions before yielding the page.
    let own_base = u32::from(Ipv4Addr::new(10, 64, 0, 0));
    let own_routes = (0..1_024u32)
        .map(|offset| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::from(own_base + offset), 32),
                target_v4,
            )
        })
        .collect();
    receive_direct(&mut manager, target, own_routes, vec![]);
    let external_route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32),
        external_v4,
    );
    receive_direct(&mut manager, external, vec![external_route.clone()], vec![]);

    let scope = RouteQueryScope::Advertised { peer: target };
    assert_eq!(
        keys(&direct_advertised_snapshot(&mut manager, target)),
        vec![route_query_key(&external_route)]
    );
    let page = direct_page(&mut manager, scope, None, 1);
    assert_eq!(page.total, 1);
    assert_eq!(keys(&page.routes), vec![route_query_key(&external_route)]);
    assert!(!page.has_more);

    // Exact-export rejection leaves a terminal zero-row member view even
    // though the shared group table remains populated by every source row.
    manager.set_exact_export_rejection(
        target,
        ExactExportKey::Unicast(external_route.prefix, external_route.path_id),
        true,
    );
    manager.advance_advertised_pages();
    let page = direct_page(&mut manager, scope, None, 1);
    assert_eq!(page.total, 0);
    assert!(page.routes.is_empty());
    assert!(!page.has_more);
}

#[cfg(feature = "bench-internals")]
#[test]
fn benchmark_write_controls_drive_production_chunk_invalidation() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let route = make_route(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32), source);
    let versions = |manager: &RibManager| {
        (
            manager.route_page_table_version,
            manager.route_page_advertised_version,
        )
    };

    let before_seed = versions(&manager);
    manager.bench_seed_loc_rib(vec![route.clone()]);
    assert_ne!(versions(&manager), before_seed);
    assert_eq!(manager.ribs.values().map(AdjRibIn::len).sum::<usize>(), 1);
    assert_eq!(manager.loc_rib.len(), 1);

    let before_churn = versions(&manager);
    manager.bench_churn_loc_rib(vec![route]);
    assert_ne!(versions(&manager), before_churn);
    assert_eq!(manager.ribs.values().map(AdjRibIn::len).sum::<usize>(), 1);
    assert_eq!(manager.loc_rib.len(), 1);
}

#[test]
fn mutation_invalidates_cursor_and_restart_reads_current_table() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    let route = |last_octet| {
        make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, last_octet), 32),
            peer,
        )
    };
    receive_direct(
        &mut manager,
        peer_v4(peer),
        [10, 20, 30, 40].into_iter().map(route).collect(),
        vec![],
    );

    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    let first = direct_page(&mut manager, scope, None, 2);
    assert_eq!(
        keys(&first.routes),
        [route(10), route(20)]
            .iter()
            .map(route_query_key)
            .collect::<Vec<_>>()
    );
    let cursor = first.routes.last().map(route_query_key);
    let version = Some(first.version);

    receive_direct(
        &mut manager,
        peer_v4(peer),
        [15, 35, 50].into_iter().map(route).collect(),
        vec![(route(30).prefix, 0)],
    );

    assert_eq!(
        direct_page_at(&mut manager, scope, cursor, version, 2).unwrap_err(),
        RoutePageError::Invalidated,
        "a changed scope must force an explicit restart"
    );

    let mut restarted = Vec::new();
    let mut after = None;
    let mut expected_version = None;
    loop {
        let page = direct_page_at(&mut manager, scope, after, expected_version, 2).unwrap();
        assert_eq!(page.total, 6, "restart sees the current table");
        restarted.extend(page.routes.iter().map(route_query_key));
        expected_version = Some(page.version);
        after = page.routes.last().map(route_query_key);
        if !page.has_more {
            break;
        }
    }
    let expected: Vec<_> = [10, 15, 20, 35, 40, 50]
        .into_iter()
        .map(route)
        .map(|route| route_query_key(&route))
        .collect();
    assert_eq!(restarted, expected);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one lifecycle scenario preserves the cursor while exercising every required generation invalidation seam"
)]
fn scope_generations_cover_other_peer_group_overlay_and_peer_recreate() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let source_a = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let source_b = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let _target_rx = peer_up_direct(&mut manager, target);
    let _sibling_rx = peer_up_direct(&mut manager, sibling);
    receive_direct(
        &mut manager,
        source_a,
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24),
            source_a.to_string().parse().unwrap(),
        )],
        vec![],
    );

    let received_scope = RouteQueryScope::Received { peer: None };
    let received = direct_page(&mut manager, received_scope, None, 1);
    let received_cursor = received.routes.last().map(route_query_key);
    receive_direct(
        &mut manager,
        source_b,
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24),
            source_b.to_string().parse().unwrap(),
        )],
        vec![],
    );
    assert_eq!(
        direct_page_at(
            &mut manager,
            received_scope,
            received_cursor,
            Some(received.version),
            1,
        )
        .unwrap_err(),
        RoutePageError::Invalidated,
        "a different peer mutating Received(all) invalidates the walk"
    );

    let advertised_scope = RouteQueryScope::Advertised { peer: target };
    let advertised = direct_page(&mut manager, advertised_scope, None, 1);
    let advertised_cursor = advertised.routes.last().map(route_query_key);
    receive_direct(
        &mut manager,
        source_b,
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 3, 0, 0), 24),
            source_b.to_string().parse().unwrap(),
        )],
        vec![],
    );
    assert_eq!(
        direct_page_at(
            &mut manager,
            advertised_scope,
            advertised_cursor,
            Some(advertised.version),
            1,
        )
        .unwrap_err(),
        RoutePageError::Invalidated,
        "a shared group-table mutation invalidates member continuations"
    );

    let advertised = direct_page(&mut manager, advertised_scope, None, 1);
    let advertised_cursor = advertised.routes.last().map(route_query_key);
    let rejected = manager
        .grouped_advertised_routes_iter(target)
        .and_then(|mut routes| routes.next())
        .map(|route| ExactExportKey::Unicast(route.prefix, route.path_id))
        .unwrap();
    manager.set_exact_export_rejection(target, rejected, true);
    manager.advance_advertised_pages();
    assert_eq!(
        direct_page_at(
            &mut manager,
            advertised_scope,
            advertised_cursor,
            Some(advertised.version),
            1,
        )
        .unwrap_err(),
        RoutePageError::Invalidated,
        "member-local rejection-overlay mutation invalidates its walk"
    );

    let advertised = direct_page(&mut manager, advertised_scope, None, 1);
    let old_version = advertised.version;
    manager.handle_update(RibUpdate::PeerDown {
        peer: target,
        session_id: 0,
    });
    let after_delete = direct_page(&mut manager, advertised_scope, None, 1);
    assert_ne!(after_delete.version, old_version);
    let _replacement_rx = peer_up_direct(&mut manager, target);
    let after_recreate = direct_page(&mut manager, advertised_scope, None, 1);
    assert_ne!(after_recreate.version, after_delete.version);

    // PeerUp is usually an outbound-only registration, but a collision-window
    // replacement clears the predecessor session's Adj-RIB-In and Loc-RIB.
    // Its conservative classification must therefore fence all three views.
    receive_direct(
        &mut manager,
        target,
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 4, 0, 0), 24),
            target.to_string().parse().unwrap(),
        )],
        vec![],
    );
    let received_scope = RouteQueryScope::Received { peer: Some(target) };
    let best_scope = RouteQueryScope::Best;
    let received = direct_page(&mut manager, received_scope, None, 1);
    let best = direct_page(&mut manager, best_scope, None, 1);
    let _collision_replacement_rx = peer_up_direct(&mut manager, target);
    assert_ne!(
        direct_page(&mut manager, received_scope, None, 1).version,
        received.version,
        "replacement PeerUp invalidates the cleared received view"
    );
    assert_ne!(
        direct_page(&mut manager, best_scope, None, 1).version,
        best.version,
        "replacement PeerUp invalidates the recomputed best view"
    );
}

#[test]
fn route_page_generation_rollover_reseeds_then_fails_closed_at_full_exhaustion() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());

    manager.route_page_table_version = Some(RoutePageVersion {
        epoch: 7,
        generation: u64::MAX,
    });
    manager.advance_table_pages();
    assert_eq!(
        manager.route_page_table_version,
        Some(RoutePageVersion {
            epoch: 8,
            generation: 0,
        })
    );

    manager.route_page_table_version = Some(RoutePageVersion {
        epoch: u64::MAX,
        generation: u64::MAX,
    });
    manager.advance_table_pages();
    assert_eq!(manager.route_page_table_version, None);
    assert_eq!(
        direct_page_at(
            &mut manager,
            RouteQueryScope::Received { peer: None },
            None,
            None,
            1,
        )
        .unwrap_err(),
        RoutePageError::GenerationExhausted
    );
}

#[test]
fn timer_driven_gr_sweep_invalidates_received_and_best_continuations() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let IpAddr::V4(peer_v4) = peer.addr() else {
        unreachable!()
    };
    receive_direct(
        &mut manager,
        peer,
        [1, 2]
            .into_iter()
            .map(|octet| {
                make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32),
                    peer_v4,
                )
            })
            .collect(),
        vec![],
    );
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.outbound_peers.insert(peer, outbound_tx);

    let received_scope = RouteQueryScope::Received { peer: None };
    let best_scope = RouteQueryScope::Best;
    let received = direct_page(&mut manager, received_scope, None, 1);
    let best = direct_page(&mut manager, best_scope, None, 1);
    assert!(received.has_more && best.has_more);

    // This is the same direct seam invoked by both GR timer arms in `run`;
    // there is no intervening RibUpdate to advance the versions for us.
    manager.sweep_gr_stale(peer);
    assert_eq!(
        direct_page_at(
            &mut manager,
            received_scope,
            received.routes.last().map(route_query_key),
            Some(received.version),
            1,
        )
        .unwrap_err(),
        RoutePageError::Invalidated
    );
    assert_eq!(
        direct_page_at(
            &mut manager,
            best_scope,
            best.routes.last().map(route_query_key),
            Some(best.version),
            1,
        )
        .unwrap_err(),
        RoutePageError::Invalidated
    );
    assert!(manager.ribs.get(&peer).is_none_or(AdjRibIn::is_empty));
    assert!(manager.loc_rib.is_empty());
}

#[test]
fn every_direct_timer_mutation_seam_advances_route_page_versions() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let family = (Afi::Ipv4, Safi::Unicast);
    let versions = |manager: &RibManager| {
        (
            manager.route_page_table_version,
            manager.route_page_advertised_version,
        )
    };

    let before = versions(&manager);
    manager.sweep_llgr_stale(peer, &[family]);
    assert_ne!(versions(&manager), before, "LLGR expiry seam");

    manager
        .refresh_in_progress
        .entry(peer)
        .or_default()
        .insert(family);
    let before = versions(&manager);
    manager.finish_route_refresh(peer, family.0, family.1, true);
    assert_ne!(versions(&manager), before, "refresh-timeout seam");

    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 77));
    manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: std::time::Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &[family]);
    // A route received under the hold is selected by the timer's release.
    register_test_peer(&mut manager, peer, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id: 0,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            Ipv4Addr::new(10, 0, 0, 1),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.len(), 0);
    let before = versions(&manager);
    manager.expire_selection_deferral();
    assert_eq!(manager.loc_rib.len(), 1);
    assert_ne!(versions(&manager), before, "selection-release seam");
}

fn refresh_test_manager() -> (RibManager, PeerId) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let _outbound_rx = peer_up_direct(&mut manager, peer);
    (manager, peer)
}

fn route_page_versions(manager: &RibManager) -> [RoutePageVersion; 3] {
    let table = manager
        .route_page_table_version
        .expect("table page generation remains available");
    [
        table,
        table,
        manager
            .route_page_advertised_version
            .expect("advertised page generation remains available"),
    ]
}

#[test]
fn peer_up_fault_fires_before_shared_page_generation_advances() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_panic_on_peer_up = Some(());
    let before = route_page_versions(&manager);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = peer_up_direct(&mut manager, peer_v4(Ipv4Addr::new(192, 0, 2, 1)));
    }));
    assert!(
        panic.is_err(),
        "real PeerUp must trigger the fail-stop probe"
    );
    assert_eq!(route_page_versions(&manager), before);
}

fn assert_only_advertised_page_version_advanced_once(
    before: [RoutePageVersion; 3],
    after: [RoutePageVersion; 3],
) {
    assert_eq!(after[..2], before[..2], "received/best versions changed");
    assert_eq!(after[2].epoch, before[2].epoch);
    assert_eq!(after[2].generation, before[2].generation + 1);
}

fn assert_each_route_page_version_advanced_once(
    before: [RoutePageVersion; 3],
    after: [RoutePageVersion; 3],
) {
    for (before, after) in before.into_iter().zip(after) {
        assert_eq!(after.epoch, before.epoch);
        assert_eq!(after.generation, before.generation + 1);
    }
}

fn drain_outbound(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

fn best_peer(manager: &RibManager, prefix: Ipv4Prefix) -> PeerId {
    manager.loc_rib.get(&Prefix::V4(prefix)).unwrap().peer
}

fn peer_graceful_restart(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        peer,
        session_id,
        restart_time: 90,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    }
}

fn add_path_page_fixture() -> (
    RibManager,
    PeerId,
    Ipv4Prefix,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    for (octet, local_pref) in [(11, 200), (12, 100)] {
        let source = Ipv4Addr::new(10, 0, 0, octet);
        receive_direct(
            &mut manager,
            peer_v4(source),
            vec![make_multipath_route(
                prefix,
                source,
                vec![65000 + u32::from(octet)],
                local_pref,
            )],
            vec![],
        );
    }
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 99));
    // Registered with the family withheld, for its unlock to bring the limit.
    let (outbound_tx, mut target_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(target, 0, outbound_tx);
    let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    sendable_families.clear();
    *is_ebgp = false;
    manager.handle_update(up);
    let _ = drain_outbound(&mut target_rx);
    (manager, target, prefix, target_rx)
}

struct LifecyclePageFixture {
    manager: RibManager,
    departing: IpAddr,
    fallback: IpAddr,
    shared: Ipv4Prefix,
    departing_rx: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    _fallback_rx: mpsc::Receiver<OutboundRouteUpdate>,
    target_rx: mpsc::Receiver<OutboundRouteUpdate>,
}

fn lifecycle_page_fixture(collision: bool) -> LifecyclePageFixture {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let departing_v4 = Ipv4Addr::new(10, 0, 0, 11);
    let fallback_v4 = Ipv4Addr::new(10, 0, 0, 12);
    let departing = peer_v4(departing_v4);
    let fallback = peer_v4(fallback_v4);
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 99));
    let shared = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut departing_rx = vec![peer_up_direct(&mut manager, departing)];
    if collision {
        departing_rx.push(peer_up_direct_with_options(
            &mut manager,
            departing,
            1,
            vec![],
        ));
    }
    let mut fallback_rx = peer_up_direct(&mut manager, fallback);
    let mut target_rx = peer_up_direct(&mut manager, target);
    for rx in &mut departing_rx {
        let _ = drain_outbound(rx);
    }
    let _ = drain_outbound(&mut fallback_rx);
    let _ = drain_outbound(&mut target_rx);
    receive_direct(
        &mut manager,
        departing,
        vec![make_multipath_route(shared, departing_v4, vec![65100], 200)],
        vec![],
    );
    receive_direct(
        &mut manager,
        fallback,
        vec![make_multipath_route(shared, fallback_v4, vec![65200], 100)],
        vec![],
    );
    for rx in &mut departing_rx {
        let _ = drain_outbound(rx);
    }
    let _ = drain_outbound(&mut fallback_rx);
    let _ = drain_outbound(&mut target_rx);
    let live_session_count = departing_rx.iter().filter(|rx| !rx.is_closed()).count();
    assert_eq!(live_session_count, if collision { 2 } else { 1 });
    if collision {
        let sessions = &manager.live_sessions[&departing];
        assert_eq!((sessions[0].session_id, sessions[1].session_id), (0, 1));
        assert_eq!(manager.outbound_session_ids[&departing], 1);
    }
    LifecyclePageFixture {
        manager,
        departing: departing.addr(),
        fallback: fallback.addr(),
        shared,
        departing_rx,
        _fallback_rx: fallback_rx,
        target_rx,
    }
}

#[test]
fn stale_add_path_family_unlock_leaves_all_page_versions_unchanged() {
    let (mut manager, target, _prefix, mut target_rx) = add_path_page_fixture();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer: target,
        session_id: 1,
        family: (Afi::Ipv4, Safi::Unicast),
        add_path_send_limit: Some(2),
    });

    assert_eq!(route_page_versions(&manager), before);
    assert!(drain_outbound(&mut target_rx).is_empty());
}

#[test]
fn accepted_add_path_family_unlock_advances_advertised_after_two_path_table() {
    let (mut manager, target, prefix, mut target_rx) = add_path_page_fixture();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer: target,
        session_id: 0,
        family: (Afi::Ipv4, Safi::Unicast),
        add_path_send_limit: Some(2),
    });

    let after = route_page_versions(&manager);
    assert_eq!((after[0], after[1]), (before[0], before[1]));
    assert_ne!(after[2], before[2]);
    let mut replayed_ids: Vec<_> = drain_outbound(&mut target_rx)
        .iter()
        .flat_map(|update| update.announce.iter())
        .filter(|route| route.prefix == Prefix::V4(prefix))
        .map(|route| route.path_id)
        .collect();
    replayed_ids.sort_unstable();
    assert_eq!(
        replayed_ids,
        vec![1, 2],
        "the unlocked table carries two real paths"
    );
}

#[test]
fn stale_peer_down_leaves_real_route_state_and_page_versions_unchanged() {
    let mut fixture = lifecycle_page_fixture(true);
    fixture
        .manager
        .handle_update(RibUpdate::SetPeerPolicyContext {
            peer: PeerId::from_addr(fixture.departing),
            session_id: 1,
            peer_group: Some("edge".to_string()),
        });
    let group_before = fixture.manager.peer_group_version;
    let before = route_page_versions(&fixture.manager);

    fixture.manager.handle_update(RibUpdate::PeerDown {
        peer: PeerId::from_addr(fixture.departing),
        session_id: 0,
    });

    assert_eq!(route_page_versions(&fixture.manager), before);
    assert_eq!(fixture.manager.peer_group_version, group_before);
    assert_eq!(
        fixture
            .manager
            .peer_group
            .get(&PeerId::from_addr(fixture.departing)),
        Some(&"edge".to_string())
    );
    assert_eq!(
        fixture.manager.ribs[&PeerId::from_addr(fixture.departing)].len(),
        1
    );
    assert_eq!(
        best_peer(&fixture.manager, fixture.shared),
        PeerId::from_addr(fixture.departing)
    );
    assert_eq!(
        fixture.manager.outbound_session_ids[&PeerId::from_addr(fixture.departing)],
        1
    );
    assert!(!fixture.departing_rx[1].is_closed());
    assert!(drain_outbound(&mut fixture.target_rx).is_empty());
}

#[test]
fn accepted_peer_down_advances_all_with_route_removal_and_fallback() {
    let mut fixture = lifecycle_page_fixture(false);
    fixture
        .manager
        .handle_update(RibUpdate::SetPeerPolicyContext {
            peer: PeerId::from_addr(fixture.departing),
            session_id: 0,
            peer_group: Some("edge".to_string()),
        });
    let group_before = fixture.manager.peer_group_version;
    let before = route_page_versions(&fixture.manager);

    fixture.manager.handle_update(RibUpdate::PeerDown {
        peer: PeerId::from_addr(fixture.departing),
        session_id: 0,
    });

    let after = route_page_versions(&fixture.manager);
    assert!((0..3).all(|index| before[index] != after[index]));
    assert_ne!(fixture.manager.peer_group_version, group_before);
    assert!(
        !fixture
            .manager
            .peer_group
            .contains_key(&PeerId::from_addr(fixture.departing))
    );
    assert!(
        !fixture
            .manager
            .ribs
            .contains_key(&PeerId::from_addr(fixture.departing))
    );
    let updates = drain_outbound(&mut fixture.target_rx);
    assert!(
        updates
            .iter()
            .flat_map(|update| update.announce.iter())
            .any(|route| {
                route.prefix == Prefix::V4(fixture.shared)
                    && route.peer == PeerId::from_addr(fixture.fallback)
            })
    );
}

#[test]
fn stale_peer_graceful_restart_leaves_real_route_state_and_page_versions_unchanged() {
    let mut fixture = lifecycle_page_fixture(true);
    let before = route_page_versions(&fixture.manager);

    fixture.manager.handle_update(peer_graceful_restart(
        PeerId::from_addr(fixture.departing),
        0,
    ));

    assert_eq!(route_page_versions(&fixture.manager), before);
    assert!(
        fixture.manager.ribs[&PeerId::from_addr(fixture.departing)]
            .iter()
            .all(|route| !route.is_stale)
    );
    assert_eq!(
        best_peer(&fixture.manager, fixture.shared),
        PeerId::from_addr(fixture.departing)
    );
    assert_eq!(
        fixture.manager.outbound_session_ids[&PeerId::from_addr(fixture.departing)],
        1
    );
    assert!(!fixture.departing_rx[1].is_closed());
    assert!(drain_outbound(&mut fixture.target_rx).is_empty());
}

#[test]
fn accepted_peer_graceful_restart_advances_all_without_changing_the_winner() {
    let mut fixture = lifecycle_page_fixture(false);
    let before = route_page_versions(&fixture.manager);

    fixture.manager.handle_update(peer_graceful_restart(
        PeerId::from_addr(fixture.departing),
        0,
    ));

    let after = route_page_versions(&fixture.manager);
    assert!((0..3).all(|index| before[index] != after[index]));
    assert!(
        fixture.manager.ribs[&PeerId::from_addr(fixture.departing)]
            .iter()
            .any(|route| route.prefix == Prefix::V4(fixture.shared) && route.is_stale)
    );
    assert_eq!(
        best_peer(&fixture.manager, fixture.shared),
        PeerId::from_addr(fixture.departing)
    );
    assert!(drain_outbound(&mut fixture.target_rx).is_empty());
}

#[test]
fn stale_peer_orf_update_does_not_advance_advertised_page_version() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);
    let (reply, _response) = oneshot::channel();

    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: WhenToRefresh::Defer,
        groups: vec![vec![]],
        reply,
    });

    assert_eq!(
        route_page_versions(&manager),
        before,
        "a stale PeerOrfUpdate must not advance the advertised-page generation"
    );
}

#[test]
fn accepted_peer_orf_update_advances_advertised_page_version_once() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let source_v4 = Ipv4Addr::new(192, 0, 2, 1);
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        source_v4,
    );
    receive_direct(
        &mut manager,
        peer_v4(source_v4),
        vec![route.clone()],
        vec![],
    );
    let mut outbound_rx =
        peer_up_direct_with_negotiated_orf(&mut manager, peer, vec![(Afi::Ipv4, Safi::Unicast)]);
    assert!(
        manager.grouped_member_of(peer).is_none(),
        "an ORF-capable peer must remain outside update groups"
    );
    let initial = outbound_rx.try_recv().expect("initial EoR remains live");
    assert!(
        initial.announce.is_empty(),
        "ORF gate blocks the initial route"
    );
    let before = route_page_versions(&manager);
    let (reply, mut response) = oneshot::channel();

    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![]],
        reply,
    });

    assert_eq!(
        response
            .try_recv()
            .expect("ORF update replies synchronously"),
        Ok(())
    );
    let forced = outbound_rx
        .try_recv()
        .expect("Immediate ORF performs a forced distribution");
    assert!(
        forced
            .announce
            .iter()
            .any(|announced| announced.prefix == route.prefix),
        "forced distribution advertises the route admitted after the ORF gate lifts"
    );
    assert_only_advertised_page_version_advanced_once(before, route_page_versions(&manager));
}

#[test]
fn stale_peer_slow_state_does_not_advance_advertised_page_version() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 1,
        slow: true,
    });

    assert_eq!(
        route_page_versions(&manager),
        before,
        "a stale PeerSlowState must not advance the advertised-page generation"
    );
}

#[test]
fn accepted_peer_slow_state_advances_advertised_page_version_once() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let group_mate = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut peer_rx = peer_up_direct(&mut manager, peer);
    let mut mate_rx = peer_up_direct(&mut manager, group_mate);
    peer_rx
        .try_recv()
        .expect("peer outbound receiver remains live");
    mate_rx
        .try_recv()
        .expect("group-mate outbound receiver remains live");
    let original_group = manager
        .grouped_member_of(peer)
        .expect("peer starts grouped");
    assert_eq!(manager.grouped_member_of(group_mate), Some(original_group));
    let mate_advertised = sorted_keys(&direct_advertised_snapshot(&mut manager, group_mate));
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow: true,
    });

    assert!(matches!(
        manager.update_groups.membership(peer),
        Some(crate::manager::update_groups::GroupMembership::SlowPeer)
    ));
    assert_eq!(
        manager.grouped_member_of(group_mate),
        Some(original_group),
        "the group-mate stays in its original group"
    );
    assert_eq!(
        sorted_keys(&direct_advertised_snapshot(&mut manager, group_mate)),
        mate_advertised,
        "the group-mate's advertised view is unchanged"
    );
    assert!(matches!(
        peer_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        mate_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert_only_advertised_page_version_advanced_once(before, route_page_versions(&manager));
}

#[test]
fn stale_peer_policy_context_does_not_advance_advertised_page_version() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 1,
        peer_group: Some("stale".to_string()),
    });

    assert_eq!(
        route_page_versions(&manager),
        before,
        "a stale SetPeerPolicyContext must not advance the advertised-page generation"
    );
}

#[test]
fn accepted_peer_policy_context_advances_advertised_page_version_once() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("active".to_string()),
    });

    assert_only_advertised_page_version_advanced_once(before, route_page_versions(&manager));
}

#[test]
fn stale_route_refresh_request_does_not_advance_advertised_page_version() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert_eq!(
        route_page_versions(&manager),
        before,
        "a stale RouteRefreshRequest must not advance the advertised-page generation"
    );
}

#[test]
fn accepted_route_refresh_request_advances_advertised_page_version_once() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert_only_advertised_page_version_advanced_once(before, route_page_versions(&manager));
}

#[test]
fn stale_refresh_markers_do_not_invalidate_route_page_continuations() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert_eq!(
        route_page_versions(&manager),
        before,
        "destructive break: moving refresh invalidation ahead of the current-session fence makes stale BoRR/EoRR invalidate all continuation scopes"
    );
}

#[test]
fn inactive_eorr_does_not_invalidate_route_page_continuations() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert_eq!(
        route_page_versions(&manager),
        before,
        "destructive break: advancing before the active-family gate makes an ignored EoRR invalidate all continuation scopes"
    );
}

#[test]
fn stale_end_of_rib_does_not_invalidate_route_page_continuations() {
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert_eq!(
        route_page_versions(&manager),
        before,
        "destructive break: moving page invalidation ahead of the current-session EoR fence makes a discarded marker invalidate every continuation scope"
    );
}

#[test]
fn accepted_end_of_rib_advances_each_route_page_version_once() {
    // Destructive break: removing the post-fence advance makes every scope
    // observe no step for an accepted convergence marker.
    let (mut manager, peer) = refresh_test_manager();
    let before = route_page_versions(&manager);

    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert_each_route_page_version_advanced_once(before, route_page_versions(&manager));
}

#[test]
fn accepted_refresh_work_advances_each_route_page_version_once() {
    // Destructive breaks: removing the post-fence BoRR advance makes the first
    // assertion red; restoring the dispatcher EoRR advance makes the second
    // observe two steps; removing the finisher advance makes EoRR/timeout
    // observe no step.
    let (mut manager, peer) = refresh_test_manager();
    let begin = || RibUpdate::BeginRouteRefresh {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    };
    let eorr = || RibUpdate::EndRouteRefresh {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    };

    let before = route_page_versions(&manager);
    manager.handle_update(begin());
    assert_each_route_page_version_advanced_once(before, route_page_versions(&manager));

    let before = route_page_versions(&manager);
    manager.handle_update(eorr());
    assert_each_route_page_version_advanced_once(before, route_page_versions(&manager));

    manager.handle_update(begin());
    let before = route_page_versions(&manager);
    manager.handle_update(RibUpdate::RouteRefreshTimeout {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_each_route_page_version_advanced_once(before, route_page_versions(&manager));
}

/// A shared clean export-policy transition commits its group-membership and
/// export-overlay flips in `CommitMembers`, which does not always reach the
/// distribution-pass fence (no dirty or forced peers). Fencing at command
/// acceptance invalidates every continuation from before the transaction,
/// including on the fallback handoff; the terminal commit advances again
/// because general queries are served between the pre-commit polls (see the
/// update-group transition seam tests).
#[test]
fn accepting_a_shared_policy_transition_invalidates_advertised_continuations() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let before = manager.route_page_advertised_version;
    let (reply, _response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: vec![crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer: peer_v4(Ipv4Addr::new(10, 0, 0, 1)),
            export_policy: None,
        }],
        reply,
    });
    assert_ne!(
        manager.route_page_advertised_version, before,
        "cohort export-policy replacement must fence advertised continuations at acceptance"
    );
}

#[derive(Clone, Copy, Debug)]
enum TypedPageFilter {
    Prefix(Prefix),
    Family(Afi),
}

impl TypedPageFilter {
    fn filter(self, typed: bool) -> RouteQueryFilter {
        let matches = move |route: &Route| match self {
            Self::Prefix(prefix) => route.prefix == prefix,
            Self::Family(family) => {
                crate::manager::helpers::prefix_family(&route.prefix).0 == family
            }
        };
        if typed {
            match self {
                Self::Prefix(prefix) => crate::update::prefix_route_query_filter(prefix, matches),
                Self::Family(family) => ordered_route_query_filter(Some(family), None),
            }
        } else {
            Box::new(matches)
        }
    }
}

pub(super) fn differential_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    filter: &RouteQueryFilter,
    after: Option<RouteQueryKey>,
    version: Option<RoutePageVersion>,
) -> (Result<RoutePage, RoutePageError>, usize) {
    super::super::queries::ROUTE_PAGE_ROWS.with(|rows| rows.set(0));
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_versioned(scope, Some(filter), after, version, 1, reply);
    (
        response.try_recv().unwrap(),
        super::super::queries::ROUTE_PAGE_ROWS.with(std::cell::Cell::get),
    )
}

fn assert_typed_pages_match_scan(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    selection: TypedPageFilter,
) {
    let typed = selection.filter(true);
    let scanned = selection.filter(false);
    let mut after = None;
    let mut version = None;
    loop {
        let (actual, examined) = differential_page(manager, scope, &typed, after, version);
        let (expected, scanned_rows) = differential_page(manager, scope, &scanned, after, version);
        let (actual, expected) = (actual.unwrap(), expected.unwrap());
        assert_eq!(
            keys(&actual.routes),
            keys(&expected.routes),
            "{scope:?} {selection:?}"
        );
        assert_eq!(
            format!("{:?}", actual.routes),
            format!("{:?}", expected.routes)
        );
        assert_eq!(
            (actual.total, actual.has_more, actual.version),
            (expected.total, expected.has_more, expected.version)
        );
        // Counts actual paging inputs, so removing typed dispatch keeps results
        // identical but fails this assertion on the same populated table.
        assert!(
            examined <= 6,
            "{scope:?} {selection:?}: examined {examined} rows, scan {scanned_rows}"
        );
        assert!(
            scanned_rows > 6,
            "the reference must scan a populated scope"
        );
        assert_eq!(
            actual.routes.last().map(route_query_key),
            expected.routes.last().map(route_query_key)
        );
        if !actual.has_more {
            break;
        }
        after = actual.routes.last().map(route_query_key);
        version = Some(actual.version);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one mixed-family scoped Add-Path fixture exercises every query scope and invalidation"
)]
fn typed_route_pages_match_full_scan_with_scoped_add_path_and_family_boundaries() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peers = ["typed-page-a", "typed-page-b"].map(|interface| {
        PeerId::allocate(crate::PeerEndpoint::new(
            "fe80::1".parse().unwrap(),
            Some(interface),
            None,
        ))
    });
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 99));
    let mut outbound = AdjRibOut::new(target);
    let defaults = [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
        Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)),
    ];
    for (source, peer) in peers.into_iter().enumerate() {
        let mut inbound = AdjRibIn::new(peer);
        for prefix in defaults.into_iter().chain((1..=32).flat_map(|offset| {
            [
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, offset), 32)),
                Prefix::V6(Ipv6Prefix::new(
                    Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0000 + u128::from(offset)),
                    128,
                )),
            ]
        })) {
            for path_id in [0, 7] {
                let mut route = make_route(
                    Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
                    Ipv4Addr::new(192, 0, 2, 1),
                );
                route.prefix = prefix;
                set_peer(&mut route, peer);
                route.aspa_context = crate::route::AspaContextId::intern_scoped(
                    rustbgpd_wire::AspaValidationContext::default(),
                    peer.interface().as_deref(),
                );
                route.path_id = path_id;
                inbound.insert(route.clone());
                manager.loc_rib.recompute(prefix, std::iter::once(&route));
                route.path_id += u32::try_from(source * 100).unwrap();
                outbound.insert(route);
            }
        }
        // Stamped as a production writer leaves a filled source.
        inbound.last_unicast_write = manager.route_page_table_version;
        manager.ribs.insert(peer, inbound);
    }
    manager.adj_ribs_out.insert(target, outbound);
    let scopes = [
        RouteQueryScope::Received {
            peer: Some(peers[0]),
        },
        RouteQueryScope::Received { peer: None },
        RouteQueryScope::Best,
        RouteQueryScope::Advertised { peer: target },
    ];
    for scope in scopes {
        for selection in defaults.into_iter().map(TypedPageFilter::Prefix).chain([
            TypedPageFilter::Prefix(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::BROADCAST, 32))),
            TypedPageFilter::Family(Afi::Ipv4),
            TypedPageFilter::Family(Afi::Ipv6),
        ]) {
            assert_typed_pages_match_scan(&mut manager, scope, selection);
        }
        let unsupported = ordered_route_query_filter(Some(Afi::L2Vpn), None);
        let (page, _) = differential_page(&mut manager, scope, &unsupported, None, None);
        let page = page.unwrap();
        assert_eq!((page.total, page.routes.len()), (0, 0));
    }
    // A production mutation fences both typed and opaque continuations alike.
    let snapshots: Vec<_> = scopes
        .into_iter()
        .map(|scope| {
            let (page, _) = differential_page(
                &mut manager,
                scope,
                &TypedPageFilter::Family(Afi::Ipv6).filter(true),
                None,
                None,
            );
            let page = page.unwrap();
            (
                scope,
                page.routes.last().map(route_query_key),
                Some(page.version),
            )
        })
        .collect();
    let mut changed = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    set_peer(&mut changed, peers[0]);
    receive_direct(&mut manager, peers[0], vec![changed], vec![]);
    for (scope, after, version) in snapshots {
        for typed in [false, true] {
            let (page, examined) = differential_page(
                &mut manager,
                scope,
                &TypedPageFilter::Family(Afi::Ipv6).filter(typed),
                after,
                version,
            );
            assert!(matches!(page, Err(RoutePageError::Invalidated)));
            assert_eq!(examined, 0);
        }
    }
    for peer in peers {
        assert!(peer.release());
    }
}

#[test]
fn typed_grouped_route_pages_match_full_scan_with_member_overlays() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let _target_rx = peer_up_direct(&mut manager, target);
    let _sibling_rx = peer_up_direct(&mut manager, sibling);
    let routes: Vec<_> = (1..=32)
        .map(|octet| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32),
                source,
            )
        })
        .collect();
    receive_direct(&mut manager, peer_v4(source), routes.clone(), vec![]);
    manager.set_exact_export_rejection(target, ExactExportKey::Unicast(routes[3].prefix, 0), true);
    assert!(manager.grouped_member_of(target).is_some());
    let scope = RouteQueryScope::Advertised { peer: target };
    for selection in [
        TypedPageFilter::Prefix(routes[0].prefix),
        TypedPageFilter::Prefix(routes[3].prefix),
        TypedPageFilter::Prefix(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::BROADCAST, 32))),
        TypedPageFilter::Family(Afi::Ipv4),
        TypedPageFilter::Family(Afi::Ipv6),
    ] {
        assert_typed_pages_match_scan(&mut manager, scope, selection);
    }
}

#[test]
fn typed_route_pages_stop_at_an_absent_family() {
    for present in [Afi::Ipv4, Afi::Ipv6] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(source);
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
        let mut inbound = AdjRibIn::new(peer);
        let mut outbound = AdjRibOut::new(target);
        for offset in 0..32 {
            let mut route =
                make_route(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, offset), 32), source);
            if present == Afi::Ipv6 {
                route.prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::from(u128::from(offset)), 128));
            }
            inbound.insert(route.clone());
            manager
                .loc_rib
                .recompute(route.prefix, std::iter::once(&route));
            outbound.insert(route);
        }
        manager.ribs.insert(peer, inbound);
        manager.adj_ribs_out.insert(target, outbound);
        let absent = if present == Afi::Ipv4 {
            Afi::Ipv6
        } else {
            Afi::Ipv4
        };
        for scope in [
            RouteQueryScope::Received { peer: Some(peer) },
            RouteQueryScope::Received { peer: None },
            RouteQueryScope::Best,
            RouteQueryScope::Advertised { peer: target },
        ] {
            assert_typed_pages_match_scan(&mut manager, scope, TypedPageFilter::Family(absent));
        }
    }
}

#[test]
fn ungrouped_advertised_family_total_reads_counters_not_other_family_tables() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let mut outbound = AdjRibOut::new(target);
    for octet in 0..64 {
        outbound.insert_vpn(make_vpn_rib_route(source, octet, 100, 100));
    }
    manager.adj_ribs_out.insert(target, outbound);
    let scope = RouteQueryScope::Advertised { peer: target };
    assert!(manager.grouped_member_of(target).is_none());

    let assert_totals = |manager: &mut RibManager, expected: [u64; 2]| {
        for (family, expected) in [Afi::Ipv4, Afi::Ipv6].into_iter().zip(expected) {
            crate::adj_rib_out::FAMILY_COUNT_WALKS.with(|walks| walks.set(0));
            let filter = ordered_route_query_filter(Some(family), None);
            let (page, _) = differential_page(manager, scope, &filter, None, None);
            assert_eq!(page.unwrap().total, expected, "{family:?} total");
            assert_eq!(
                crate::adj_rib_out::FAMILY_COUNT_WALKS.with(std::cell::Cell::get),
                0,
                "{family:?} first page walked every advertised family table"
            );
        }
    };
    assert_totals(&mut manager, [0, 0]);

    // Add-Path rows count once per path identity, in their own AFI slot.
    let outbound = manager.adj_ribs_out.get_mut(&target).unwrap();
    for path_id in [0, 7] {
        let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32), source);
        route.path_id = path_id;
        outbound.insert(route);
    }
    let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0), source);
    route.prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    outbound.insert(route);
    assert_totals(&mut manager, [2, 1]);
}

/// BMP stat 17 for an ungrouped peer reads the maintained per-family
/// counters: the periodic stats query must not walk every advertised row,
/// and its reply must still equal the walked per-family counts.
#[test]
fn bmp_peer_stats_read_family_counters_not_advertised_rows() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let empty = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    let mut outbound = AdjRibOut::new(target);
    for path_id in [0, 7] {
        let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32), source);
        route.path_id = path_id;
        outbound.insert(route);
    }
    let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0), source);
    route.prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    outbound.insert(route);
    for octet in 0..3 {
        outbound.insert_vpn(make_vpn_rib_route(source, octet, 100, 100));
    }
    outbound.insert_labeled(make_labeled_rib_route(source, 1, 100, 100));
    let mut flowspec = crate::test_support::make_flowspec_route(source);
    outbound.insert_flowspec(flowspec.clone());
    flowspec.rd = Some(rustbgpd_wire::RouteDistinguisher([
        0, 0, 0xFD, 0xE8, 0, 0, 0, 1,
    ]));
    outbound.insert_flowspec(flowspec);
    outbound.insert_rtc(make_rtc_rib_route(source, 1, 100));
    manager.adj_ribs_out.insert(target, outbound);
    manager.adj_ribs_out.insert(empty, AdjRibOut::new(empty));
    assert!(manager.grouped_member_of(target).is_none());

    let sorted = |mut counts: Vec<((Afi, Safi), u64)>| {
        counts.sort_unstable_by_key(|((afi, safi), _)| (*afi as u16, *safi as u8));
        counts
    };
    let walked = sorted(manager.adj_ribs_out[&target].family_counts());
    assert_eq!(walked.len(), 7, "the fixture covers seven families");

    crate::adj_rib_out::FAMILY_COUNT_WALKS.with(|walks| walks.set(0));
    let (reply, mut stats) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
    let mut stats = stats.try_recv().unwrap().adj_rib_out_post;
    assert_eq!(
        crate::adj_rib_out::FAMILY_COUNT_WALKS.with(std::cell::Cell::get),
        0,
        "BMP peer stats walked every advertised family table"
    );
    assert_eq!(sorted(stats.remove(&target).unwrap()), walked);
    let row = manager.neighbor_rib_snapshot(target);
    assert_eq!(
        crate::adj_rib_out::FAMILY_COUNT_WALKS.with(std::cell::Cell::get),
        0,
        "a neighbor row walked every advertised family table"
    );
    assert_eq!(sorted(row.advertised_families), walked);
    assert_eq!(stats.remove(&empty), Some(Vec::new()));
    assert!(stats.is_empty());
}

fn live_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<RouteQueryKey>,
    version: Option<RoutePageVersion>,
) -> Result<RoutePage, RoutePageError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_routes_page_in_mode(scope, None, after, version, true, 1, reply);
    response
        .try_recv()
        .expect("route page handler replies synchronously")
}

/// A live continuation skips only the version comparison: Received, Best and
/// a grouped Advertised walk finish under another peer's churn after every
/// page, return each row present for the whole walk once, serve a row added
/// after the cursor once and omit one added behind it, and still report the
/// version each page was served at. The same continuation without `live`
/// stays fenced.
#[test]
fn live_route_walks_finish_under_churn_in_every_scope() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let source_a = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let source_b = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let _target_rx = peer_up_direct(&mut manager, target);
    let route = |source: PeerId, third: u8| {
        make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 1, third, 0), 24),
            source.to_string().parse().unwrap(),
        )
    };
    receive_direct(
        &mut manager,
        source_a,
        (0..4).map(|i| route(source_a, i * 2)).collect(),
        vec![],
    );
    let lasting: Vec<Prefix> = (0..4).map(|i| route(source_a, i * 2).prefix).collect();

    // Each churn row sorts before every earlier one, so it lands behind any
    // cursor and a page size of one still makes progress.
    let mut churn = u8::MAX;
    for (scope_index, scope) in [
        RouteQueryScope::Received { peer: None },
        RouteQueryScope::Best,
        RouteQueryScope::Advertised { peer: target },
    ]
    .into_iter()
    .enumerate()
    {
        let mut seen = Vec::new();
        let mut after = None;
        let mut version = None;
        let mut versions = std::collections::BTreeSet::new();
        let mut ahead_prefix = None;
        let mut behind_prefixes = Vec::new();
        loop {
            let page = live_page(&mut manager, scope, after, version)
                .unwrap_or_else(|error| panic!("{scope:?}: {error:?}"));
            versions.insert((page.version.epoch, page.version.generation));
            seen.extend(page.routes.iter().map(|route| route.prefix));
            if !page.has_more {
                break;
            }
            after = page.routes.last().map(route_query_key);
            version = Some(page.version);
            if ahead_prefix.is_none() {
                let prefix = Ipv4Prefix::new(
                    Ipv4Addr::new(10, 2, u8::try_from(scope_index).unwrap(), 0),
                    24,
                );
                ahead_prefix = Some(Prefix::V4(prefix));
                receive_direct(
                    &mut manager,
                    source_b,
                    vec![make_route(prefix, source_b.to_string().parse().unwrap())],
                    vec![],
                );
            }
            let behind = make_route(
                Ipv4Prefix::new(Ipv4Addr::new(10, 0, churn, 0), 24),
                source_b.to_string().parse().unwrap(),
            );
            behind_prefixes.push(behind.prefix);
            receive_direct(&mut manager, source_b, vec![behind], vec![]);
            churn -= 1;
            assert_eq!(
                direct_page_at(&mut manager, scope, after, version, 1).unwrap_err(),
                RoutePageError::Invalidated,
                "{scope:?}: the same continuation stays fenced without live"
            );
        }
        for prefix in &lasting {
            assert_eq!(
                seen.iter().filter(|seen| *seen == prefix).count(),
                1,
                "{scope:?}: {prefix:?} must appear exactly once"
            );
        }
        let ahead_prefix = ahead_prefix.expect("every scope serves more than one page");
        assert_eq!(
            seen.iter().filter(|seen| *seen == &ahead_prefix).count(),
            1,
            "{scope:?}: {ahead_prefix:?} added after the cursor must appear once"
        );
        for prefix in &behind_prefixes {
            assert_eq!(
                seen.iter().filter(|seen| *seen == prefix).count(),
                0,
                "{scope:?}: {prefix:?} added behind the cursor must stay absent"
            );
        }
        assert!(
            versions.len() > 1,
            "{scope:?}: pages report the changed version"
        );
    }
}

/// A crowded Add-Path prefix resumes by path ID on continuation pages, so its
/// per-page path-index work stays flat instead of sorting every sibling.
#[test]
fn crowded_add_path_prefix_pages_bound_path_index_visits() {
    const PAGE_SIZE: usize = 100;
    fn walk(path_count: u32) -> Vec<usize> {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(source);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let mut inbound = AdjRibIn::new(peer);
        for path_id in 0..path_count {
            let mut route = make_route(prefix, source);
            route.path_id = path_id;
            inbound.insert(route);
        }
        inbound.last_unicast_write = manager.route_page_table_version;
        manager.ribs.insert(peer, inbound);
        let scope = RouteQueryScope::Received { peer: Some(peer) };
        let filter = ordered_route_query_filter(None, Some(u64::from(path_count)));
        let mut after = None;
        let mut version = None;
        let mut seen = Vec::new();
        let mut visits = Vec::new();
        let mut pages = 0usize;
        loop {
            let _ = AdjRibIn::take_path_visits();
            let (reply, mut response) = oneshot::channel();
            manager.handle_query_routes_page_versioned(
                scope,
                Some(&filter),
                after,
                version,
                PAGE_SIZE,
                reply,
            );
            let page = response.try_recv().unwrap().unwrap();
            visits.push(AdjRibIn::take_path_visits());
            assert_eq!(page.total, u64::from(path_count));
            let expected_rows = PAGE_SIZE.min(usize::try_from(path_count).unwrap() - seen.len());
            assert_eq!(page.routes.len(), expected_rows, "page {pages}");
            seen.extend(page.routes.iter().map(|route| route.path_id));
            pages += 1;
            after = page.routes.last().map(route_query_key);
            version = Some(page.version);
            if !page.has_more {
                break;
            }
        }
        assert_eq!(
            pages,
            usize::try_from(path_count).unwrap().div_ceil(PAGE_SIZE)
        );
        assert_eq!(seen, (0..path_count).collect::<Vec<_>>());
        visits
    }

    let small = walk(512);
    let large = walk(4096);
    for (label, visits) in [("512", &small), ("4096", &large)] {
        assert!(
            visits.iter().all(|&visited| visited <= PAGE_SIZE + 1),
            "{label} paths: per-page path index visits {visits:?}"
        );
    }
    assert_eq!(
        large.iter().max(),
        small.iter().max(),
        "per-page path index visits must not grow with sibling count"
    );
}

/// Explicit exact-prefix filtering of a received Add-Path listing keeps the
/// same path-ID seek and known total on continuation pages.
#[test]
fn crowded_add_path_prefix_filter_pages_bound_path_index_visits() {
    const PAGE_SIZE: usize = 100;
    const PATH_COUNT: u32 = 4096;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let peer = peer_v4(source);
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix = Prefix::V4(v4_prefix);
    let mut inbound = AdjRibIn::new(peer);
    for path_id in 0..PATH_COUNT {
        let mut route = make_route(v4_prefix, source);
        route.path_id = path_id;
        inbound.insert(route);
    }
    inbound.last_unicast_write = manager.route_page_table_version;
    manager.ribs.insert(peer, inbound);
    let scope = RouteQueryScope::Received { peer: Some(peer) };
    let mut after = None;
    let mut version = None;
    let mut seen = Vec::new();
    let mut pages = 0usize;
    loop {
        let _ = AdjRibIn::take_path_visits();
        let known_total = (pages > 0).then_some(u64::from(PATH_COUNT));
        let filter = crate::update::prefix_route_query_filter_with_total(
            prefix,
            move |route| route.prefix == prefix,
            known_total,
            true,
        );
        let (reply, mut response) = oneshot::channel();
        manager.handle_query_routes_page_versioned(
            scope,
            Some(&filter),
            after,
            version,
            PAGE_SIZE,
            reply,
        );
        let page = response.try_recv().unwrap().unwrap();
        let visits = AdjRibIn::take_path_visits();
        assert!(
            visits <= PAGE_SIZE + 1,
            "page {pages}: prefix-filtered path index visits {visits}"
        );
        assert_eq!(page.total, u64::from(PATH_COUNT));
        let expected_rows = PAGE_SIZE.min(usize::try_from(PATH_COUNT).unwrap() - seen.len());
        assert_eq!(page.routes.len(), expected_rows, "page {pages}");
        seen.extend(page.routes.iter().map(|route| route.path_id));
        pages += 1;
        after = page.routes.last().map(route_query_key);
        version = Some(page.version);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(
        pages,
        usize::try_from(PATH_COUNT).unwrap().div_ceil(PAGE_SIZE)
    );
    assert_eq!(seen, (0..PATH_COUNT).collect::<Vec<_>>());
}

#[test]
fn canceled_known_total_prefix_continuation_stops_scanning() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let source = Ipv4Addr::new(192, 0, 2, 1);
    for addr in [source, Ipv4Addr::new(192, 0, 2, 2)] {
        let peer = peer_v4(addr);
        let mut inbound = AdjRibIn::new(peer);
        for path_id in 0..4096 {
            let mut route = make_route(prefix, addr);
            route.path_id = path_id;
            inbound.insert(route);
        }
        inbound.last_unicast_write = manager.route_page_table_version;
        manager.ribs.insert(peer, inbound);
    }

    for peer in [Some(peer_v4(source)), None] {
        let scope = RouteQueryScope::Received { peer };
        let (reply, mut response) = oneshot::channel();
        let matches = |route: &crate::route::Route| matches!(route.path_id, 0 | 4095);
        let filter = crate::update::prefix_route_query_filter_with_total(
            Prefix::V4(prefix),
            matches,
            None,
            false,
        );
        manager.handle_query_routes_page_versioned(scope, Some(&filter), None, None, 1, reply);
        let first = response.try_recv().unwrap().unwrap();
        assert!(first.has_more);

        // Close during the scan, before the next matching path.
        let (reply, receiver) = oneshot::channel();
        let receiver = std::sync::Mutex::new(Some(receiver));
        let filter = crate::update::prefix_route_query_filter_with_total(
            Prefix::V4(prefix),
            move |route| {
                drop(receiver.lock().unwrap().take());
                matches(route)
            },
            Some(first.total),
            false,
        );
        let _ = AdjRibIn::take_path_visits();
        manager.handle_query_routes_page_versioned(
            scope,
            Some(&filter),
            Some(route_query_key(&first.routes[0])),
            Some(first.version),
            1,
            reply,
        );
        let visits = AdjRibIn::take_path_visits();
        assert!((1..=1024).contains(&visits), "{scope:?}: {visits} visits");
    }
}

/// A row withdrawn mid-walk ahead of a live cursor stops appearing, and every
/// row present for the whole walk still appears once, in every scope.
#[test]
fn live_route_walks_drop_a_row_removed_mid_walk() {
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let prefix = |third: u8| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, third, 0), 24));
    for scope in [
        RouteQueryScope::Received { peer: None },
        RouteQueryScope::Best,
        RouteQueryScope::Advertised { peer: target },
    ] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let _target_rx = peer_up_direct(&mut manager, target);
        let routes = (0..4)
            .map(|i| {
                make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 1, i * 2, 0), 24),
                    source.to_string().parse().unwrap(),
                )
            })
            .collect();
        receive_direct(&mut manager, source, routes, vec![]);

        let first = live_page(&mut manager, scope, None, None).unwrap();
        assert_eq!(first.routes[0].prefix, prefix(0), "{scope:?}");
        // Withdraw a row the cursor has not reached yet.
        receive_direct(&mut manager, source, vec![], vec![(prefix(4), 0)]);
        let mut seen: Vec<Prefix> = first.routes.iter().map(|route| route.prefix).collect();
        let mut after = first.routes.last().map(route_query_key);
        let mut version = Some(first.version);
        loop {
            let page = live_page(&mut manager, scope, after, version)
                .unwrap_or_else(|error| panic!("{scope:?}: {error:?}"));
            seen.extend(page.routes.iter().map(|route| route.prefix));
            if !page.has_more {
                break;
            }
            after = page.routes.last().map(route_query_key);
            version = Some(page.version);
        }
        assert_eq!(seen, [prefix(0), prefix(2), prefix(6)], "{scope:?}");
    }
}
