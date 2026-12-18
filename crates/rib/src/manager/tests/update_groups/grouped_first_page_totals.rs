//! Grouped family first-page totals equal the exact member-scoped scan for
//! every advertised-count member case.

use super::*;
use crate::manager::tests::paged_query::differential_page;
use crate::update::{RouteQueryFilter, ordered_route_query_filter, route_query_key};

fn v4_route(octet: u8, source: Ipv4Addr, local_pref: u32) -> Route {
    make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32),
        source,
        local_pref,
    )
}

fn v6_route(segment: u16, source: Ipv4Addr, local_pref: u32) -> Route {
    let mut route = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 1), 32),
        source,
        local_pref,
    );
    route.prefix = Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, segment, 0, 0, 0, 1),
        128,
    ));
    route
}

fn announce_routes(manager: &mut RibManager, source: PeerId, announced: Vec<Route>) {
    register_test_peer(manager, source, 0);
    let session_id = manager.current_session_id(source).unwrap_or(0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

fn grouped_pair(
    peer_asn: u32,
    is_ebgp: bool,
    per_client_best: bool,
    local_role: Option<rustbgpd_wire::BgpRole>,
    rs_control_asn: Option<u32>,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peers = [
        peer_v4(Ipv4Addr::new(10, 88, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 88, 0, 2)),
    ];
    let mut receivers = Vec::new();
    for peer in peers {
        if let Some(role) = local_role {
            manager.handle_update(RibUpdate::SetPeerExportContext {
                peer,
                session_id: 0,
                local_role: Some(role),
            });
        }
        if let Some(rs_control_asn) = rs_control_asn {
            manager.handle_update(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 0,
                rs_control_asn: Some(rs_control_asn),
            });
        }
        let (outbound_tx, mut outbound_rx) = mpsc::channel(64);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best,
            interpret_rfc1997: true,
            session_id: 0,
            peer,
            peer_asn,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
            is_ebgp,
            route_reflector_client: !is_ebgp,
            orr_vantage: None,
            add_path_send_families: vec![],
            add_path_send_max: 0,
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        while outbound_rx.try_recv().is_ok() {}
        receivers.push(outbound_rx);
    }
    assert!(
        peers
            .iter()
            .all(|peer| manager.grouped_member_of(*peer).is_some())
    );
    (manager, peers.to_vec(), receivers)
}

fn assert_grouped_first_pages(
    manager: &mut RibManager,
    peer: PeerId,
    expected: [u64; 2],
    label: &str,
) {
    let scope = RouteQueryScope::Advertised { peer };
    for (family, expected_total) in [(Afi::Ipv4, expected[0]), (Afi::Ipv6, expected[1])] {
        let typed = ordered_route_query_filter(Some(family), None);
        let (typed_page, _) = differential_page(manager, scope, &typed, None, None);
        let typed_page = typed_page.unwrap_or_else(|error| panic!("{label} {family:?}: {error:?}"));
        let scan: RouteQueryFilter = Box::new(move |route: &Route| {
            matches!(
                (route.prefix, family),
                (Prefix::V4(_), Afi::Ipv4) | (Prefix::V6(_), Afi::Ipv6)
            )
        });
        let (scan_page, _) = differential_page(manager, scope, &scan, None, None);
        let scan_page = scan_page.unwrap_or_else(|error| panic!("{label} {family:?}: {error:?}"));
        assert_eq!(
            typed_page.total, expected_total,
            "{label} {family:?}: typed first-page total"
        );
        assert_eq!(
            scan_page.total, expected_total,
            "{label} {family:?}: exact scan total"
        );
        assert_eq!(
            typed_page.has_more, scan_page.has_more,
            "{label} {family:?}: first-page has_more"
        );
        assert_eq!(
            typed_page
                .routes
                .iter()
                .map(route_query_key)
                .collect::<Vec<_>>(),
            scan_page
                .routes
                .iter()
                .map(route_query_key)
                .collect::<Vec<_>>(),
            "{label} {family:?}: first-page rows"
        );
    }
}

#[test]
fn grouped_first_page_totals_match_scan_for_rs_control_members() {
    const RS_ASN: u32 = 64_512;
    let (mut manager, peers, _receivers) = grouped_pair(65_001, false, false, None, Some(RS_ASN));
    let source = Ipv4Addr::new(192, 0, 2, 210);
    let mut routes: Vec<_> = (1..=4).map(|octet| v4_route(octet, source, 100)).collect();
    routes.extend((1..=4).map(|segment| v6_route(segment, source, 100)));
    let mut suppressed_v4 = v4_route(100, source, 100);
    AttrSet::edit(&mut suppressed_v4.attributes, |attributes| {
        attributes.push(PathAttribute::Communities(vec![65_001]));
    });
    let mut suppressed_v6 = v6_route(100, source, 100);
    AttrSet::edit(&mut suppressed_v6.attributes, |attributes| {
        attributes.push(PathAttribute::Communities(vec![65_001]));
    });
    routes.extend([suppressed_v4, suppressed_v6]);
    announce_routes(&mut manager, peer_v4(source), routes);
    let gid = manager.grouped_member_of(peers[0]).unwrap();
    assert!(
        manager.group_ribs[&gid].has_rs_members(),
        "fixture must have rs-control members"
    );
    for peer in &peers {
        assert_grouped_first_pages(&mut manager, *peer, [4, 4], "rs-control");
    }
}

#[test]
fn grouped_first_page_totals_match_scan_for_per_client_best_lane_substitution() {
    let (mut manager, peers, _receivers) = grouped_pair(65_100, true, true, None, None);
    let (first, second) = (Ipv4Addr::new(10, 88, 0, 1), Ipv4Addr::new(10, 88, 0, 2));
    announce_routes(&mut manager, peer_v4(first), vec![v4_route(50, first, 200)]);
    announce_routes(
        &mut manager,
        peer_v4(second),
        vec![v4_route(50, second, 100)],
    );
    let source = Ipv4Addr::new(192, 0, 2, 211);
    let mut routes: Vec<_> = (1..=4).map(|octet| v4_route(octet, source, 100)).collect();
    routes.extend((1..=4).map(|segment| v6_route(segment, source, 100)));
    announce_routes(&mut manager, peer_v4(source), routes);
    let gid = manager.grouped_member_of(peers[0]).unwrap();
    assert!(manager.group_ribs[&gid].per_client_best);
    assert!(
        !manager.group_ribs[&gid].lane_counts.is_empty(),
        "fixture must substitute a per-client-best lane entry"
    );
    for peer in &peers {
        assert_grouped_first_pages(&mut manager, *peer, [5, 4], "per-client-best lane");
    }
}

#[test]
fn grouped_first_page_totals_match_scan_for_otc_backstop() {
    let (mut manager, peers, _receivers) = grouped_pair(
        65_000,
        false,
        false,
        Some(rustbgpd_wire::BgpRole::Customer),
        None,
    );
    let source = Ipv4Addr::new(192, 0, 2, 212);
    let mut routes: Vec<_> = (1..=4).map(|octet| v4_route(octet, source, 100)).collect();
    routes.extend((1..=4).map(|segment| v6_route(segment, source, 100)));
    let mut blocked_v4 = v4_route(100, source, 100);
    let mut blocked_v6 = v6_route(100, source, 100);
    for route in [&mut blocked_v4, &mut blocked_v6] {
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::OnlyToCustomer(64_512));
        });
    }
    routes.extend([blocked_v4, blocked_v6]);
    announce_routes(&mut manager, peer_v4(source), routes);
    for peer in &peers {
        assert_grouped_first_pages(&mut manager, *peer, [4, 4], "RFC 9234 OTC backstop");
    }
}

#[test]
fn grouped_first_page_totals_match_scan_for_outbound_prefix_limits() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let (mut manager, peers, _receivers) = grouped_pair(65_000, false, false, None, None);
    prepare(
        &mut manager,
        1,
        limit_config(&[(peers[0], Some(2), Some(2))], &[]),
    )
    .unwrap();
    apply(&mut manager, 1, true).unwrap();
    let source = Ipv4Addr::new(192, 0, 2, 213);
    let mut routes: Vec<_> = (1..=4).map(|octet| v4_route(octet, source, 100)).collect();
    routes.extend((1..=4).map(|segment| v6_route(segment, source, 100)));
    announce_routes(&mut manager, peer_v4(source), routes);
    assert_eq!(
        manager.grouped_advertised_unicast_lens(peers[0]),
        Some([2, 2]),
        "limited member admitted inventory"
    );
    assert_grouped_first_pages(&mut manager, peers[0], [2, 2], "limited member");
    assert_grouped_first_pages(&mut manager, peers[1], [4, 4], "unlimited sibling");
}

#[test]
fn grouped_first_page_totals_match_scan_for_initial_join() {
    let (mut manager, peers, _receivers) = grouped_pair(65_000, false, false, None, None);
    let source = Ipv4Addr::new(192, 0, 2, 214);
    let v4_prefixes: Vec<_> = (1..=4)
        .map(|octet| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32)))
        .collect();
    let v6_prefixes: Vec<_> = (1..=4)
        .map(|segment| {
            Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, segment, 0, 0, 0, 1),
                128,
            ))
        })
        .collect();
    let mut routes: Vec<_> = (1..=4).map(|octet| v4_route(octet, source, 100)).collect();
    routes.extend((1..=4).map(|segment| v6_route(segment, source, 100)));
    announce_routes(&mut manager, peer_v4(source), routes);

    let peer = peers[0];
    let admitted = [
        v4_prefixes[0],
        v4_prefixes[1],
        v4_prefixes[2],
        v6_prefixes[0],
    ];
    let mut checkpoint = |_: bool| {};
    let ledger = &mut manager.pending_group_admitted;
    ledger
        .begin_capture_with_checkpoint(peer, &mut checkpoint)
        .unwrap();
    for prefix in admitted {
        ledger
            .push_capture_with_checkpoint(
                peer,
                crate::manager::update_groups::admitted_recovery::Key::Unicast(prefix, 0),
                &mut checkpoint,
            )
            .unwrap();
    }
    ledger
        .seal_capture_with_checkpoint(peer, &mut checkpoint)
        .unwrap();
    let session = manager.outbound_session_ids[&peer];
    let record = manager.newest_live_session_mut(peer, session).unwrap();
    record.selection_initial_pending = true;
    record.selection_initial_admitted = [3, 1, 0, 0, 3, 1, 3, 1];
    record.selection_initial_admitted_valid = true;
    assert_eq!(
        manager.initial_group_admitted_counts(peer),
        Some([3, 1, 0, 0, 3, 1, 3, 1])
    );
    assert_grouped_first_pages(&mut manager, peer, [3, 1], "initial join");
    assert_grouped_first_pages(&mut manager, peers[1], [4, 4], "initial join sibling");
}
