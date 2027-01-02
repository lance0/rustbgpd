use super::*;
use crate::test_support::peer_v4;
use crate::update::{PageSource, RibRowsPage, RoutePageError};

fn fixture() -> (RibManager, Ipv4Addr) {
    let (_tx, rx) = mpsc::channel(8);
    (
        RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(192, 0, 2, 254)),
            BgpMetrics::new(),
        ),
        Ipv4Addr::new(192, 0, 2, 1),
    )
}

fn vpn_export_key(route: &crate::route::VpnRibRoute) -> (Prefix, RouteDistinguisher) {
    let prefix = match route.nlri.prefix {
        VpnPrefix::V4 { addr, len } => Prefix::V4(Ipv4Prefix::new(addr, len)),
        VpnPrefix::V6 { addr, len } => Prefix::V6(Ipv6Prefix::new(addr, len)),
    };
    (prefix, route.nlri.route_distinguisher)
}

fn explain_vpn_export(
    manager: &mut RibManager,
    peer: PeerId,
    route: &crate::route::VpnRibRoute,
) -> Result<crate::update::ExplainAdvertisedRoute, crate::update::ExplainAdvertisedRouteError> {
    let (prefix, rd) = vpn_export_key(route);
    let (reply, mut response) = oneshot::channel();
    manager.handle_explain_advertised_route(peer, prefix, Some(rd), false, None, reply);
    response.try_recv().unwrap()
}

fn vpn_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<crate::update::VpnRouteQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> Result<RibRowsPage<crate::route::VpnRibRoute>, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryVpnRoutesPage {
        scope,
        filter: None,
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

#[test]
fn vpn_best_page_resumes_by_key_after_slot_reuse_and_withdrawal() {
    let (mut manager, peer) = fixture();
    let route = |i| make_vpn_rib_route(peer, i, 100, 100);
    for i in [2, 5, 4, 3] {
        manager.loc_rib.insert_vpn(route(i));
    }
    let scope = RouteQueryScope::Best;
    let first = vpn_page(&mut manager, scope, None, None, 1).unwrap();
    let last = &first.routes[0];
    let after = (last.nlri.key(), PageSource::of(last.peer), last.path_id);
    assert_eq!(after.0, route(2).nlri.key());
    assert!(manager.loc_rib.remove_vpn(&after.0));
    manager.loc_rib.insert_vpn(route(6));
    assert!(manager.loc_rib.remove_vpn(&route(4).nlri.key()));
    let next = vpn_page(&mut manager, scope, Some(after), Some(first.version), 10).unwrap();
    assert_eq!(
        next.routes.iter().map(|r| r.nlri.key()).collect::<Vec<_>>(),
        [3, 5, 6].map(|i| route(i).nlri.key())
    );
    assert!(!next.has_more);
}

#[test]
fn vpn_received_page_resumes_after_zero_slot_goes_to_another_nlri() {
    let (mut manager, peer) = fixture();
    let route = |i| make_vpn_rib_route(peer, i, 100, 100);
    let mut sibling = route(2);
    sibling.path_id = 7;
    let source = peer_v4(peer);
    let scope = RouteQueryScope::Received { peer: Some(source) };
    let mut rib = AdjRibIn::new(source);
    rib.insert_vpn(route(2));
    rib.insert_vpn(sibling.clone());
    rib.insert_vpn(route(4));
    manager.ribs.insert(source, rib);
    let first = vpn_page(&mut manager, scope, None, None, 1).unwrap();
    let last = &first.routes[0];
    assert_eq!(last.key(), route(2).key());
    let after = (last.nlri.key(), PageSource::of(last.peer), last.path_id);
    let rib = manager.ribs.get_mut(&source).unwrap();
    assert!(rib.withdraw_vpn(&last.key()));
    rib.insert_vpn(route(3));
    let next = vpn_page(&mut manager, scope, Some(after), Some(first.version), 4).unwrap();
    assert_eq!(
        next.routes
            .iter()
            .map(crate::route::VpnRibRoute::key)
            .collect::<Vec<_>>(),
        [sibling.key(), route(3).key(), route(4).key()]
    );
    assert!(!next.has_more);
}

#[test]
fn vpn_family_pages_bound_order_and_keep_add_path_candidates() {
    let (mut manager, peer) = fixture();
    let mut route = make_vpn_rib_route(peer, 1, 100, 100);
    manager
        .ribs
        .insert(peer_v4(peer), AdjRibIn::new(peer_v4(peer)));
    for path in (0..1005).rev() {
        route.path_id = path;
        manager
            .ribs
            .get_mut(&peer_v4(peer))
            .unwrap()
            .insert_vpn(route.clone());
    }
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    let first = vpn_page(&mut manager, scope, None, None, usize::MAX).unwrap();
    assert_eq!(first.routes.len(), 1000);
    assert_eq!(first.total, 1005);
    assert!(first.has_more);
    assert!(
        first
            .routes
            .windows(2)
            .all(|pair| pair[0].path_id < pair[1].path_id)
    );
    let route = first.routes.last().unwrap();
    let after = (route.nlri.key(), PageSource::of(route.peer), route.path_id);
    let next = vpn_page(&mut manager, scope, Some(after), Some(first.version), 10).unwrap();
    assert_eq!(next.routes.len(), 5);
    assert_eq!(next.total, 1005);
    assert!(!next.has_more);
    assert_eq!(next.routes[0].path_id, 1000);
    assert_eq!(
        vpn_page(&mut manager, RouteQueryScope::Best, None, None, 10)
            .unwrap()
            .total,
        0
    );
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let mut out = AdjRibOut::new(destination);
    out.insert_vpn(first.routes[0].clone());
    manager.adj_ribs_out.insert(destination, out);
    let page = vpn_page(
        &mut manager,
        RouteQueryScope::Advertised { peer: destination },
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.routes[0].peer, peer_v4(peer));
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryVpnRoutesPage {
        scope,
        filter: Some(Box::new(|r| r.path_id >= 1003)),
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    });
    let filtered = rx.try_recv().unwrap().unwrap();
    assert_eq!(filtered.total, 2);
    assert_eq!(filtered.routes.len(), 1);
    assert_eq!(filtered.routes[0].path_id, 1003);
    assert!(filtered.has_more);
}

#[test]
fn vpn_family_pages_advance_version_on_receive_withdraw_and_stale_sweep() {
    let (mut manager, peer) = fixture();
    let mut route = make_vpn_rib_route(peer, 1, 100, 100);
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    manager.handle_vpn_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    let first = vpn_page(&mut manager, scope, None, None, 1).unwrap();
    let after = (route.nlri.key(), PageSource::of(route.peer), route.path_id);
    route.next_hop = "192.0.2.9".parse().unwrap();
    manager.handle_vpn_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    assert_ne!(
        vpn_page(&mut manager, scope, Some(after), Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
    let fresh = vpn_page(&mut manager, scope, None, None, 1).unwrap();
    manager.handle_vpn_routes_received(peer_v4(peer), vec![], vec![route.key()]);
    assert_ne!(
        vpn_page(&mut manager, scope, Some(after), Some(fresh.version), 1)
            .unwrap()
            .version,
        fresh.version
    );
    manager.handle_vpn_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    let fresh = vpn_page(&mut manager, scope, None, None, 1).unwrap();
    manager
        .ribs
        .get_mut(&peer_v4(peer))
        .unwrap()
        .mark_stale_vpn(route.afi_safi());
    manager.sweep_gr_stale(peer_v4(peer));
    assert_ne!(
        vpn_page(&mut manager, scope, Some(after), Some(fresh.version), 1)
            .unwrap()
            .version,
        fresh.version
    );
}

fn labeled_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<crate::update::LabeledRouteQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> Result<RibRowsPage<crate::route::LabeledRibRoute>, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryLabeledRoutesPage {
        scope,
        filter: None,
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

#[test]
fn labeled_family_pages_bound_order_and_keep_add_path_candidates() {
    let (mut manager, peer) = fixture();
    let mut route = make_labeled_rib_route(peer, 1, 100, 100);
    manager
        .ribs
        .insert(peer_v4(peer), AdjRibIn::new(peer_v4(peer)));
    for path in (0..1005).rev() {
        route.path_id = path;
        manager
            .ribs
            .get_mut(&peer_v4(peer))
            .unwrap()
            .insert_labeled(route.clone());
    }
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    let first = labeled_page(&mut manager, scope, None, None, usize::MAX).unwrap();
    assert_eq!(first.routes.len(), 1000);
    assert_eq!(first.total, 1005);
    assert!(first.has_more);
    assert!(
        first
            .routes
            .windows(2)
            .all(|pair| pair[0].path_id < pair[1].path_id)
    );
    let route = first.routes.last().unwrap();
    let after = (route.nlri.prefix, PageSource::of(route.peer), route.path_id);
    let next = labeled_page(&mut manager, scope, Some(after), Some(first.version), 10).unwrap();
    assert_eq!(next.routes.len(), 5);
    assert_eq!(next.total, 1005);
    assert!(!next.has_more);
    assert_eq!(next.routes[0].path_id, 1000);
    assert_eq!(
        labeled_page(&mut manager, RouteQueryScope::Best, None, None, 10)
            .unwrap()
            .total,
        0
    );
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let mut out = AdjRibOut::new(destination);
    out.insert_labeled(first.routes[0].clone());
    manager.adj_ribs_out.insert(destination, out);
    let page = labeled_page(
        &mut manager,
        RouteQueryScope::Advertised { peer: destination },
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.routes[0].peer, peer_v4(peer));
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryLabeledRoutesPage {
        scope,
        filter: Some(Box::new(|r| r.path_id >= 1003)),
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    });
    let filtered = rx.try_recv().unwrap().unwrap();
    assert_eq!(filtered.total, 2);
    assert_eq!(filtered.routes.len(), 1);
    assert_eq!(filtered.routes[0].path_id, 1003);
    assert!(filtered.has_more);
}

#[test]
fn labeled_family_pages_advance_version_on_receive_withdraw_and_stale_sweep() {
    let (mut manager, peer) = fixture();
    let mut route = make_labeled_rib_route(peer, 1, 100, 100);
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    manager.handle_labeled_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    let first = labeled_page(&mut manager, scope, None, None, 1).unwrap();
    let after = (route.nlri.prefix, PageSource::of(route.peer), route.path_id);
    route.next_hop = "192.0.2.9".parse().unwrap();
    manager.handle_labeled_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    assert_ne!(
        labeled_page(&mut manager, scope, Some(after), Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
    let fresh = labeled_page(&mut manager, scope, None, None, 1).unwrap();
    manager.handle_labeled_routes_received(peer_v4(peer), vec![], vec![route.key()]);
    assert_ne!(
        labeled_page(&mut manager, scope, Some(after), Some(fresh.version), 1)
            .unwrap()
            .version,
        fresh.version
    );
    manager.handle_labeled_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    let fresh = labeled_page(&mut manager, scope, None, None, 1).unwrap();
    manager
        .ribs
        .get_mut(&peer_v4(peer))
        .unwrap()
        .mark_stale_labeled(route.afi_safi());
    manager.sweep_gr_stale(peer_v4(peer));
    assert_ne!(
        labeled_page(&mut manager, scope, Some(after), Some(fresh.version), 1)
            .unwrap()
            .version,
        fresh.version
    );
}

fn rtc_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<crate::update::RtcRouteQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> Result<RibRowsPage<crate::route::RtcRibRoute>, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryRtcRoutesPage {
        scope,
        filter: None,
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

#[test]
fn rtc_family_pages_bound_order_and_keep_add_path_candidates() {
    let (mut manager, peer) = fixture();
    let mut route = make_rtc_rib_route(peer, 1, 100);
    manager
        .ribs
        .insert(peer_v4(peer), AdjRibIn::new(peer_v4(peer)));
    for path in (0..1005).rev() {
        route.path_id = path;
        manager
            .ribs
            .get_mut(&peer_v4(peer))
            .unwrap()
            .insert_rtc(route.clone());
    }
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    let first = rtc_page(&mut manager, scope, None, None, usize::MAX).unwrap();
    assert_eq!(first.routes.len(), 1000);
    assert_eq!(first.total, 1005);
    assert!(first.has_more);
    assert!(
        first
            .routes
            .windows(2)
            .all(|pair| pair[0].path_id < pair[1].path_id)
    );
    let route = first.routes.last().unwrap();
    let after = (route.nlri, PageSource::of(route.peer), route.path_id);
    let next = rtc_page(&mut manager, scope, Some(after), Some(first.version), 10).unwrap();
    assert_eq!(next.routes.len(), 5);
    assert_eq!(next.total, 1005);
    assert!(!next.has_more);
    assert_eq!(next.routes[0].path_id, 1000);
    assert_eq!(
        rtc_page(&mut manager, RouteQueryScope::Best, None, None, 10)
            .unwrap()
            .total,
        0
    );
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let mut out = AdjRibOut::new(destination);
    out.insert_rtc(first.routes[0].clone());
    manager.adj_ribs_out.insert(destination, out);
    let page = rtc_page(
        &mut manager,
        RouteQueryScope::Advertised { peer: destination },
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.routes[0].peer, peer_v4(peer));
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryRtcRoutesPage {
        scope,
        filter: Some(Box::new(|r| r.path_id >= 1003)),
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    });
    let filtered = rx.try_recv().unwrap().unwrap();
    assert_eq!(filtered.total, 2);
    assert_eq!(filtered.routes.len(), 1);
    assert_eq!(filtered.routes[0].path_id, 1003);
    assert!(filtered.has_more);
}

#[test]
fn rtc_family_pages_advance_version_on_receive_withdraw_and_stale_sweep() {
    let (mut manager, peer) = fixture();
    let mut route = make_rtc_rib_route(peer, 1, 100);
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    manager.handle_rtc_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    let first = rtc_page(&mut manager, scope, None, None, 1).unwrap();
    let after = (route.nlri, PageSource::of(route.peer), route.path_id);
    route.next_hop = "192.0.2.9".parse().unwrap();
    manager.handle_rtc_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    assert_ne!(
        rtc_page(&mut manager, scope, Some(after), Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
    let fresh = rtc_page(&mut manager, scope, None, None, 1).unwrap();
    manager.handle_rtc_routes_received(peer_v4(peer), vec![], vec![route.key()]);
    assert_ne!(
        rtc_page(&mut manager, scope, Some(after), Some(fresh.version), 1)
            .unwrap()
            .version,
        fresh.version
    );
    manager.handle_rtc_routes_received(peer_v4(peer), vec![route.clone()], vec![]);
    let fresh = rtc_page(&mut manager, scope, None, None, 1).unwrap();
    manager
        .ribs
        .get_mut(&peer_v4(peer))
        .unwrap()
        .mark_stale_rtc(route.afi_safi());
    manager.sweep_gr_stale(peer_v4(peer));
    assert_ne!(
        rtc_page(&mut manager, scope, Some(after), Some(fresh.version), 1)
            .unwrap()
            .version,
        fresh.version
    );
}
/// Advertised VPN, advertised RTC and best RTC walks all continue with a
/// page-one version after a table change: the next page succeeds and reports
/// the version it was served at, so a client can tell the walk saw the change.
#[test]
fn advertised_vpn_rtc_and_rtc_best_pages_continue_live_across_table_changes() {
    let destination = PeerId::from_addr("192.0.2.3".parse().unwrap());

    let (mut manager, peer) = fixture();
    let source = peer_v4(peer);
    let _out = register_destination(&mut manager, destination.addr(), vpn_sendable());
    let routes: Vec<_> = (1..=2)
        .map(|octet| make_vpn_rib_route(peer, octet, 100, 100))
        .collect();
    manager.handle_vpn_routes_received(source, routes, vec![]);
    let scope = RouteQueryScope::Advertised { peer: destination };
    let first = vpn_page(&mut manager, scope, None, None, 1).unwrap();
    assert_eq!(first.total, 2);
    let route = &first.routes[0];
    let after = (route.nlri.key(), PageSource::of(route.peer), route.path_id);
    manager.handle_vpn_routes_received(source, vec![make_vpn_rib_route(peer, 3, 100, 100)], vec![]);
    let next = vpn_page(&mut manager, scope, Some(after), Some(first.version), 1)
        .expect("an advertised VPN walk continues across a table change");
    assert_ne!(next.version, first.version);
    assert_eq!(next.total, first.total + 1);
    assert_eq!(next.routes.len(), 1);

    let (mut manager, peer) = fixture();
    let source = peer_v4(peer);
    let _out = register_destination(&mut manager, destination.addr(), rtc_sendable());
    let routes: Vec<_> = [1, 2]
        .into_iter()
        .map(|admin| make_rtc_rib_route(peer, admin, 100))
        .collect();
    manager.handle_rtc_routes_received(source, routes, vec![]);
    let scope = RouteQueryScope::Advertised { peer: destination };
    let first = rtc_page(&mut manager, scope, None, None, 1).unwrap();
    // Registering the RTC destination also originates the local default.
    assert_eq!(first.total, 3);
    assert!(first.routes[0].nlri.is_default());
    let route = &first.routes[0];
    let after = (route.nlri, PageSource::of(route.peer), route.path_id);
    manager.handle_rtc_routes_received(source, vec![make_rtc_rib_route(peer, 3, 100)], vec![]);
    let next = rtc_page(&mut manager, scope, Some(after), Some(first.version), 1)
        .expect("an advertised RTC walk continues across a table change");
    assert_ne!(next.version, first.version);
    assert_eq!(next.total, first.total + 1);
    assert_eq!(next.routes.len(), 1);

    let (mut manager, peer) = fixture();
    let source = peer_v4(peer);
    let routes: Vec<_> = [1, 2]
        .into_iter()
        .map(|admin| make_rtc_rib_route(peer, admin, 100))
        .collect();
    manager.handle_rtc_routes_received(source, routes, vec![]);
    let scope = RouteQueryScope::Best;
    let first = rtc_page(&mut manager, scope, None, None, 1).unwrap();
    assert_eq!(first.total, 2);
    let route = &first.routes[0];
    let after = (route.nlri, PageSource::of(route.peer), route.path_id);
    manager.handle_rtc_routes_received(source, vec![make_rtc_rib_route(peer, 3, 100)], vec![]);
    let next = rtc_page(&mut manager, scope, Some(after), Some(first.version), 1)
        .expect("a best RTC walk continues across a table change");
    assert_ne!(next.version, first.version);
    assert_eq!(next.total, first.total + 1);
    assert_eq!(next.routes.len(), 1);
}

#[test]
fn vpn_grouped_pages_apply_rtc_split_horizon_and_encoder_rejections() {
    let (mut manager, _) = fixture();
    let first = PeerId::from_addr("192.0.2.10".parse().unwrap());
    let second = PeerId::from_addr("192.0.2.11".parse().unwrap());
    let source = Ipv4Addr::new(192, 0, 2, 12);
    let mut receivers = Vec::new();
    for peer in [first, second] {
        let (outbound_tx, outbound_rx) = mpsc::channel(32);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv4, Safi::RtConstrain)],
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        receivers.push(outbound_rx);
    }
    assert!(
        manager.vpn_grouped_member_of(first).is_some(),
        "fixture must exercise group-owned VPN state"
    );
    assert_eq!(
        manager.vpn_grouped_member_of(first),
        manager.vpn_grouped_member_of(second)
    );
    let first_v4 = Ipv4Addr::new(192, 0, 2, 10);
    let second_v4 = Ipv4Addr::new(192, 0, 2, 11);
    let first_membership = make_rtc_rib_route(first_v4, 100, 100);
    let second_membership = make_rtc_rib_route(second_v4, 200, 100);
    manager.handle_rtc_routes_received(first, vec![first_membership.clone()], vec![]);
    manager.handle_rtc_routes_received(second, vec![second_membership], vec![]);
    let accepted = make_vpn_rib_route_with_rts(source, 1, vec![rt(100)]);
    let filtered = make_vpn_rib_route_with_rts(source, 2, vec![rt(200)]);
    let own = make_vpn_rib_route_with_rts(first_v4, 3, vec![rt(100)]);
    manager.handle_vpn_routes_received(
        peer_v4(source),
        vec![accepted.clone(), filtered.clone()],
        vec![],
    );
    manager.handle_vpn_routes_received(first, vec![own], vec![]);
    let scope = RouteQueryScope::Advertised { peer: first };
    let page = vpn_page(&mut manager, scope, None, None, 10).unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.routes[0].nlri.key(), accepted.nlri.key());
    assert_eq!(page.routes[0].peer, peer_v4(source));
    let second_page = vpn_page(
        &mut manager,
        RouteQueryScope::Advertised { peer: second },
        None,
        None,
        10,
    )
    .unwrap();
    assert_eq!(second_page.total, 1);
    assert_eq!(second_page.routes[0].nlri.key(), filtered.nlri.key());
    manager.set_exact_export_rejection(first, ExactExportKey::Vpn(accepted.key()), true);
    assert_eq!(
        vpn_page(&mut manager, scope, None, None, 10).unwrap().total,
        0
    );
    manager.set_exact_export_rejection(first, ExactExportKey::Vpn(accepted.key()), false);
    let before = vpn_page(&mut manager, scope, None, None, 10).unwrap();
    let source = PageSource::of(accepted.peer);
    let after = (accepted.nlri.key(), source, accepted.path_id);
    manager.mark_outbound_dirty(first);
    manager.handle_rtc_routes_received(
        first,
        vec![make_rtc_rib_route(first_v4, 200, 100)],
        vec![first_membership.key()],
    );
    assert_eq!(
        vpn_page(&mut manager, scope, Some(after), Some(before.version), 10).unwrap_err(),
        RoutePageError::ResyncInProgress,
        "a continuation never serves dirty grouped state"
    );
    assert_eq!(
        vpn_page(&mut manager, scope, None, None, 10).unwrap_err(),
        RoutePageError::ResyncInProgress
    );
    for receiver in &mut receivers {
        while receiver.try_recv().is_ok() {}
    }
    manager.resync_dirty_peers_bounded();
    let changed = vpn_page(&mut manager, scope, None, None, 10).unwrap();
    assert_eq!(changed.total, 1);
    assert_eq!(changed.routes[0].nlri.key(), filtered.nlri.key());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one full-channel transcript checks staged announces, owed withdrawals, refusal, and explain agreement"
)]
fn vpn_grouped_page_refuses_unadmitted_announces_and_undelivered_withdraws() {
    use super::exportability::MockExactExportEncoder;
    let (mut manager, source) = fixture();
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (outbound_tx, mut receiver) = mpsc::channel(4);
    let padding = outbound_tx.clone();
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: destination,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while receiver.try_recv().is_ok() {}
    let encoder = MockExactExportEncoder::accepting(1);
    manager
        .peer_export_encoders
        .insert(destination, encoder.clone());
    let old = make_vpn_rib_route(source, 1, 100, 100);
    manager.handle_vpn_routes_received(peer_v4(source), vec![old.clone()], vec![]);
    let accepted = receiver.try_recv().unwrap();
    assert_eq!(accepted.vpn_announce.len(), 1);
    assert_eq!(accepted.vpn_announce[0].nlri.key(), old.nlri.key());
    while receiver.try_recv().is_ok() {}
    let scope = RouteQueryScope::Advertised { peer: destination };
    let first = vpn_page(&mut manager, scope, None, None, 1).unwrap();
    assert_eq!(first.total, 1);
    let mut unexportable = make_vpn_rib_route(source, 2, 200, 100);
    unexportable.nlri.labels = vec![
        MplsLabelEntry::try_new(200, 0, false).unwrap(),
        MplsLabelEntry::try_new(201, 0, true).unwrap(),
    ];
    encoder.set_profile(2, [ExactExportKey::Vpn(unexportable.key())]);
    let probes_before = encoder.probed();
    for _ in 0..4 {
        padding.try_send(OutboundRouteUpdate::default()).unwrap();
    }
    manager.handle_vpn_routes_received(
        peer_v4(source),
        vec![unexportable.clone()],
        vec![old.key()],
    );
    let gid = manager.vpn_grouped_member_of(destination).unwrap();
    assert!(
        manager.group_ribs[&gid]
            .table
            .get_vpn(&unexportable.key())
            .is_some()
    );
    assert!(manager.group_ribs[&gid].table.get_vpn(&old.key()).is_none());
    assert_eq!(
        encoder.probed(),
        probes_before,
        "a full channel stops before the exact-export probe"
    );
    assert!(
        !manager
            .peer_unexportable
            .get(&destination)
            .is_some_and(|keys| keys.contains(&ExactExportKey::Vpn(unexportable.key())))
    );
    assert_eq!(
        vpn_page(&mut manager, scope, None, None, 1).unwrap_err(),
        RoutePageError::ResyncInProgress
    );
    assert!(
        matches!(
            explain_vpn_export(&mut manager, destination, &unexportable),
            Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_))
        ),
        "explain must refuse a dirty grouped VPN member like the listing"
    );
    let old_cursor = Some((old.nlri.key(), PageSource::of(old.peer), old.path_id));
    assert_eq!(
        vpn_page(&mut manager, scope, old_cursor, Some(first.version), 1).unwrap_err(),
        RoutePageError::ResyncInProgress,
        "a continuation never serves unadmitted grouped state"
    );
    while receiver.try_recv().is_ok() {}
    manager.resync_dirty_peers_bounded();
    assert!(
        manager.peer_unexportable[&destination].contains(&ExactExportKey::Vpn(unexportable.key()))
    );
    let settled = vpn_page(&mut manager, scope, None, None, 10).unwrap();
    assert_eq!(settled.total, 0);
    assert_eq!(settled.routes.len(), 0);
    let mut delivered_withdrawals = Vec::new();
    while let Ok(update) = receiver.try_recv() {
        delivered_withdrawals.extend(update.vpn_withdraw);
    }
    assert!(
        delivered_withdrawals
            .iter()
            .any(|key| key.nlri_key == old.nlri.key()),
        "the admitted old route is withdrawn during recovery"
    );
}

#[test]
fn vpn_grouped_explain_refuses_pending_extra_withdrawals_after_leaving_group() {
    let (mut manager, source) = fixture();
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (outbound_tx, mut receiver) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: destination,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: outbound_tx.clone(),
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while receiver.try_recv().is_ok() {}
    let owed = make_vpn_rib_route(source, 1, 100, 100);
    manager.handle_vpn_routes_received(peer_v4(source), vec![owed.clone()], vec![]);
    while receiver.try_recv().is_ok() {}
    let permits = outbound_tx
        .try_reserve_many(outbound_tx.max_capacity())
        .unwrap();
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.handle_vpn_routes_received(peer_v4(source), vec![], vec![owed.key()]);
    let gid = manager.vpn_grouped_member_of(destination).unwrap();
    let owed_key = owed.key();
    assert!(
        manager.group_ribs[&gid]
            .vpn_tombstones
            .contains(&owed_key.nlri_key)
    );
    manager
        .replace_peer_export_policy_synchronously(
            destination,
            Some(super::update_groups::peer_context_chain()),
        )
        .unwrap();
    assert!(manager.vpn_grouped_member_of(destination).is_none());
    assert!(
        manager.pending_extra_withdraws[&destination]
            .vpn
            .contains(&owed_key.nlri_key)
    );
    assert!(matches!(
        explain_vpn_export(&mut manager, destination, &owed),
        Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_))
    ));
    drop(permits);
}

#[test]
fn vpn_grouped_page_rejects_closed_receiver_until_fresh_session() {
    let (mut manager, source) = fixture();
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let register = |manager: &mut RibManager, session_id| {
        let (outbound_tx, receiver) = mpsc::channel(16);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer: destination,
            session_id,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        receiver
    };
    let mut receiver = register(&mut manager, 0);
    while receiver.try_recv().is_ok() {}
    let old = make_vpn_rib_route(source, 1, 100, 100);
    manager.handle_vpn_routes_received(peer_v4(source), vec![old.clone()], vec![]);
    assert_eq!(
        receiver.try_recv().unwrap().vpn_announce[0].key(),
        old.key()
    );
    let scope = RouteQueryScope::Advertised { peer: destination };
    assert_eq!(
        vpn_page(&mut manager, scope, None, None, 10).unwrap().total,
        1
    );

    drop(receiver);
    let new = make_vpn_rib_route(source, 2, 200, 100);
    manager.handle_vpn_routes_received(peer_v4(source), vec![new.clone()], vec![old.key()]);
    let gid = manager.vpn_grouped_member_of(destination).unwrap();
    assert!(manager.group_ribs[&gid].table.get_vpn(&new.key()).is_some());
    assert!(manager.group_ribs[&gid].table.get_vpn(&old.key()).is_none());
    assert!(manager.outbound_channel_gone(destination));
    assert!(!manager.dirty_peers.contains(&destination));
    assert!(
        !manager.group_ribs[&gid]
            .dirty_members
            .contains(&destination)
    );
    assert_eq!(
        vpn_page(&mut manager, scope, None, None, 10).unwrap_err(),
        RoutePageError::ResyncInProgress,
        "closed delivery must not expose the staged announcement or hide the owed withdrawal"
    );
    for route in [&new, &old] {
        assert!(
            matches!(
                explain_vpn_export(&mut manager, destination, route),
                Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_))
            ),
            "explain must refuse a closed grouped VPN member"
        );
    }

    manager.handle_update(RibUpdate::PeerDown {
        peer: destination,
        session_id: 0,
    });
    assert!(manager.vpn_grouped_member_of(destination).is_none());
    assert!(!manager.outbound_peers.contains_key(&destination));
    assert!(
        vpn_page(&mut manager, scope, None, None, 10)
            .unwrap()
            .routes
            .is_empty()
    );
    let mut fresh = register(&mut manager, 1);
    let mut admitted = Vec::new();
    while let Ok(update) = fresh.try_recv() {
        admitted.extend(
            update
                .vpn_announce
                .iter()
                .map(crate::route::VpnRibRoute::key),
        );
    }
    assert_eq!(admitted, vec![new.key()]);
    let page = vpn_page(&mut manager, scope, None, None, 10).unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.routes[0].key(), new.key());
}

fn bgpls_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<crate::update::BgpLsRouteQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> Result<RibRowsPage<BgpLsRibRoute>, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBgpLsRoutesPage {
        scope,
        filter: None,
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

pub(super) fn bgpls_query_key(route: &BgpLsRibRoute) -> crate::update::BgpLsRouteQueryKey {
    (
        route.family,
        route.nlri.nlri_type.as_u16(),
        route.nlri.route_distinguisher,
        route.nlri.payload.clone(),
        PageSource::of(route.peer),
        route.path_id,
    )
}

/// A continuation walk over the selected BGP-LS table returns every row
/// exactly once in identity order, across both SAFIs and the clamp.
#[test]
fn bgpls_family_pages_walk_every_route_once_in_identity_order() {
    let (mut manager, peer) = fixture();
    let other = Ipv4Addr::new(192, 0, 2, 2);
    for suffix in (0..25).rev() {
        let advertiser = if suffix % 2 == 0 { peer } else { other };
        manager.handle_bgpls_routes_received(
            peer_v4(advertiser),
            vec![make_bgpls_route(advertiser, suffix, 100)],
            vec![],
        );
    }
    let mut vpn = make_bgpls_route(peer, 0, 100);
    vpn.family = BgpLsFamily::LinkStateVpn;
    vpn.nlri.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
    manager.handle_bgpls_routes_received(peer_v4(peer), vec![vpn], vec![]);

    let all = bgpls_page(&mut manager, RouteQueryScope::Best, None, None, usize::MAX).unwrap();
    assert_eq!(all.routes.len(), 26);
    assert!(!all.has_more);
    let expected: Vec<_> = all.routes.iter().map(bgpls_query_key).collect();
    assert!(expected.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(all.routes[25].family, BgpLsFamily::LinkStateVpn);

    let mut walked = Vec::new();
    let mut after = None;
    let mut version = None;
    loop {
        let page = bgpls_page(&mut manager, RouteQueryScope::Best, after, version, 4).unwrap();
        assert_eq!(page.total, 26);
        assert!(page.routes.len() <= 4);
        walked.extend(page.routes.iter().map(bgpls_query_key));
        if !page.has_more {
            break;
        }
        after = walked.last().cloned();
        version = Some(page.version);
    }
    assert_eq!(walked, expected);

    let received = bgpls_page(
        &mut manager,
        RouteQueryScope::Received {
            peer: Some(peer_v4(other)),
        },
        None,
        None,
        100,
    )
    .unwrap();
    assert_eq!(received.total, 12);
    assert!(received.routes.iter().all(|r| r.peer == peer_v4(other)));
}

/// Receive, withdraw and advertised commits each advance the version an open
/// BGP-LS walk reports, without ending the walk.
#[test]
fn bgpls_family_pages_advance_version_on_receive_withdraw_and_export() {
    let (mut manager, peer) = fixture();
    let destination = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: destination,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: bgpls_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    let routes: Vec<_> = (1..=2).map(|s| make_bgpls_route(peer, s, 100)).collect();
    manager.handle_bgpls_routes_received(peer_v4(peer), routes.clone(), vec![]);
    while out_rx.try_recv().is_ok() {}

    let best = RouteQueryScope::Best;
    let first = bgpls_page(&mut manager, best, None, None, 1).unwrap();
    assert!(first.has_more);
    let after = Some(bgpls_query_key(&first.routes[0]));
    manager.handle_bgpls_routes_received(
        peer_v4(peer),
        vec![make_bgpls_route(peer, 3, 100)],
        vec![],
    );
    assert_ne!(
        bgpls_page(&mut manager, best, after.clone(), Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
    let fresh = bgpls_page(&mut manager, best, None, None, 1).unwrap();
    manager.handle_bgpls_routes_received(peer_v4(peer), vec![], vec![routes[1].key()]);
    assert_ne!(
        bgpls_page(&mut manager, best, after, Some(fresh.version), 1)
            .unwrap()
            .version,
        fresh.version
    );

    let advertised = RouteQueryScope::Advertised { peer: destination };
    let first = bgpls_page(&mut manager, advertised, None, None, 1).unwrap();
    assert_eq!(first.total, 2, "routes 1 and 3 remain exported");
    let after = Some(bgpls_query_key(&first.routes[0]));
    manager.handle_bgpls_routes_received(
        peer_v4(peer),
        vec![make_bgpls_route(peer, 4, 100)],
        vec![],
    );
    assert_ne!(
        bgpls_page(&mut manager, advertised, after, Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
}

type OrrPage<T> = Result<RibRowsPage<T>, RoutePageError>;

fn orr_node_page(
    manager: &mut RibManager,
    after: Option<crate::update::OrrNodeQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> OrrPage<crate::orr::OrrNodeSnapshot> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryOrrTopologyNodesPage {
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

fn orr_link_page(
    manager: &mut RibManager,
    after: Option<crate::update::OrrLinkQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> OrrPage<crate::orr::OrrLinkSnapshot> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryOrrTopologyLinksPage {
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

/// Node and link walks visit every topology element once in identity
/// order. Two parallel links with identical endpoints, cost and (empty)
/// addresses differ only by their Link NLRI and must both appear.
#[test]
fn orr_topology_pages_walk_every_element_once_and_advance_version_on_change() {
    use crate::orr::fixtures::{X, Y, link_route, square_topology};
    let (mut manager, peer) = fixture();
    let link_id = |id: u8| {
        rustbgpd_wire::BgpLsTlv::new(258, bytes::Bytes::from(vec![0, 0, 0, id, 0, 0, 0, id]))
    };
    let mut routes = square_topology(peer);
    routes.push(link_route(peer, X, Y, Some(5), &[link_id(1)]));
    routes.push(link_route(peer, X, Y, Some(5), &[link_id(2)]));
    manager.handle_bgpls_routes_received(peer_v4(peer), routes, vec![]);
    let topology =
        crate::orr::OrrTopology::build(manager.ribs.values().flat_map(AdjRibIn::iter_bgpls));
    assert_eq!(topology.links().len(), 6);

    let all = orr_node_page(&mut manager, None, None, usize::MAX).unwrap();
    assert_eq!(all.routes.len(), 4);
    assert!(!all.has_more);
    assert_eq!(all.routes.iter().map(|n| n.link_count).sum::<u32>(), 6);
    let mut expected_nodes: Vec<_> = topology
        .node_keys()
        .iter()
        .map(|key| key.as_bytes().to_vec())
        .collect();
    expected_nodes.sort();
    let mut walked = Vec::new();
    let (mut after, mut version) = (None, None);
    loop {
        let page = orr_node_page(&mut manager, after, version, 3).unwrap();
        assert_eq!(page.total, 4);
        walked.extend(page.routes.iter().map(|node| node.key_hex.clone()));
        if !page.has_more {
            break;
        }
        after = Some(expected_nodes[walked.len() - 1].clone());
        version = Some(page.version);
    }
    let mut keys: Vec<_> = topology.node_keys().iter().collect();
    keys.sort_by_key(|key| key.as_bytes());
    let expected_hex: Vec<_> = topology
        .render_nodes(keys)
        .into_iter()
        .map(|node| node.key_hex)
        .collect();
    assert_eq!(walked, expected_hex);

    let link_key = |link: &crate::orr::OrrLink| {
        (
            topology.node_key(link.local).unwrap().as_bytes().to_vec(),
            topology.node_key(link.remote).unwrap().as_bytes().to_vec(),
            link.nlri.route_distinguisher,
            link.nlri.payload.clone(),
        )
    };
    let mut sorted: Vec<_> = topology.links().iter().collect();
    sorted.sort_by_key(|link| link_key(link));
    let row = |link: &crate::orr::OrrLinkSnapshot| {
        (
            link.local_key_hex.clone(),
            link.remote_key_hex.clone(),
            link.cost,
            link.addresses.clone(),
        )
    };
    let expected_rows: Vec<_> = topology
        .render_links(sorted.iter().copied())
        .iter()
        .map(row)
        .collect();
    let mut walked = Vec::new();
    let (mut after, mut version) = (None, None);
    loop {
        let page = orr_link_page(&mut manager, after, version, 1).unwrap();
        assert_eq!(page.total, 6);
        walked.extend(page.routes.iter().map(row));
        if !page.has_more {
            break;
        }
        after = Some(link_key(sorted[walked.len() - 1]));
        version = Some(page.version);
    }
    assert_eq!(walked, expected_rows);
    assert_eq!(
        walked.iter().filter(|row| row.2 == 5).count(),
        2,
        "both parallel X->Y links appear"
    );

    let first = orr_node_page(&mut manager, None, None, 1).unwrap();
    manager.handle_bgpls_routes_received(
        peer_v4(peer),
        vec![link_route(peer, Y, X, Some(7), &[])],
        vec![],
    );
    assert_ne!(
        orr_node_page(
            &mut manager,
            Some(expected_nodes[0].clone()),
            Some(first.version),
            1
        )
        .unwrap()
        .version,
        first.version
    );
}

/// A topology walk keeps one source when the vantage set fills or empties:
/// the on-demand build and the vantage cache both exclude BGP-LS families
/// whose selection is still deferred, so the continuation sees the same
/// topology page 1 counted.
#[test]
fn orr_topology_pages_keep_one_source_across_vantage_changes() {
    use crate::orr::fixtures::{link_route, square_topology};
    let (manager, peer) = fixture();
    let waiter = PeerId::from_addr("192.0.2.50".parse().unwrap());
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: std::time::Duration::from_secs(30),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![(Afi::BgpLs, Safi::BgpLsVpn)],
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &[(Afi::BgpLs, Safi::BgpLsVpn)]);
    assert!(manager.selection_deferred((Afi::BgpLs, Safi::BgpLsVpn)));
    let mut routes = square_topology(peer);
    for (local, remote) in [(5, 6), (6, 5)] {
        let mut route = link_route(peer, local, remote, Some(1), &[]);
        route.family = BgpLsFamily::LinkStateVpn;
        route.nlri.route_distinguisher = Some([0, 0, 0, 1, 0, 0, 0, 1]);
        routes.push(route);
    }
    manager.handle_bgpls_routes_received(peer_v4(peer), routes, vec![]);
    let mut keys: Vec<_> = manager
        .build_orr_topology()
        .node_keys()
        .iter()
        .map(|key| key.as_bytes().to_vec())
        .collect();
    keys.sort();

    let vantage = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 3));
    for fill in [true, false] {
        let first = orr_node_page(&mut manager, None, None, 1).unwrap();
        assert_eq!(
            first.total, 4,
            "deferred BGP-LS VPN links are not topology yet"
        );
        assert!(first.has_more);
        if fill {
            manager.peer_orr_vantage.insert(waiter, vantage);
        } else {
            manager.peer_orr_vantage.clear();
        }
        manager.recompute_orr();
        let next = orr_node_page(&mut manager, Some(keys[0].clone()), Some(first.version), 1)
            .expect("a vantage change does not end a topology walk");
        assert_eq!(
            next.total, first.total,
            "a continuation must page the topology page 1 counted"
        );
    }
}

fn register_destination(
    manager: &mut RibManager,
    destination: IpAddr,
    families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: PeerId::from_addr(destination),
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: families,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    out_rx
}

/// Removing a destination's non-empty Adj-RIB-Out advances the version an open
/// BGP-LS advertised walk reports, so a client can tell the walk saw a change.
#[test]
fn bgpls_advertised_pages_advance_version_when_outbound_state_clears() {
    let (mut manager, peer) = fixture();
    let destination = PeerId::from_addr("192.0.2.3".parse().unwrap());
    let _out = register_destination(&mut manager, destination.addr(), bgpls_sendable());
    let routes: Vec<_> = (1..=2).map(|s| make_bgpls_route(peer, s, 100)).collect();
    manager.handle_bgpls_routes_received(peer_v4(peer), routes, vec![]);
    let scope = RouteQueryScope::Advertised { peer: destination };
    let first = bgpls_page(&mut manager, scope, None, None, 1).unwrap();
    assert_eq!(first.total, 2);
    let after = Some(bgpls_query_key(&first.routes[0]));
    manager.clear_outbound_peer_state(destination);
    assert_ne!(
        bgpls_page(&mut manager, scope, after, Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
}

/// The same version covers the sibling families, shown here for labeled
/// unicast, whose advertised rows also live only in the Adj-RIB-Out.
#[test]
fn labeled_advertised_pages_advance_version_when_outbound_state_clears() {
    let (mut manager, peer) = fixture();
    let destination = PeerId::from_addr("192.0.2.3".parse().unwrap());
    let _out = register_destination(&mut manager, destination.addr(), labeled_sendable());
    let routes: Vec<_> = (1..=2)
        .map(|octet| make_labeled_rib_route(peer, octet, 100, 100))
        .collect();
    manager.handle_labeled_routes_received(peer_v4(peer), routes, vec![]);
    let scope = RouteQueryScope::Advertised { peer: destination };
    let first = labeled_page(&mut manager, scope, None, None, 1).unwrap();
    assert_eq!(first.total, 2);
    let route = &first.routes[0];
    let after = Some((route.nlri.prefix, PageSource::of(route.peer), route.path_id));
    manager.clear_outbound_peer_state(destination);
    assert_ne!(
        labeled_page(&mut manager, scope, after, Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
}

/// Without vantages a whole node and link walk builds the topology once;
/// a topology change drops that build, and the next page, a continuation
/// included, rebuilds once for the new version. A vantage cache takes over without keeping a second copy.
#[test]
fn orr_topology_page_walks_build_once_per_version() {
    use crate::orr::fixtures::{X, Y, link_route, square_topology};
    let (mut manager, peer) = fixture();
    let link_id = |id: u8| {
        rustbgpd_wire::BgpLsTlv::new(258, bytes::Bytes::from(vec![0, 0, 0, id, 0, 0, 0, id]))
    };
    let mut routes = square_topology(peer);
    routes.push(link_route(peer, X, Y, Some(5), &[link_id(1)]));
    routes.push(link_route(peer, X, Y, Some(5), &[link_id(2)]));
    manager.handle_bgpls_routes_received(peer_v4(peer), routes, vec![]);

    let mut keys: Vec<_> = manager
        .build_orr_topology()
        .node_keys()
        .iter()
        .map(|key| key.as_bytes().to_vec())
        .collect();
    keys.sort();
    let mut nodes = Vec::new();
    let (mut after, mut version) = (None, None);
    loop {
        let page = orr_node_page(&mut manager, after, version, 1).unwrap();
        nodes.extend(page.routes);
        if !page.has_more {
            break;
        }
        after = Some(keys[nodes.len() - 1].clone());
        version = Some(page.version);
    }
    assert_eq!(nodes.len(), 4);
    let links = orr_link_page(&mut manager, None, None, 1000).unwrap();
    assert_eq!(links.total, 6);
    assert_eq!(
        manager.orr_page_topology_builds, 1,
        "one build serves the walk"
    );

    // Each reported outgoing count matches a brute-force count over the
    // links, including the two parallel X->Y links.
    let topology = manager.build_orr_topology();
    for node in &nodes {
        let brute = topology
            .links()
            .iter()
            .filter(|link| {
                topology
                    .node_key(link.local)
                    .is_some_and(|key| hex_of(key.as_bytes()) == node.key_hex)
            })
            .count();
        assert_eq!(node.link_count as usize, brute, "{}", node.key_hex);
    }
    let mut counts: Vec<_> = nodes.iter().map(|node| node.link_count).collect();
    counts.sort_unstable();
    assert_eq!(counts, [0, 2, 2, 2], "X counts both parallel links");

    let first = orr_node_page(&mut manager, None, None, 1).unwrap();
    manager.handle_bgpls_routes_received(
        peer_v4(peer),
        vec![link_route(peer, Y, X, Some(7), &[])],
        vec![],
    );
    assert!(
        manager.orr_page_topology.is_none(),
        "a change drops the build"
    );
    assert_ne!(
        orr_node_page(&mut manager, Some(keys[0].clone()), Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
    let fresh = orr_link_page(&mut manager, None, None, 1000).unwrap();
    assert_eq!(fresh.total, 7);
    assert_eq!(manager.orr_page_topology_builds, 2);

    manager.peer_orr_vantage.insert(
        PeerId::from_addr("192.0.2.9".parse().unwrap()),
        (PeerId::from_addr("10.0.1.3".parse().unwrap())).addr(),
    );
    manager.recompute_orr();
    assert!(
        manager.orr_page_topology.is_none(),
        "the vantage cache takes over"
    );
    assert_eq!(
        orr_link_page(&mut manager, None, None, 1000).unwrap().total,
        7
    );
    assert_eq!(manager.orr_page_topology_builds, 2);
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The family pages share the cursor's source key: a labeled walk over two
/// same-address neighbors' routes for one prefix and path id, one row per
/// page, returns both rows.
#[test]
fn labeled_pages_walk_same_address_neighbors_once_each() {
    let (mut manager, _) = fixture();
    let scoped = |name: &str| {
        PeerId::allocate(crate::PeerEndpoint::new(
            "fe80::1".parse().unwrap(),
            Some(name),
            None,
        ))
    };
    let (eth0, eth1) = (scoped("eth0"), scoped("eth1"));
    for peer in [eth0, eth1] {
        let mut route = make_labeled_rib_route(Ipv4Addr::new(192, 0, 2, 1), 1, 100, 100);
        route.peer = peer;
        manager.handle_labeled_routes_received(peer, vec![route], vec![]);
    }
    let scope = RouteQueryScope::Received { peer: None };
    let mut seen = Vec::new();
    let mut current = labeled_page(&mut manager, scope, None, None, 1).unwrap();
    loop {
        seen.extend(current.routes.iter().map(|route| route.peer));
        if !current.has_more {
            break;
        }
        let last = current.routes.last().unwrap();
        let after = (last.nlri.prefix, PageSource::of(last.peer), last.path_id);
        current = labeled_page(&mut manager, scope, Some(after), Some(current.version), 1).unwrap();
    }
    seen.sort_unstable();
    let mut expected = vec![eth0, eth1];
    expected.sort_unstable();
    assert_eq!(seen, expected);
    assert!(eth0.release() && eth1.release());
}

fn flowspec_rule(source: PeerId, port: u64) -> crate::route::FlowSpecRoute {
    let mut route = make_flowspec_route(Ipv4Addr::new(192, 0, 2, 1));
    route.peer = source;
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPort(vec![
        rustbgpd_wire::NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: port,
        },
    ])];
    if source == LOCAL_PEER {
        route.origin_type = crate::route::RouteOrigin::Local;
        route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    }
    route
}

fn flowspec_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<crate::update::FlowSpecRouteQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> Result<RibRowsPage<crate::route::FlowSpecRoute>, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryFlowSpecRoutesPage {
        scope,
        filter: None,
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

fn received_flowspec_page(
    manager: &mut RibManager,
    peer: PeerId,
    after: Option<crate::update::FlowSpecRouteQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> Result<RibRowsPage<crate::update::ReceivedFlowSpecRoute>, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryReceivedFlowSpecRoutesPage {
        peer,
        filter: None,
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

fn flowspec_query_key(route: &crate::route::FlowSpecRoute) -> crate::update::FlowSpecRouteQueryKey {
    (
        route.afi as u16,
        route.rd.map(|rd| rd.0),
        route.rule.clone(),
        PageSource::of(route.peer),
        route.path_id,
    )
}

fn receive_flowspec(
    manager: &mut RibManager,
    source: PeerId,
    announced: Vec<crate::route::FlowSpecRoute>,
    withdrawn: Vec<crate::route::FlowSpecKey>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: announced,
        flowspec_withdrawn: withdrawn,
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn inject_flowspec(manager: &mut RibManager, port: u64, lease: Option<&str>) {
    let route = flowspec_rule(LOCAL_PEER, port);
    match lease {
        None => {
            let (reply, mut rx) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectFlowSpec { route, reply });
            rx.try_recv().unwrap().unwrap();
        }
        Some(owner) => {
            let (reply, mut rx) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectLeasedFlowSpec {
                route,
                owner: owner.into(),
                lease_seconds: 60,
                reply,
            });
            rx.try_recv().unwrap().unwrap();
        }
    }
}

/// Register `source` and a destination that receives IPv4 `FlowSpec`.
fn flowspec_page_fixture() -> (
    RibManager,
    PeerId,
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (mut manager, _) = fixture();
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let destination = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    register_test_peer(&mut manager, source, 0);
    let (out_tx, out_rx) = mpsc::channel(256);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: destination,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_flowspec_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    (manager, source, destination, out_rx)
}

/// Walk `scope` in pages of `size` and return every row's identity.
fn walk_flowspec(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    size: usize,
) -> Vec<crate::update::FlowSpecRouteQueryKey> {
    let mut walked = Vec::new();
    let mut version = None;
    loop {
        let page = flowspec_page(manager, scope, walked.last().cloned(), version, size).unwrap();
        assert!(page.routes.len() <= size);
        walked.extend(page.routes.iter().map(flowspec_query_key));
        if !page.has_more {
            return walked;
        }
        version = Some(page.version);
    }
}

/// Selected, received and advertised `FlowSpec` walks return every rule
/// exactly once in identity order: IPv4 before IPv6, global before
/// RD-scoped, then rule, source and path.
#[test]
fn flowspec_pages_walk_every_rule_once_in_identity_order() {
    let (mut manager, source, destination, _out_rx) = flowspec_page_fixture();
    let mut received: Vec<_> = (0..25)
        .rev()
        .map(|port| flowspec_rule(source, port))
        .collect();
    let mut vpn = flowspec_rule(source, 7);
    vpn.rd = Some(rustbgpd_wire::RouteDistinguisher([
        0, 0, 0xfd, 0xe8, 0, 0, 0, 1,
    ]));
    let mut v6 = flowspec_rule(source, 7);
    v6.afi = Afi::Ipv6;
    received.extend([vpn, v6]);
    receive_flowspec(&mut manager, source, received, vec![]);
    for port in 100..103 {
        inject_flowspec(&mut manager, port, None);
    }

    let all = flowspec_page(&mut manager, RouteQueryScope::Best, None, None, usize::MAX).unwrap();
    assert_eq!((all.routes.len(), all.total), (30, 30));
    assert!(!all.has_more);
    let expected: Vec<_> = all.routes.iter().map(flowspec_query_key).collect();
    assert!(expected.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(
        all.routes[28].rd.is_some(),
        "RD-scoped IPv4 after global IPv4"
    );
    assert_eq!(all.routes[29].afi, Afi::Ipv6);
    assert_eq!(
        walk_flowspec(&mut manager, RouteQueryScope::Best, 4),
        expected
    );

    let advertised = RouteQueryScope::Advertised { peer: destination };
    let exported = flowspec_page(&mut manager, advertised, None, None, usize::MAX).unwrap();
    assert_eq!(exported.total, 28, "global IPv4 rules only");
    let exported: Vec<_> = exported.routes.iter().map(flowspec_query_key).collect();
    assert_eq!(walk_flowspec(&mut manager, advertised, 5), exported);

    for (peer, total) in [(source, 27), (LOCAL_PEER, 3)] {
        let all = received_flowspec_page(&mut manager, peer, None, None, usize::MAX).unwrap();
        assert_eq!(all.total, total);
        let expected: Vec<_> = all
            .routes
            .iter()
            .map(|row| flowspec_query_key(&row.route))
            .collect();
        let mut walked = Vec::new();
        let mut version = None;
        loop {
            let page =
                received_flowspec_page(&mut manager, peer, walked.last().cloned(), version, 2)
                    .unwrap();
            walked.extend(page.routes.iter().map(|row| flowspec_query_key(&row.route)));
            if !page.has_more {
                break;
            }
            version = Some(page.version);
        }
        assert_eq!(walked, expected);
        assert!(all.routes.iter().all(|row| row.route.peer == peer));
    }
    let local = received_flowspec_page(&mut manager, LOCAL_PEER, None, None, 1).unwrap();
    assert!(local.routes[0].selected, "the local rule owns its key");
}

/// Closing the receiver on the first rejected row must stop even a page
/// that never fills. Count filter visits, not matches or elapsed time.
#[test]
fn abandoned_flowspec_walks_stop_visiting_filtered_rows() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn check<T: Send + 'static>(
        manager: &mut RibManager,
        query: impl FnOnce(
            oneshot::Sender<T>,
            crate::update::RibRowFilter<crate::route::FlowSpecRoute>,
        ) -> RibUpdate,
    ) {
        let (reply, rx) = oneshot::channel();
        let rx = Mutex::new(rx);
        let visits = Arc::new(AtomicUsize::new(0));
        let count = visits.clone();
        let filter = Box::new(move |_: &crate::route::FlowSpecRoute| {
            if count.fetch_add(1, Ordering::Relaxed) == 0 {
                rx.lock().unwrap().close();
            }
            false
        });
        manager.handle_update(query(reply, filter));
        let visited = visits.load(Ordering::Relaxed);
        assert!((1..=256).contains(&visited), "visited {visited} rules");
    }

    let (mut manager, source, destination, _out_rx) = flowspec_page_fixture();
    let rules = (0..600).map(|port| flowspec_rule(source, port)).collect();
    receive_flowspec(&mut manager, source, rules, vec![]);
    for scope in [
        RouteQueryScope::Advertised { peer: destination },
        RouteQueryScope::Best,
        RouteQueryScope::Received { peer: Some(source) },
    ] {
        check(&mut manager, |reply, filter| {
            RibUpdate::QueryFlowSpecRoutesPage {
                scope,
                filter: Some(filter),
                after: None,
                expected_version: None,
                page_size: 1,
                reply,
            }
        });
    }
    check(&mut manager, |reply, filter| {
        RibUpdate::QueryReceivedFlowSpecRoutesPage {
            peer: source,
            filter: Some(filter),
            after: None,
            expected_version: None,
            page_size: 1,
            reply,
        }
    });
    check(&mut manager, |reply, filter| {
        RibUpdate::QueryFlowSpecRoutes {
            filter: Some(filter),
            reply,
        }
    });
}

/// A received page clamps to the shared maximum and resumes after it.
#[test]
fn received_flowspec_pages_clamp_to_the_shared_maximum() {
    let (mut manager, source, _, _out_rx) = flowspec_page_fixture();
    let rib = manager
        .ribs
        .entry(source)
        .or_insert_with(|| AdjRibIn::new(source));
    for port in 0..1005 {
        rib.insert_flowspec(flowspec_rule(source, port));
    }
    let first = received_flowspec_page(&mut manager, source, None, None, usize::MAX).unwrap();
    assert_eq!((first.routes.len(), first.total), (1000, 1005));
    assert!(first.has_more);
    let after = flowspec_query_key(&first.routes[999].route);
    let rest = received_flowspec_page(&mut manager, source, Some(after), Some(first.version), 1000)
        .unwrap();
    assert_eq!(rest.routes.len(), 5);
    assert!(!rest.has_more);
}

/// A received rule, a withdrawal, a local add or identical leased re-add,
/// and an advertised commit each fence an open `FlowSpec` walk.
#[test]
fn flowspec_pages_invalidate_on_receive_withdraw_injection_and_export() {
    let (mut manager, source, destination, _out_rx) = flowspec_page_fixture();
    receive_flowspec(
        &mut manager,
        source,
        (1..=3).map(|port| flowspec_rule(source, port)).collect(),
        vec![],
    );
    inject_flowspec(&mut manager, 100, Some("controller"));
    inject_flowspec(&mut manager, 101, Some("controller"));

    let best = RouteQueryScope::Best;
    let first = flowspec_page(&mut manager, best, None, None, 1).unwrap();
    let after = Some(flowspec_query_key(&first.routes[0]));
    receive_flowspec(&mut manager, source, vec![flowspec_rule(source, 4)], vec![]);
    assert_eq!(
        flowspec_page(&mut manager, best, after, Some(first.version), 1).unwrap_err(),
        RoutePageError::Invalidated,
        "a received rule fences the selected view"
    );

    let first = received_flowspec_page(&mut manager, source, None, None, 1).unwrap();
    let after = Some(flowspec_query_key(&first.routes[0].route));
    receive_flowspec(
        &mut manager,
        source,
        vec![],
        vec![flowspec_rule(source, 4).selection_key()],
    );
    assert_eq!(
        received_flowspec_page(&mut manager, source, after, Some(first.version), 1).unwrap_err(),
        RoutePageError::Invalidated,
        "a withdrawal fences the received view"
    );

    let first = received_flowspec_page(&mut manager, LOCAL_PEER, None, None, 1).unwrap();
    let after = Some(flowspec_query_key(&first.routes[0].route));
    inject_flowspec(&mut manager, 102, None);
    assert_eq!(
        received_flowspec_page(
            &mut manager,
            LOCAL_PEER,
            after.clone(),
            Some(first.version),
            1
        )
        .unwrap_err(),
        RoutePageError::Invalidated,
        "a local add fences the local view"
    );
    let first = received_flowspec_page(&mut manager, LOCAL_PEER, None, None, 1).unwrap();
    // An identical re-add renews the lease the local view reports.
    inject_flowspec(&mut manager, 101, Some("controller"));
    assert_eq!(
        received_flowspec_page(&mut manager, LOCAL_PEER, after, Some(first.version), 1)
            .unwrap_err(),
        RoutePageError::Invalidated,
        "an identical leased re-add fences the local view"
    );

    let advertised = RouteQueryScope::Advertised { peer: destination };
    let first = flowspec_page(&mut manager, advertised, None, None, 1).unwrap();
    assert!(first.has_more);
    let after = Some(flowspec_query_key(&first.routes[0]));
    receive_flowspec(&mut manager, source, vec![flowspec_rule(source, 5)], vec![]);
    assert_eq!(
        flowspec_page(&mut manager, advertised, after, Some(first.version), 1).unwrap_err(),
        RoutePageError::Invalidated,
        "an advertised commit fences the advertised view"
    );
}

#[test]
fn advertised_stale_clears_on_unchanged_refresh_for_a_peer_joining_during_gr() {
    let (mut manager, addr) = fixture();
    let source = peer_v4(addr);
    let destination = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let scope = RouteQueryScope::Advertised { peer: destination };
    let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)];
    let announce = |manager: &mut RibManager, session_id, announced| {
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: source,
            session_id,
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![make_evpn_imet(addr, 100)],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
    };
    let flags = |manager: &mut RibManager| {
        let unicast = unicast_page(manager, scope, None, None).unwrap();
        let (reply, mut rx) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryEvpnRoutesPage {
            scope,
            filter: None,
            after: None,
            expected_version: None,
            page_size: 1,
            reply,
        });
        let evpn = rx.try_recv().unwrap().unwrap();
        (
            (unicast.routes[0].is_stale, evpn.routes[0].is_stale),
            evpn.version,
        )
    };

    manager.handle_update(registering_peer_up(source, 1));
    announce(&mut manager, 1, vec![make_indexed_route(1, addr)]);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: source,
        session_id: 1,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: families.clone(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let mut out = register_destination(&mut manager, destination.addr(), families);
    assert_eq!(flags(&mut manager).0, (true, true));
    let mut sent = (0, 0);
    while let Ok(update) = out.try_recv() {
        sent.0 += update.announce.len();
        sent.1 += update.evpn_announce.len();
    }
    assert_eq!(sent, (1, 1));

    manager.handle_update(registering_peer_up(source, 2));
    // PeerUp and unicast ingest both advance the advertised version.
    // Isolate the EVPN refresh: only its live source status changes.
    let (initial, version) = flags(&mut manager);
    assert_eq!(initial, (true, true));
    announce(&mut manager, 2, vec![]);
    assert!(out.is_empty(), "EVPN-only refresh sent an UPDATE");
    assert_eq!(flags(&mut manager), ((true, false), version));

    announce(&mut manager, 2, vec![make_indexed_route(1, addr)]);
    assert!(out.is_empty(), "unchanged refresh sent an UPDATE");
    assert_eq!(flags(&mut manager).0, (false, false));
}

#[test]
fn advertised_stale_uses_source_consensus_not_outbound_rank() {
    let (mut manager, addr) = fixture();
    let destination = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let mut row = make_indexed_route(1, addr);
    let source = row.peer;
    row.path_id = 1;
    let mut out = AdjRibOut::new(destination);
    out.insert(row.clone());
    manager.adj_ribs_out.insert(destination, out);
    let flags = |manager: &mut RibManager| {
        let page = unicast_page(
            manager,
            RouteQueryScope::Advertised { peer: destination },
            None,
            None,
        )
        .unwrap();
        let advertised = &page.routes[0];
        assert_eq!(advertised.path_id, 1);
        (advertised.is_stale, advertised.status.is_llgr_stale())
    };

    // The selected route from another peer is not the advertised source.
    let mut winner = make_indexed_route(1, Ipv4Addr::new(192, 0, 2, 3));
    winner.is_stale = true;
    manager.handle_update(registering_peer_up(winner.peer, 0));
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: winner.peer,
        announced: vec![winner],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_ne!(manager.loc_rib.get(&row.prefix).unwrap().peer, source);
    assert_eq!(flags(&mut manager), (false, false));

    let mut input = AdjRibIn::new(source);
    row.is_stale = true;
    input.insert(row.clone());
    row.path_id = 42;
    row.is_stale = false;
    input.insert(row.clone());
    manager.ribs.insert(source, input);
    assert_eq!(flags(&mut manager), (false, false), "mixed paths");
    row.is_stale = true;
    manager.ribs.get_mut(&source).unwrap().insert(row.clone());
    assert_eq!(flags(&mut manager), (true, false), "all paths agree");

    // The source community still counts when export policy removed it.
    row.is_stale = false;
    row.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![
        rustbgpd_wire::COMMUNITY_LLGR_STALE,
    ])]);
    let input = manager.ribs.get_mut(&source).unwrap();
    input.withdraw(&row.prefix, 1);
    input.insert(row);
    assert_eq!(flags(&mut manager), (false, true));
    manager.ribs.remove(&source);
    assert_eq!(
        flags(&mut manager),
        (false, false),
        "committed row unchanged"
    );
}

#[test]
fn advertised_stale_reads_only_the_group_members_page_and_stops_at_disagreement() {
    let (mut manager, addr) = fixture();
    let source = peer_v4(addr);
    let destination = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let _out = register_destination(
        &mut manager,
        destination.addr(),
        vec![(Afi::Ipv4, Safi::Unicast)],
    );
    assert!(manager.grouped_member_of(destination).is_some());
    manager.handle_update(registering_peer_up(source, 0));
    receive_unicast(&mut manager, source, &[1, 2, 3, 4], &[]);
    let scope = RouteQueryScope::Advertised { peer: destination };
    let first = unicast_page(&mut manager, scope, None, None).unwrap();
    assert_eq!(first.total, 4);
    let mut path = first.routes[0].clone();
    let input = manager.ribs.get_mut(&source).unwrap();
    for id in 1..32 {
        path.path_id = id;
        path.is_stale = true;
        path.set_llgr_stale(true);
        input.insert(path.clone());
    }
    AdjRibIn::take_path_visits();
    let mixed = unicast_page(&mut manager, scope, None, None).unwrap();
    assert!(!mixed.routes[0].is_stale);
    assert_eq!(AdjRibIn::take_path_visits(), 2);
    path.path_id = 0;
    manager.ribs.get_mut(&source).unwrap().insert(path);
    AdjRibIn::take_path_visits();
    let stale = unicast_page(&mut manager, scope, None, None).unwrap();
    assert!(stale.routes[0].is_stale);
    assert_eq!(AdjRibIn::take_path_visits(), 32);
}

#[test]
fn advertised_stale_follows_each_family_source_after_paging() {
    let (mut manager, addr) = fixture();
    let source = peer_v4(addr);
    let destination = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let mut input = AdjRibIn::new(source);
    let mut out = AdjRibOut::new(destination);
    let mut vpn = make_vpn_rib_route(addr, 1, 100, 100);
    let mut labeled = make_labeled_rib_route(addr, 1, 100, 100);
    let mut rtc = make_rtc_rib_route(addr, 100, 100);
    let mut bgpls = make_bgpls_route(addr, 1, 100);
    let mut fs = make_flowspec_route(addr);
    out.insert_vpn(vpn.clone());
    out.insert_labeled(labeled.clone());
    out.insert_rtc(rtc.clone());
    out.insert_bgpls(bgpls.clone());
    out.insert_flowspec(fs.clone());
    vpn.path_id = 423;
    labeled.path_id = 67;
    vpn.is_stale = true;
    labeled.is_stale = true;
    rtc.is_stale = true;
    bgpls.is_stale = true;
    fs.is_stale = true;
    // One of the paths also arrived with `LLGR_STALE`: `stale` still agrees.
    let tagged = AttrSet::new(vec![PathAttribute::Communities(vec![
        rustbgpd_wire::COMMUNITY_LLGR_STALE,
    ])]);
    let (mut vpn_tagged, mut labeled_tagged) = (vpn.clone(), labeled.clone());
    (vpn_tagged.path_id, vpn_tagged.attributes) = (424, tagged.clone());
    (labeled_tagged.path_id, labeled_tagged.attributes) = (68, tagged);
    input.insert_vpn(vpn);
    input.insert_vpn(vpn_tagged);
    input.insert_labeled(labeled);
    input.insert_labeled(labeled_tagged);
    input.insert_rtc(rtc);
    input.insert_bgpls(bgpls);
    input.insert_flowspec(fs);
    manager.ribs.insert(source, input);
    manager.adj_ribs_out.insert(destination, out);
    let scope = RouteQueryScope::Advertised { peer: destination };
    let stale = [
        vpn_page(&mut manager, scope, None, None, 1).unwrap().routes[0].is_stale,
        labeled_page(&mut manager, scope, None, None, 1)
            .unwrap()
            .routes[0]
            .is_stale,
        rtc_page(&mut manager, scope, None, None, 1).unwrap().routes[0].is_stale,
        bgpls_page(&mut manager, scope, None, None, 1)
            .unwrap()
            .routes[0]
            .is_stale,
        flowspec_page(&mut manager, scope, None, None, 1)
            .unwrap()
            .routes[0]
            .is_stale,
    ];
    assert_eq!(stale, [true; 5]);
}

fn unicast_page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<crate::update::RouteQueryKey>,
    version: Option<RoutePageVersion>,
) -> Result<crate::update::RoutePage, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope,
        filter: None,
        after,
        expected_version: version,
        page_size: 1,
        reply,
    });
    rx.try_recv().unwrap()
}

fn receive_unicast(manager: &mut RibManager, source: PeerId, announced: &[u8], withdrawn: &[u8]) {
    let prefix = |octet: u8| Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: announced
            .iter()
            .map(|&octet| make_route(prefix(octet), Ipv4Addr::new(192, 0, 2, 1)))
            .collect(),
        withdrawn: withdrawn
            .iter()
            .map(|&octet| (Prefix::V4(prefix(octet)), 0))
            .collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

#[test]
fn a_unicast_replay_page_preserves_an_advertised_flowspec_walk() {
    let (mut manager, source, destination, _out) = flowspec_page_fixture();
    inject_flowspec(&mut manager, 100, None);
    inject_flowspec(&mut manager, 101, None);
    let routes = (0..2300)
        .map(|i| {
            make_route(
                Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + i), 32),
                Ipv4Addr::new(192, 0, 2, 1),
            )
        })
        .collect();
    manager.handle_update(super::lifecycle::test_routes_received(source, routes));
    drain_route_chunks(&mut manager);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 4));
    let (out, mut rx) = mpsc::channel(32);
    manager.first_group_build_min_routes = usize::MAX;
    manager.handle_update(super::lifecycle::test_peer_up(peer, 1, out));
    while rx.try_recv().is_ok() {}
    manager.initial_member_replays.min_routes = Some(1);
    let (reply, mut accepted) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    accepted.try_recv().unwrap().unwrap();
    let scope = RouteQueryScope::Advertised { peer: destination };
    let first = flowspec_page(&mut manager, scope, None, None, 1).unwrap();
    assert!(first.has_more);
    for _ in 0..32 {
        manager.advance_pending_initial_registration();
        if !rx.is_empty() {
            break;
        }
    }
    let page = rx.try_recv().unwrap();
    assert!(!page.announce.is_empty() && manager.is_initial_member_replay(peer));
    let after = Some(flowspec_query_key(&first.routes[0]));
    let next = flowspec_page(&mut manager, scope, after, Some(first.version), 1).unwrap();
    assert_eq!(next.routes[0].rule, flowspec_rule(LOCAL_PEER, 101).rule);
    assert!(!next.has_more);
}

/// `FlowSpec` rule churn, as a `DDoS` controller injects it, leaves open
/// unicast walks valid, and unicast churn leaves open `FlowSpec` walks
/// valid: each family's pages are fenced by their own versions.
#[test]
fn flowspec_and_unicast_page_walks_do_not_fence_each_other() {
    let (mut manager, source, destination, _out_rx) = flowspec_page_fixture();
    assert_eq!(source, peer_v4(Ipv4Addr::new(192, 0, 2, 1)));
    receive_unicast(&mut manager, source, &[1, 2, 3], &[]);
    receive_flowspec(
        &mut manager,
        source,
        (1..=3).map(|port| flowspec_rule(source, port)).collect(),
        vec![],
    );
    inject_flowspec(&mut manager, 100, Some("controller"));
    inject_flowspec(&mut manager, 101, None);

    let unicast_scopes = [
        RouteQueryScope::Best,
        RouteQueryScope::Received { peer: Some(source) },
        RouteQueryScope::Received { peer: None },
    ];
    for (round, scope) in (0u64..).zip(unicast_scopes) {
        let first = unicast_page(&mut manager, scope, None, None).unwrap();
        assert!(first.has_more, "{scope:?}");
        let after = first.routes.last().map(route_query_key);
        // A local add, an identical leased re-add, a received rule and a
        // withdrawal of both.
        inject_flowspec(&mut manager, 200 + round, None);
        inject_flowspec(&mut manager, 100, Some("controller"));
        receive_flowspec(
            &mut manager,
            source,
            vec![flowspec_rule(source, 300 + round)],
            vec![],
        );
        receive_flowspec(
            &mut manager,
            source,
            vec![],
            vec![flowspec_rule(source, 300 + round).selection_key()],
        );
        let next =
            unicast_page(&mut manager, scope, after, Some(first.version)).unwrap_or_else(|error| {
                panic!("{scope:?}: FlowSpec churn fenced a unicast walk: {error:?}")
            });
        assert_eq!(next.routes.len(), 1);
    }

    let flowspec_scopes = [
        RouteQueryScope::Best,
        RouteQueryScope::Advertised { peer: destination },
    ];
    for (round, scope) in (0u8..).zip(flowspec_scopes) {
        let first = flowspec_page(&mut manager, scope, None, None, 1).unwrap();
        assert!(first.has_more, "{scope:?}");
        let after = Some(flowspec_query_key(&first.routes[0]));
        receive_unicast(&mut manager, source, &[10 + round], &[1 + round]);
        let next = flowspec_page(&mut manager, scope, after, Some(first.version), 1)
            .unwrap_or_else(|error| {
                panic!("{scope:?}: unicast churn fenced a FlowSpec walk: {error:?}")
            });
        assert_eq!(next.routes.len(), 1);
    }
    for (round, peer) in (0u8..).zip([source, LOCAL_PEER]) {
        let first = received_flowspec_page(&mut manager, peer, None, None, 1).unwrap();
        assert!(first.has_more);
        let after = Some(flowspec_query_key(&first.routes[0].route));
        receive_unicast(&mut manager, source, &[20 + round], &[10 + round]);
        assert!(
            received_flowspec_page(&mut manager, peer, after, Some(first.version), 1).is_ok(),
            "unicast churn fenced the received FlowSpec walk of {peer:?}"
        );
    }
}

/// One page of a family walk: the row identities served, `has_more`, and the
/// page version.
type WalkPage<K> = Result<(Vec<K>, bool, RoutePageVersion), RoutePageError>;

/// Walk a family scope to its end, calling `churn` after every page. Returns
/// the pages served and every row identity in walk order. Any error, including
/// `Invalidated`, fails the walk: a client would have to restart it.
fn walk_with_churn<K: Clone>(
    manager: &mut RibManager,
    mut page: impl FnMut(&mut RibManager, Option<K>, Option<RoutePageVersion>) -> WalkPage<K>,
    mut churn: impl FnMut(&mut RibManager, usize),
) -> (usize, Vec<K>) {
    let (mut after, mut version, mut rows) = (None, None, Vec::new());
    for pages in 1..=100 {
        let (keys, has_more, served) = page(manager, after.clone(), version)
            .unwrap_or_else(|error| panic!("page {pages} failed: {error:?}"));
        after = keys.last().cloned();
        version = Some(served);
        rows.extend(keys);
        if !has_more {
            return (pages, rows);
        }
        churn(manager, pages);
    }
    panic!("walk did not finish in 100 pages");
}

/// Churn every family page shares a version with: one accepted unicast
/// UPDATE from another peer. Asserts the shared version really advanced.
fn unicast_churn(manager: &mut RibManager, source: PeerId, round: usize) {
    let before = manager.route_page_table_version;
    let octet = u8::try_from(round).unwrap();
    receive_unicast(manager, source, &[octet], &[]);
    assert_ne!(manager.route_page_table_version, before, "unicast churn");
}

/// A large VPN or EVPN listing finishes in its page count with no
/// `Invalidated` reply while the table changes after every page: a
/// same-family update and a unicast update land between every two pages.
#[test]
fn family_walks_finish_in_their_page_count_under_churn_every_page() {
    const ROWS: u32 = 10_000;
    let (mut manager, peer) = fixture();
    let churner = Ipv4Addr::new(192, 0, 2, 7);
    register_test_peer(&mut manager, peer_v4(churner), 0);
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    let mut rib = AdjRibIn::new(peer_v4(peer));
    let mut vpn = make_vpn_rib_route(peer, 1, 100, 100);
    for path in 0..ROWS {
        vpn.path_id = path;
        rib.insert_vpn(vpn.clone());
        rib.insert_evpn(make_evpn_imet(peer, path));
    }
    manager.ribs.insert(peer_v4(peer), rib);

    let (pages, rows) = walk_with_churn(
        &mut manager,
        |manager, after, version| {
            vpn_page(manager, scope, after, version, 1000).map(|page| {
                let keys = page
                    .routes
                    .iter()
                    .map(|r| (r.nlri.key(), PageSource::of(r.peer), r.path_id))
                    .collect();
                (keys, page.has_more, page.version)
            })
        },
        |manager, round| {
            let before = manager.route_page_table_version;
            let octet = u8::try_from(round + 1).unwrap();
            let route = make_vpn_rib_route(churner, octet, 100, 100);
            manager.handle_vpn_routes_received(peer_v4(churner), vec![route], vec![]);
            assert_ne!(manager.route_page_table_version, before, "VPN churn");
            unicast_churn(manager, peer_v4(churner), round);
        },
    );
    assert_eq!(pages, 10);
    let paths: std::collections::BTreeSet<_> = rows.iter().map(|key| key.2).collect();
    assert_eq!((rows.len(), paths.len()), (10_000, 10_000));

    let (pages, rows) = walk_with_churn(
        &mut manager,
        |manager, after, version| {
            let (reply, mut rx) = oneshot::channel();
            manager.handle_update(RibUpdate::QueryEvpnRoutesPage {
                scope,
                filter: None,
                after,
                expected_version: version,
                page_size: 1000,
                reply,
            });
            rx.try_recv().unwrap().map(|page| {
                let keys = page
                    .routes
                    .iter()
                    .map(|r| (r.key(), PageSource::of(r.peer)))
                    .collect();
                (keys, page.has_more, page.version)
            })
        },
        |manager, round| {
            let before = manager.route_page_table_version;
            let tag = u32::try_from(round).unwrap();
            manager
                .process_evpn_announce_chunk(peer_v4(churner), vec![make_evpn_imet(churner, tag)]);
            assert_ne!(manager.route_page_table_version, before, "EVPN churn");
            unicast_churn(manager, peer_v4(churner), 100 + round);
        },
    );
    assert_eq!(pages, 10);
    let keys: std::collections::BTreeSet<_> = rows.iter().copied().collect();
    assert_eq!((rows.len(), keys.len()), (10_000, 10_000));
}

/// A continuation reads the table as it is now: a row present for the whole
/// walk appears exactly once, even when changed mid-walk; a row withdrawn
/// mid-walk stops appearing; a row added ahead of the cursor appears and one
/// added behind it is missed.
#[test]
fn family_walk_continues_over_the_current_table() {
    let (mut manager, peer) = fixture();
    let scope = RouteQueryScope::Received {
        peer: Some(peer_v4(peer)),
    };
    let route = |path: u32| {
        let mut route = make_vpn_rib_route(peer, 1, 100, 100);
        route.path_id = path;
        route
    };
    manager.handle_vpn_routes_received(peer_v4(peer), (1..=9).map(route).collect(), vec![]);
    let page_paths = |page: &RibRowsPage<crate::route::VpnRibRoute>| {
        page.routes.iter().map(|r| r.path_id).collect::<Vec<_>>()
    };

    let first = vpn_page(&mut manager, scope, None, None, 3).unwrap();
    assert_eq!(page_paths(&first), [1, 2, 3]);
    let last = first.routes.last().unwrap();
    let after = (last.nlri.key(), PageSource::of(last.peer), last.path_id);
    let mut changed = route(5);
    changed.next_hop = "192.0.2.9".parse().unwrap();
    manager.handle_vpn_routes_received(
        peer_v4(peer),
        vec![route(0), changed, route(20)],
        vec![route(2).key(), route(7).key()],
    );
    assert_ne!(manager.route_page_table_version, Some(first.version));

    let mut paths = page_paths(&first);
    let mut page = vpn_page(&mut manager, scope, Some(after), Some(first.version), 3).unwrap();
    loop {
        paths.extend(page_paths(&page));
        if !page.has_more {
            break;
        }
        let last = page.routes.last().unwrap();
        let after = (last.nlri.key(), PageSource::of(last.peer), last.path_id);
        page = vpn_page(&mut manager, scope, Some(after), Some(page.version), 3).unwrap();
    }
    assert_eq!(paths, [1, 2, 3, 4, 5, 6, 8, 9, 20]);
    assert_eq!(page.total, 9, "the current table: 0, 1, 3-6, 8, 9 and 20");
}

#[test]
fn flowspec_pages_break_rule_ties_by_source_then_path_id() {
    let (mut manager, _) = fixture();
    let low = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let high = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    for (peer, ids) in [(high, [8, 1]), (low, [9, 3])] {
        let rib = manager
            .ribs
            .entry(peer)
            .or_insert_with(|| AdjRibIn::new(peer));
        for id in ids {
            let mut route = flowspec_rule(peer, 443);
            route.path_id = id;
            rib.insert_flowspec(route);
        }
    }
    let scope = RouteQueryScope::Received { peer: None };
    let walked = walk_flowspec(&mut manager, scope, 1);
    let order: Vec<_> = walked.iter().map(|k| (k.3, k.4)).collect();
    let expected = [(low, 3), (low, 9), (high, 1), (high, 8)];
    assert_eq!(order, expected.map(|(peer, id)| (PageSource::of(peer), id)));
}
