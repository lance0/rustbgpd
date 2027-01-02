use super::*;
use crate::attr_set::AttrSet;
use crate::test_support::peer_v4;
use crate::update::{EvpnRoutePage, EvpnRouteQueryKey, RoutePageError, RoutePageVersion};

fn page(
    manager: &mut RibManager,
    scope: RouteQueryScope,
    after: Option<EvpnRouteQueryKey>,
    version: Option<RoutePageVersion>,
    size: usize,
) -> Result<EvpnRoutePage, RoutePageError> {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryEvpnRoutesPage {
        scope,
        filter: None,
        after,
        expected_version: version,
        page_size: size,
        reply,
    });
    rx.try_recv().unwrap()
}

fn fixture() -> (RibManager, PeerId) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    );
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    (manager, peer)
}

#[test]
fn smet_pages_continue_by_key_and_peer_and_advance_version_on_flags_change() {
    let (mut manager, peer) = fixture();
    let mut route = make_evpn_smet("10.0.0.1".parse().unwrap(), 0xf2);
    let mut other = route.clone();
    let EvpnRoute::Smet(smet) = &mut other.route else {
        unreachable!()
    };
    smet.originator_ip = "2001:db8::1".parse().unwrap();
    manager.process_evpn_announce_chunk(peer, vec![other.clone(), route.clone()]);
    let scope = RouteQueryScope::Received { peer: Some(peer) };
    let first = page(&mut manager, scope, None, None, 1).unwrap();
    assert_eq!(first.total, 2);
    assert!(first.has_more);
    let after = (first.routes[0].key(), crate::update::PageSource::of(peer));
    let second = page(&mut manager, scope, Some(after), Some(first.version), 1).unwrap();
    assert_eq!(second.routes.len(), 1);
    assert!(!second.has_more);
    assert_ne!(second.routes[0].key(), after.0);
    let original_key = route.key();
    let EvpnRoute::Smet(smet) = &mut route.route else {
        unreachable!()
    };
    smet.flags = 0xfa;
    assert_eq!(route.key(), original_key);
    manager.process_evpn_announce_chunk(peer, vec![route]);
    assert_ne!(
        page(&mut manager, scope, Some(after), Some(first.version), 1)
            .unwrap()
            .version,
        first.version
    );
    assert_eq!(page(&mut manager, scope, None, None, 10).unwrap().total, 2);
    assert_eq!(manager.evpn_dataplane_generation, 0);
}

/// Two sources holding one EVPN route key are distinct rows of the
/// all-peers received view: a one-row walk must return both, which needs the
/// source in the cursor's tie-break.
#[test]
fn evpn_all_peers_walk_keeps_same_key_rows_from_each_source() {
    let (mut manager, first_peer) = fixture();
    let second_peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    manager.ribs.insert(second_peer, AdjRibIn::new(second_peer));
    // One originator's IMET route, reflected by both sources.
    let route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 7);
    for peer in [first_peer, second_peer] {
        manager
            .ribs
            .get_mut(&peer)
            .unwrap()
            .insert_evpn(EvpnRibRoute {
                peer,
                ..route.clone()
            });
    }
    let scope = RouteQueryScope::Received { peer: None };
    let mut seen = Vec::new();
    let (mut after, mut version) = (None, None);
    loop {
        let walked = page(&mut manager, scope, after, version, 1).unwrap();
        assert_eq!(walked.total, 2);
        let Some(route) = walked.routes.first() else {
            break;
        };
        seen.push((route.key(), route.peer));
        after = Some((route.key(), crate::update::PageSource::of(route.peer)));
        version = Some(walked.version);
        if !walked.has_more {
            break;
        }
    }
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0].0, seen[1].0, "one route key");
    assert_ne!(seen[0].1, seen[1].1, "one row per source");
}

#[test]
fn evpn_best_page_resumes_by_key_after_slot_reuse_and_withdrawal() {
    let (mut manager, peer) = fixture();
    let route = |tag| make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), tag);
    for tag in [2, 5, 4, 3] {
        let row = route(tag);
        assert!(
            manager
                .loc_rib
                .recompute_evpn(row.key(), std::iter::once(&row))
        );
    }
    let scope = RouteQueryScope::Best;
    let first = page(&mut manager, scope, None, None, 1).unwrap();
    let after = (first.routes[0].key(), crate::update::PageSource::of(peer));
    assert_eq!(after.0, route(2).key());
    assert!(manager.loc_rib.remove_evpn(&after.0));
    let new = route(6);
    assert!(
        manager
            .loc_rib
            .recompute_evpn(new.key(), std::iter::once(&new))
    );
    assert!(manager.loc_rib.remove_evpn(&route(4).key()));
    let next = page(&mut manager, scope, Some(after), Some(first.version), 10).unwrap();
    assert_eq!(
        next.routes
            .iter()
            .map(crate::route::EvpnRibRoute::key)
            .collect::<Vec<_>>(),
        [3, 5, 6].map(|tag| route(tag).key())
    );
    assert!(!next.has_more);
}

#[test]
fn evpn_pages_bound_copy_and_order_without_losing_non_best_rows() {
    let (mut manager, peer) = fixture();
    for tag in (0..1005).rev() {
        manager
            .ribs
            .get_mut(&peer)
            .unwrap()
            .insert_evpn(make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), tag));
    }
    let scope = RouteQueryScope::Received { peer: Some(peer) };
    let first = page(&mut manager, scope, None, None, usize::MAX).unwrap();
    assert_eq!(first.routes.len(), 1000);
    assert_eq!(first.total, 1005);
    assert!(first.has_more);
    assert!(
        first
            .routes
            .windows(2)
            .all(|pair| pair[0].key() < pair[1].key())
    );
    assert_eq!(
        manager.loc_rib.iter_evpn().count(),
        0,
        "received does not use best table"
    );
    let last = first.routes.last().unwrap();
    let second = page(
        &mut manager,
        scope,
        Some((last.key(), crate::update::PageSource::of(last.peer))),
        Some(first.version),
        10,
    )
    .unwrap();
    assert_eq!(second.routes.len(), 5);
    assert_eq!(second.total, 1005);
    assert!(!second.has_more);
    assert!(second.routes[0].key() > last.key());
    assert_eq!(
        page(&mut manager, scope, None, Some(first.version), 10).unwrap_err(),
        RoutePageError::Invalidated
    );
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryEvpnRoutesPage {
        scope,
        filter: Some(Box::new(|route| {
            matches!(route.route,
            EvpnRoute::Imet(ref route) if route.ethernet_tag.0 >= 1003)
        })),
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    });
    let filtered = rx.try_recv().unwrap().unwrap();
    assert_eq!(filtered.total, 2);
    assert_eq!(filtered.routes.len(), 1);
    assert!(filtered.has_more);
}

#[test]
fn evpn_received_page_version_advances_for_types_three_four_and_attributes() {
    let (mut manager, peer) = fixture();
    let scope = RouteQueryScope::Received { peer: Some(peer) };
    let mut route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
    manager.process_evpn_announce_chunk(peer, vec![route.clone()]);
    let first = page(&mut manager, scope, None, None, 1).unwrap();
    let dataplane_generation = manager.evpn_dataplane_generation;
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![123]));
    });
    manager.process_evpn_announce_chunk(peer, vec![route.clone()]);
    // An IMET best-path change feeds the VTEP flood list (Type 3 is
    // dataplane input); the Type 4 change below is not.
    let dataplane_generation = dataplane_generation.wrapping_add(1);
    assert_eq!(manager.evpn_dataplane_generation, dataplane_generation);
    assert_ne!(
        page(
            &mut manager,
            scope,
            Some((route.key(), crate::update::PageSource::of(peer))),
            Some(first.version),
            1
        )
        .unwrap()
        .version,
        first.version
    );

    let before = page(&mut manager, scope, None, None, 1).unwrap();
    route.route = EvpnRoute::Es(rustbgpd_wire::EvpnEs {
        rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
        esi: EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        originator_ip: peer.addr(),
    });
    manager.process_evpn_announce_chunk(peer, vec![route.clone()]);
    assert_eq!(manager.evpn_dataplane_generation, dataplane_generation);
    assert_ne!(
        page(
            &mut manager,
            scope,
            Some((route.key(), crate::update::PageSource::of(peer))),
            Some(before.version),
            1
        )
        .unwrap()
        .version,
        before.version
    );
    let before = page(&mut manager, scope, None, None, 1).unwrap();
    manager.process_evpn_withdraw_chunk(peer, vec![route.key()]);
    assert_ne!(
        page(
            &mut manager,
            scope,
            Some((route.key(), crate::update::PageSource::of(peer))),
            Some(before.version),
            1
        )
        .unwrap()
        .version,
        before.version
    );
}

#[test]
fn evpn_advertised_scope_is_destination_and_mutation_version_tracks_commit() {
    let (mut manager, source) = fixture();
    let destination = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(32);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: destination,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: evpn_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
        per_client_best: false,
        interpret_rfc1997: true,
    });
    while out_rx.try_recv().is_ok() {}
    manager.peer_is_rr_client.insert(source, true);
    let route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
    let scope = RouteQueryScope::Advertised { peer: destination };
    let before = page(&mut manager, scope, None, None, 1).unwrap();
    manager.process_evpn_announce_chunk(source, vec![route.clone()]);
    let sent = out_rx
        .try_recv()
        .expect("reflection committed to destination");
    assert_eq!(sent.evpn_announce.len(), 1);
    let first = page(&mut manager, scope, None, None, 1).unwrap();
    assert_ne!(first.version, before.version);
    assert_eq!(first.routes.len(), 1);
    assert_eq!(first.routes[0].peer, source);
    assert_eq!(
        page(
            &mut manager,
            RouteQueryScope::Advertised { peer: source },
            None,
            None,
            1
        )
        .unwrap()
        .total,
        0
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: destination,
        session_id: 0,
    });
    let after_down = page(
        &mut manager,
        scope,
        Some((route.key(), crate::update::PageSource::of(source))),
        Some(first.version),
        1,
    )
    .unwrap();
    assert!(after_down.routes.is_empty() && !after_down.has_more);
    assert_ne!(after_down.version, first.version);
    assert_eq!(page(&mut manager, scope, None, None, 1).unwrap().total, 0);
    let received = RouteQueryScope::Received { peer: Some(source) };
    let first = page(&mut manager, received, None, None, 1).unwrap();
    manager.handle_update(RibUpdate::PeerDeleted {
        peer: source,
        label: None,
        keep_series: false,
    });
    assert_ne!(
        page(
            &mut manager,
            received,
            Some((route.key(), crate::update::PageSource::of(source))),
            Some(first.version),
            1
        )
        .unwrap()
        .version,
        first.version
    );
}

#[tokio::test]
async fn evpn_page_version_advances_across_gr_retention_and_eor_sweep() {
    let (mut manager, peer) = fixture();
    let scope = RouteQueryScope::Received { peer: Some(peer) };
    let route = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
    manager.process_evpn_announce_chunk(peer, vec![route.clone()]);
    let first = page(&mut manager, scope, None, None, 1).unwrap();
    // Dispatch fences the pages even when a status-only change skips selection.
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: evpn_sendable(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let retained = page(&mut manager, scope, None, None, 1).unwrap();
    assert_eq!(retained.total, 1);
    assert!(retained.routes[0].is_stale);
    assert_ne!(retained.version, first.version);
    assert_ne!(
        page(
            &mut manager,
            scope,
            Some((route.key(), crate::update::PageSource::of(peer))),
            Some(first.version),
            1
        )
        .unwrap()
        .version,
        first.version
    );
    manager.handle_end_of_rib(peer, Afi::L2Vpn, Safi::Evpn);
    assert_eq!(page(&mut manager, scope, None, None, 1).unwrap().total, 0);
    assert_ne!(
        page(
            &mut manager,
            scope,
            Some((route.key(), crate::update::PageSource::of(peer))),
            Some(retained.version),
            1
        )
        .unwrap()
        .version,
        retained.version
    );
}

#[test]
fn evpn_non_best_attribute_change_still_advances_received_page_version() {
    let (mut manager, peer) = fixture();
    let other = PeerId::from_addr("10.0.0.2".parse().unwrap());
    manager.ribs.insert(other, AdjRibIn::new(other));
    let mut best = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
    best.attributes = AttrSet::new(vec![PathAttribute::LocalPref(200)]);
    let mut candidate = best.clone();
    candidate.peer = other;
    candidate.attributes = AttrSet::new(vec![PathAttribute::LocalPref(100)]);
    manager.process_evpn_announce_chunk(peer, vec![best.clone()]);
    manager.process_evpn_announce_chunk(other, vec![candidate.clone()]);
    let scope = RouteQueryScope::Received { peer: Some(other) };
    let before = page(&mut manager, scope, None, None, 1).unwrap();
    AttrSet::edit(&mut candidate.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![7]));
    });
    manager.process_evpn_announce_chunk(other, vec![candidate]);
    assert_eq!(manager.loc_rib.get_evpn(&best.key()).unwrap().peer, peer);
    assert_ne!(
        page(
            &mut manager,
            scope,
            Some((best.key(), crate::update::PageSource::of(other))),
            Some(before.version),
            1
        )
        .unwrap()
        .version,
        before.version
    );
}
