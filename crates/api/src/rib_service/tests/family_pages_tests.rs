use super::*;
use rustbgpd_rib::PeerId;

pub(super) async fn register_peer(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
) -> mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(1);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    outbound_rx
}

/// For a scope that needs no RIB: without a roster every neighbor resolves by
/// its address.
fn no_rib() -> mpsc::Sender<RibUpdate> {
    mpsc::channel(1).0
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one table sends every page size through all nine bounded family paths"
)]
async fn family_and_evpn_page_sizes_default_and_clamp_before_actor_dispatch() {
    let (tx, mut rx) = mpsc::channel(1);
    let service = RibService::new(tx);
    let actor = tokio::spawn(async move {
        for expected in [100, 1, 1000, 1000, 1000] {
            for _ in 0..9 {
                match rx.recv().await.unwrap() {
                    RibUpdate::QueryVpnRoutesPage {
                        page_size, reply, ..
                    } => {
                        assert_eq!(page_size, expected);
                        reply.send(Err(RoutePageError::Invalidated)).unwrap();
                    }
                    RibUpdate::QueryLabeledRoutesPage {
                        page_size, reply, ..
                    } => {
                        assert_eq!(page_size, expected);
                        reply.send(Err(RoutePageError::Invalidated)).unwrap();
                    }
                    RibUpdate::QueryRtcRoutesPage {
                        page_size, reply, ..
                    } => {
                        assert_eq!(page_size, expected);
                        reply.send(Err(RoutePageError::Invalidated)).unwrap();
                    }
                    RibUpdate::QueryEvpnRoutesPage {
                        page_size, reply, ..
                    } => {
                        assert_eq!(page_size, expected);
                        reply.send(Err(RoutePageError::Invalidated)).unwrap();
                    }
                    RibUpdate::QueryBgpLsRoutesPage {
                        page_size, reply, ..
                    } => {
                        assert_eq!(page_size, expected);
                        reply.send(Err(RoutePageError::Invalidated)).unwrap();
                    }
                    RibUpdate::QueryOrrTopologyNodesPage {
                        page_size, reply, ..
                    } => {
                        assert_eq!(page_size, expected);
                        reply.send(Err(RoutePageError::Invalidated)).unwrap();
                    }
                    RibUpdate::QueryOrrTopologyLinksPage {
                        page_size, reply, ..
                    } => {
                        assert_eq!(page_size, expected);
                        reply.send(Err(RoutePageError::Invalidated)).unwrap();
                    }
                    _ => panic!("expected bounded family page"),
                }
            }
        }
    });
    for page_size in [0, 1, 1000, 1001, u32::MAX] {
        for method in 0..9 {
            let view = proto::FamilyRouteView::Best as i32;
            let result = match method {
                0 => service
                    .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                        view,
                        page_size,
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                1 => service
                    .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                        view,
                        page_size,
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                2 => service
                    .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                        view,
                        page_size,
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                3 => service
                    .list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest {
                        page_size,
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                6 => service
                    .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                        view,
                        page_size,
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                7 => service
                    .list_orr_topology_nodes(Request::new(proto::ListOrrTopologyNodesRequest {
                        page_size,
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                8 => service
                    .list_orr_topology_links(Request::new(proto::ListOrrTopologyLinksRequest {
                        page_size,
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                _ => {
                    let request = Request::new(proto::ListPeerEvpnRoutesRequest {
                        neighbor_address: "192.0.2.1".into(),
                        page_size,
                        ..Default::default()
                    });
                    if method == 4 {
                        service.list_received_evpn_routes(request).await
                    } else {
                        service.list_advertised_evpn_routes(request).await
                    }
                    .map(|_| ())
                }
            };
            assert_eq!(
                result.unwrap_err().code(),
                tonic::Code::Aborted,
                "method {method}, page_size {page_size} must reach the actor"
            );
        }
    }
    actor.await.unwrap();
}

#[tokio::test]
async fn family_page_tokens_bind_family_scope_filters_and_version() {
    let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let scope = RouteQueryScope::Received { peer: Some(peer) };
    let version = RoutePageVersion {
        epoch: 2,
        generation: 3,
    };
    let identity = family_query_identity("vpn", "canonical-filter");
    let token = encode_family_page_token(
        scope,
        &identity,
        &format!("0000fde800000001~10.0.0.0/24~{}~7", PageSource::of(peer)),
        version,
    );
    let (_, after, expected) =
        family_page_params(1, &token, scope, &identity, parse_vpn_page_key).unwrap();
    assert_eq!(after.unwrap().2, 7);
    assert_eq!(expected, Some(version));
    let (size, after, expected) =
        family_page_params(u32::MAX, &token, scope, &identity, parse_vpn_page_key).unwrap();
    assert_eq!(size, 1000);
    assert_eq!(after.unwrap().2, 7);
    assert_eq!(expected, Some(version));
    for (scope, identity) in [
        (RouteQueryScope::Best, identity.clone()),
        (RouteQueryScope::Advertised { peer }, identity.clone()),
        (scope, family_query_identity("labeled", "canonical-filter")),
        (scope, family_query_identity("vpn", "different-filter")),
    ] {
        assert_eq!(
            family_page_params(1, &token, scope, &identity, parse_vpn_page_key)
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    let altered = token.replacen("~7", "~8", 1);
    assert!(decode_family_page_token(&altered, FAMILY_PAGE_TOKEN_MAX_LEN).is_err());
    assert!(decode_family_page_token(&"x".repeat(1025), FAMILY_PAGE_TOKEN_MAX_LEN).is_err());
    assert!(parse_family_prefix("10.0.0.1/24", 24).is_err());
    assert!(parse_family_prefix("2001:db8::1/64", 64).is_err());
    assert!(
        parse_vpn_page_key(&format!(
            "0000fde800000001~10.0.0.1/24~{}~7",
            PageSource::of(peer)
        ))
        .is_err()
    );
    assert!(parse_labeled_page_key(&format!("2001:db8::1/64~{}~7", PageSource::of(peer))).is_err());
    assert!(
        family_page_scope(&no_rib(), 0, "192.0.2.1", "", None)
            .await
            .is_err()
    );
    assert!(family_page_scope(&no_rib(), 2, "", "", None).await.is_err());
    assert!(
        family_page_scope(&no_rib(), 3, "invalid", "", None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn family_rpc_views_and_selectors_reject_before_actor_dispatch() {
    let (tx, mut rx) = mpsc::channel(8);
    let service = RibService::new(tx);
    let best = proto::FamilyRouteView::Best as i32;
    let received = proto::FamilyRouteView::Received as i32;
    let advertised = proto::FamilyRouteView::Advertised as i32;
    for (view, neighbor, source) in [
        (0, "", ""),
        (99, "", ""),
        (best, "192.0.2.1", ""),
        (received, "", ""),
        (advertised, "", ""),
        (received, "192.0.2.1", "192.0.2.2"),
        (advertised, "192.0.2.1", "192.0.2.2"),
        (best, "", "invalid"),
    ] {
        for family in 0..4 {
            let result = match family {
                0 => service
                    .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                        view,
                        neighbor_address: neighbor.into(),
                        source_peer_filter: source.into(),
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                1 => service
                    .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                        view,
                        neighbor_address: neighbor.into(),
                        source_peer_filter: source.into(),
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                2 => service
                    .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                        view,
                        neighbor_address: neighbor.into(),
                        source_peer_filter: source.into(),
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
                _ => service
                    .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                        view,
                        neighbor_address: neighbor.into(),
                        source_peer_filter: source.into(),
                        ..Default::default()
                    }))
                    .await
                    .map(|_| ()),
            };
            assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
        }
    }
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn family_rpc_typed_families_and_prefix_boundaries_reject_before_dispatch() {
    let (tx, mut rx) = mpsc::channel(8);
    let service = RibService::new(tx);
    let view = proto::FamilyRouteView::Best as i32;
    for afi_safi in [proto::AddressFamily::Ipv4Unicast as i32, i32::MAX] {
        let vpn = service
            .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                view,
                afi_safi,
                ..Default::default()
            }))
            .await;
        let labeled = service
            .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                view,
                afi_safi,
                ..Default::default()
            }))
            .await;
        let rtc = service
            .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                view,
                afi_safi,
                ..Default::default()
            }))
            .await;
        assert_eq!(vpn.unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(labeled.unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(rtc.unwrap_err().code(), tonic::Code::InvalidArgument);
    }
    for (prefix, length) in [
        ("", 1),
        ("10.0.0.0/24", 24),
        ("10.0.0.0", 33),
        ("2001:db8::", 129),
    ] {
        let vpn = service
            .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                view,
                prefix_filter: prefix.into(),
                prefix_filter_length: length,
                ..Default::default()
            }))
            .await;
        let labeled = service
            .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                view,
                prefix_filter: prefix.into(),
                prefix_filter_length: length,
                ..Default::default()
            }))
            .await;
        assert_eq!(vpn.unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(labeled.unwrap_err().code(), tonic::Code::InvalidArgument);
    }
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one real actor fixture checks exact and longer-prefix continuations for both typed family requests"
)]
async fn typed_family_prefix_pages_match_exact_and_longer_routes_in_the_real_rib() {
    let source = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let (_, _, vpn, labeled, _) = non_unicast_routes(source.addr());
    let mut vpn_longer = vpn.clone();
    vpn_longer.nlri.prefix =
        rustbgpd_wire::VpnPrefix::v6("2001:db8:100:0:1::".parse().unwrap(), 80).unwrap();
    let mut labeled_longer = labeled.clone();
    labeled_longer.nlri.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:200:0:1::".parse().unwrap(),
        80,
    ));
    // Routes outside the filtered prefixes below, for the key-order walks at
    // the end: a lower Route Distinguisher with a higher prefix, and an IPv4
    // prefix, which sorts before every IPv6 prefix.
    let mut vpn_lower_rd = vpn.clone();
    vpn_lower_rd.nlri.route_distinguisher = "65000:99".parse().unwrap();
    vpn_lower_rd.nlri.prefix =
        rustbgpd_wire::VpnPrefix::v6("2001:db8:900::".parse().unwrap(), 64).unwrap();
    let mut vpn_v4 = vpn.clone();
    vpn_v4.nlri.prefix = rustbgpd_wire::VpnPrefix::v4("10.9.0.0".parse().unwrap(), 16).unwrap();
    let mut labeled_lower = labeled.clone();
    labeled_lower.nlri.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:100::".parse().unwrap(),
        48,
    ));
    let mut labeled_v4 = labeled.clone();
    labeled_v4.nlri.prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        "10.9.0.0".parse().unwrap(),
        16,
    ));
    let (tx, rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let actor = tokio::spawn(manager.run());
    let _outbound = register_peer(&tx, source, 0).await;
    tx.send(RibUpdate::VpnRoutesReceived {
        peer: source,
        session_id: 0,
        announced: vec![vpn_longer, vpn, vpn_v4, vpn_lower_rd],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::LabeledRoutesReceived {
        peer: source,
        session_id: 0,
        announced: vec![labeled_longer, labeled, labeled_lower, labeled_v4],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let service = RibService::new(tx.clone());
    let vpn_request = proto::ListVpnRibRoutesRequest {
        view: proto::FamilyRouteView::Best as i32,
        source_peer_filter: source.to_string(),
        afi_safi: proto::AddressFamily::L3vpnIpv6Unicast as i32,
        prefix_filter: "2001:db8:100::".into(),
        prefix_filter_length: 64,
        page_size: 1,
        ..Default::default()
    };
    let exact = service
        .list_vpn_rib_routes(Request::new(vpn_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(exact.total_count, 1);
    assert_eq!(exact.routes[0].prefix, "2001:db8:100::/64");
    let mut longer_request = vpn_request.clone();
    longer_request.longer_prefixes = true;
    let longer = service
        .list_vpn_rib_routes(Request::new(longer_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(longer.total_count, 2);
    assert_eq!(longer.routes.len(), 1);
    assert_ne!(longer.next_page_token, "");
    let mut continuation = longer_request.clone();
    continuation.page_token = longer.next_page_token.clone();
    let final_page = service
        .list_vpn_rib_routes(Request::new(continuation))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(final_page.routes.len(), 1);
    assert_ne!(final_page.routes[0].prefix, longer.routes[0].prefix);
    assert_eq!(final_page.next_page_token, "");
    longer_request.longer_prefixes = false;
    longer_request.page_token = longer.next_page_token;
    assert_eq!(
        service
            .list_vpn_rib_routes(Request::new(longer_request))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let labeled_request = proto::ListLabeledRibRoutesRequest {
        view: proto::FamilyRouteView::Best as i32,
        source_peer_filter: source.to_string(),
        afi_safi: proto::AddressFamily::Ipv6LabeledUnicast as i32,
        prefix_filter: "2001:db8:200::".into(),
        prefix_filter_length: 64,
        page_size: 1,
        ..Default::default()
    };
    let exact = service
        .list_labeled_rib_routes(Request::new(labeled_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(exact.total_count, 1);
    assert_eq!(exact.routes[0].prefix, "2001:db8:200::/64");
    let mut longer_request = labeled_request.clone();
    longer_request.longer_prefixes = true;
    let longer = service
        .list_labeled_rib_routes(Request::new(longer_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(longer.total_count, 2);
    assert_eq!(longer.routes.len(), 1);
    assert_ne!(longer.next_page_token, "");
    let mut continuation = longer_request.clone();
    continuation.page_token = longer.next_page_token.clone();
    let final_page = service
        .list_labeled_rib_routes(Request::new(continuation))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(final_page.routes.len(), 1);
    assert_ne!(final_page.routes[0].prefix, longer.routes[0].prefix);
    assert_eq!(final_page.next_page_token, "");
    longer_request.longer_prefixes = false;
    longer_request.page_token = longer.next_page_token;
    assert_eq!(
        service
            .list_labeled_rib_routes(Request::new(longer_request))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let unknown_source = proto::ListVpnRibRoutesRequest {
        source_peer_filter: "192.0.2.99".into(),
        ..vpn_request
    };
    assert_eq!(
        service
            .list_vpn_rib_routes(Request::new(unknown_source))
            .await
            .unwrap()
            .into_inner()
            .total_count,
        0
    );
    // A best walk returns rows in ascending key order, which `rbgp rib vpn`
    // and `rbgp rib labeled` print as is: Route Distinguisher, then prefix
    // (IPv4 before IPv6, then address, then length) for VPN, and prefix alone
    // for labeled unicast.
    let mut walked = Vec::new();
    let mut request = proto::ListVpnRibRoutesRequest {
        view: proto::FamilyRouteView::Best as i32,
        page_size: 3,
        ..Default::default()
    };
    loop {
        let page = service
            .list_vpn_rib_routes(Request::new(request.clone()))
            .await
            .unwrap()
            .into_inner();
        walked.extend(
            page.routes
                .into_iter()
                .map(|route| (route.route_distinguisher_str, route.prefix)),
        );
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    assert_eq!(
        walked,
        [
            ("65000:99", "2001:db8:900::/64"),
            ("65000:100", "10.9.0.0/16"),
            ("65000:100", "2001:db8:100::/64"),
            ("65000:100", "2001:db8:100:0:1::/80"),
        ]
        .map(|(rd, prefix)| (rd.to_string(), prefix.to_string()))
    );
    let mut walked = Vec::new();
    let mut request = proto::ListLabeledRibRoutesRequest {
        view: proto::FamilyRouteView::Best as i32,
        page_size: 3,
        ..Default::default()
    };
    loop {
        let page = service
            .list_labeled_rib_routes(Request::new(request.clone()))
            .await
            .unwrap()
            .into_inner();
        walked.extend(page.routes.into_iter().map(|route| route.prefix));
        if page.next_page_token.is_empty() {
            break;
        }
        request.page_token = page.next_page_token;
    }
    assert_eq!(
        walked,
        [
            "10.9.0.0/16",
            "2001:db8:100::/48",
            "2001:db8:200::/64",
            "2001:db8:200:0:1::/80",
        ]
    );
    drop(service);
    drop(tx);
    drop(query_tx);
    actor.await.unwrap();
}

#[tokio::test]
async fn evpn_peer_filter_acknowledgement_preserves_unfiltered_calls() {
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let (route, ..) = non_unicast_routes(peer);
    let (tx, mut rx) = mpsc::channel(8);
    let service = RibService::new(tx);
    let actor = tokio::spawn(async move {
        for _ in 0..8 {
            let Some(RibUpdate::QueryEvpnRoutesPage { reply, .. }) = rx.recv().await else {
                panic!("expected EVPN page");
            };
            reply
                .send(Ok(rustbgpd_rib::EvpnRoutePage {
                    peer_scope: rustbgpd_rib::PeerScope::default(),
                    routes: vec![route.clone()],
                    total: 1,
                    has_more: false,
                    version: RoutePageVersion {
                        epoch: 1,
                        generation: 2,
                    },
                }))
                .unwrap();
        }
    });
    for advertised in [false, true] {
        for (mac, esi, vni, expected) in [
            ("", "", None, None),
            ("00:11:22:33:44:55", "", None, Some("mac,esi,vni")),
            (
                "",
                "00:01:02:03:04:05:06:07:08:09",
                None,
                Some("mac,esi,vni"),
            ),
            ("", "", Some(0), Some("mac,esi,vni")),
        ] {
            let request = Request::new(proto::ListPeerEvpnRoutesRequest {
                neighbor_address: if advertised {
                    "192.0.2.2".into()
                } else {
                    peer.to_string()
                },
                mac_filter: mac.into(),
                esi_filter: esi.into(),
                vni_filter: vni,
                ..Default::default()
            });
            let response = if advertised {
                service.list_advertised_evpn_routes(request).await
            } else {
                service.list_received_evpn_routes(request).await
            }
            .unwrap();
            assert_eq!(
                response
                    .metadata()
                    .get("x-rustbgpd-evpn-peer-filters")
                    .map(|v| v.to_str().unwrap()),
                expected
            );
            assert_eq!(response.into_inner().total_count, 1);
        }
    }
    actor.await.unwrap();
}

#[tokio::test]
async fn evpn_peer_raw_rd_filter_changes_reject_foreign_continuation() {
    let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let (route, ..) = non_unicast_routes(peer.addr());
    let raw_type0 = "0x0000fde800000064";
    let raw_type2 = "0x00020000fde80064";
    let type0 = parse_family_rd(raw_type0).unwrap().unwrap();
    let type2 = parse_family_rd(raw_type2).unwrap().unwrap();
    assert_eq!(type0.to_string(), type2.to_string());
    assert_ne!(type0, type2);
    let (filter0, identity0) = peer_evpn_filter(3, raw_type0, "", "", None).unwrap();
    let (filter2, identity2) = peer_evpn_filter(3, raw_type2, "", "", None).unwrap();
    assert!(filter0.unwrap()(&route));
    assert!(!filter2.unwrap()(&route));
    assert_ne!(identity0, identity2);
    let (tx, mut rx) = mpsc::channel(1);
    let service = RibService::new(tx);
    for advertised in [false, true] {
        let scope = if advertised {
            RouteQueryScope::Advertised { peer }
        } else {
            RouteQueryScope::Received { peer: Some(peer) }
        };
        let token = encode_evpn_page_token(
            scope,
            &identity0,
            &route,
            &PeerScope::default(),
            RoutePageVersion {
                epoch: 1,
                generation: 2,
            },
        )
        .unwrap();
        let request = proto::ListPeerEvpnRoutesRequest {
            neighbor_address: peer.to_string(),
            rd_filter: raw_type0.into(),
            route_type_filter: 3,
            page_token: token,
            ..Default::default()
        };
        for changed in [
            proto::ListPeerEvpnRoutesRequest {
                rd_filter: raw_type2.into(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                mac_filter: "00:01:02:03:04:05".into(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                esi_filter: "00:01:02:03:04:05:06:07:08:09".into(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                vni_filter: Some(100),
                ..request.clone()
            },
        ] {
            let result = if advertised {
                service
                    .list_advertised_evpn_routes(Request::new(changed))
                    .await
            } else {
                service
                    .list_received_evpn_routes(Request::new(changed))
                    .await
            };
            assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
        }
    }
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the actor and API checks keep combined filter negatives and source identity visible for both peer directions"
)]
async fn evpn_peer_pages_apply_mac_esi_vni_filters_and_preserve_source() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, ExtendedCommunity, MacAddress,
        MplsLabel,
    };
    let source = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (mut route, ..) = non_unicast_routes(source.addr());
    let mac = MacAddress([0, 1, 2, 3, 4, 5]);
    let esi = EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    route.route = EvpnRoute::MacIp(EvpnMacIp {
        rd: parse_family_rd("0x00020000fde80064").unwrap().unwrap(),
        esi,
        ethernet_tag: EthernetTagId(0),
        mac,
        ip: None,
        label1: MplsLabel::new(101),
        label2: Some(MplsLabel::new(202)),
    });
    route.attributes = AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
        ExtendedCommunity::bgp_encapsulation(8),
    ])]);
    let (tx, mut rx) = mpsc::channel(8);
    let service = RibService::new(tx);
    let actor = tokio::spawn(async move {
        for scope_expected in [
            RouteQueryScope::Received { peer: Some(source) },
            RouteQueryScope::Advertised { peer: destination },
        ] {
            let Some(RibUpdate::QueryEvpnRoutesPage {
                scope,
                filter,
                reply,
                ..
            }) = rx.recv().await
            else {
                panic!("expected peer EVPN page");
            };
            assert_eq!(scope, scope_expected);
            let filter = filter.unwrap();
            assert!(filter(&route));
            let mut wrong = route.clone();
            let EvpnRoute::MacIp(mac_ip) = &mut wrong.route else {
                unreachable!()
            };
            mac_ip.mac.0[5] = 6;
            assert!(!filter(&wrong));
            let mut wrong = route.clone();
            let EvpnRoute::MacIp(mac_ip) = &mut wrong.route else {
                unreachable!()
            };
            mac_ip.esi.0[9] = 10;
            assert!(!filter(&wrong));
            let mut wrong = route.clone();
            wrong.attributes = AttrSet::new(Vec::new());
            assert!(!filter(&wrong), "a raw MPLS label is not a VXLAN VNI");
            reply
                .send(Ok(rustbgpd_rib::EvpnRoutePage {
                    peer_scope: rustbgpd_rib::PeerScope::default(),
                    routes: vec![route.clone()],
                    total: 1,
                    has_more: false,
                    version: RoutePageVersion {
                        epoch: 1,
                        generation: 2,
                    },
                }))
                .unwrap();
        }
    });
    for advertised in [false, true] {
        let neighbor = if advertised { destination } else { source };
        let request = proto::ListPeerEvpnRoutesRequest {
            neighbor_address: neighbor.to_string(),
            route_type_filter: 2,
            rd_filter: "0x00020000fde80064".into(),
            mac_filter: mac.to_string(),
            esi_filter: esi.to_string(),
            vni_filter: Some(202),
            ..Default::default()
        };
        for bad in [
            proto::ListPeerEvpnRoutesRequest {
                mac_filter: "bad".into(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                esi_filter: "bad".into(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                vni_filter: Some(1 << 24),
                ..request.clone()
            },
        ] {
            let error = if advertised {
                service.list_advertised_evpn_routes(Request::new(bad)).await
            } else {
                service.list_received_evpn_routes(Request::new(bad)).await
            }
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
        }
        let response = if advertised {
            service
                .list_advertised_evpn_routes(Request::new(request))
                .await
        } else {
            service
                .list_received_evpn_routes(Request::new(request))
                .await
        }
        .unwrap()
        .into_inner();
        assert_eq!(response.total_count, 1);
        assert_eq!(response.routes[0].peer_address, source.to_string());
        assert_eq!(response.next_page_token, "");
    }
    actor.await.unwrap();
}

#[tokio::test]
async fn vpn_pages_preserve_raw_rd_identity_across_continuation_and_filtering() {
    let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let (_, _, mut first, _, _) = non_unicast_routes(peer.addr());
    first.nlri.route_distinguisher =
        rustbgpd_wire::RouteDistinguisher([0, 2, 0, 0, 0xfd, 0xe8, 0, 100]);
    let mut second = first.clone();
    second.nlri.route_distinguisher.0[7] = 101;
    let (tx, rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let actor = tokio::spawn(manager.run());
    let _outbound = register_peer(&tx, peer, 1).await;
    tx.send(RibUpdate::VpnRoutesReceived {
        peer,
        session_id: 1,
        announced: vec![second.clone(), first.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let svc = RibService::new(tx.clone());
    let request = proto::ListVpnRibRoutesRequest {
        view: proto::FamilyRouteView::Received as i32,
        neighbor_address: peer.to_string(),
        page_size: 1,
        ..Default::default()
    };
    let page = svc
        .list_vpn_rib_routes(Request::new(request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 2);
    assert_eq!(
        page.routes[0].route_distinguisher,
        first.nlri.route_distinguisher.0
    );
    assert_ne!(page.next_page_token, "");
    let mut continuation = request.clone();
    continuation.page_token = page.next_page_token;
    let page = svc
        .list_vpn_rib_routes(Request::new(continuation))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.routes.len(), 1);
    assert_eq!(
        page.routes[0].route_distinguisher,
        second.nlri.route_distinguisher.0
    );
    assert!(
        page.next_page_token.is_empty(),
        "continuation must finish without repeating rows"
    );
    for (rd, expected) in [("0x00020000fde80064", 1), ("65000:100", 0)] {
        let mut filtered = request.clone();
        filtered.rd_filter = rd.into();
        let page = svc
            .list_vpn_rib_routes(Request::new(filtered))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(page.total_count, expected);
        if expected == 1 {
            assert_eq!(
                page.routes[0].route_distinguisher,
                first.nlri.route_distinguisher.0
            );
        }
    }
    drop(svc);
    drop(tx);
    drop(query_tx);
    actor.await.unwrap();
}

#[tokio::test]
async fn raw_page_filters_preserve_rd_and_rt_encoding_and_reject_malformed_hex() {
    let peer = "192.0.2.1".parse().unwrap();
    let (mut route, ..) = non_unicast_routes(peer);
    let raw = "0x00020000fde80064";
    let rd = parse_family_rd(raw).unwrap().unwrap();
    assert_eq!(rd.to_string(), "65000:100");
    let EvpnRoute::Imet(ref mut imet) = route.route else {
        unreachable!()
    };
    imet.rd = rd;
    let request = proto::ListBestEvpnRoutesRequest {
        rd_filter: raw.into(),
        ..Default::default()
    };
    let (filter, raw_identity) = evpn_loc_filter(&no_rib(), &request, None).await.unwrap();
    assert!(filter.unwrap()(&route));
    let (_, text_identity) = evpn_loc_filter(
        &no_rib(),
        &proto::ListBestEvpnRoutesRequest {
            rd_filter: "65000:100".into(),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap();
    assert_ne!(
        raw_identity, text_identity,
        "same display must not merge typed filters"
    );
    let version = RoutePageVersion {
        epoch: 1,
        generation: 2,
    };
    let token = encode_evpn_page_token(
        RouteQueryScope::Best,
        &raw_identity,
        &route,
        &PeerScope::default(),
        version,
    )
    .unwrap();
    let (tx, _rx) = mpsc::channel(1);
    let svc = RibService::new(tx);
    assert_eq!(
        svc.list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest {
            rd_filter: "65000:100".into(),
            page_token: token,
            ..Default::default()
        }))
        .await
        .unwrap_err()
        .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        parse_family_route_target("0x02020000fde80064").unwrap(),
        Some(0x0202_0000_fde8_0064)
    );
    assert_ne!(
        parse_family_route_target("RT:65000:100").unwrap(),
        parse_family_route_target("0x02020000fde80064").unwrap()
    );
    // Any /96 membership the list prints can select itself, also when it is
    // not a Route Target.
    for (text, raw) in [
        ("0x00030000fde80064", 0x0003_0000_fde8_0064),
        ("0xffff0000fde80064", 0xffff_0000_fde8_0064),
    ] {
        assert_eq!(
            parse_family_route_target(text).unwrap(),
            Some(raw),
            "{text}"
        );
    }
    for invalid in ["0xzz020000fde80064", "0x0202"] {
        assert!(parse_family_route_target(invalid).is_err(), "{invalid}");
    }
    assert!(parse_family_rd("0x00").is_err());
}

#[tokio::test]
async fn rtc_raw_target_filter_matches_only_the_exact_full_wire_membership() {
    let peer = "192.0.2.1".parse().unwrap();
    let (_, _, _, _, mut route) = non_unicast_routes(peer);
    route.nlri.prefix_len = 96;
    route.nlri.route_target_bits = 0x0202_0000_fde8_0064;
    let (tx, mut rx) = mpsc::channel(1);
    let svc = RibService::new(tx);
    let task = tokio::spawn(async move {
        let Some(RibUpdate::QueryRtcRoutesPage { filter, reply, .. }) = rx.recv().await else {
            panic!("expected RTC page");
        };
        let filter = filter.unwrap();
        assert!(filter(&route));
        let mut wrong_type = route.clone();
        wrong_type.nlri.route_target_bits = 0x0002_fde8_0000_0064;
        assert!(
            !filter(&wrong_type),
            "equal display is not equal target bytes"
        );
        let mut partial = route.clone();
        partial.nlri.prefix_len = 80;
        assert!(!filter(&partial));
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: vec![route],
                total: 1,
                has_more: false,
                version: RoutePageVersion {
                    epoch: 1,
                    generation: 2,
                },
            }))
            .unwrap();
    });
    let page = svc
        .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
            view: proto::FamilyRouteView::Received as i32,
            neighbor_address: peer.to_string(),
            route_target_filter: "0x02020000fde80064".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(page.total_count, 1);
    assert_eq!(page.routes[0].route_target, "0x02020000fde80064");
    task.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one typed route fixture follows filter validation, page response and invalidated continuation"
)]
async fn evpn_loc_filters_and_page_scope_are_applied_before_materialization() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, ExtendedCommunity, MacAddress,
        MplsLabel,
    };
    let source: IpAddr = "192.0.2.1".parse().unwrap();
    let (mut route, ..) = non_unicast_routes(source);
    let mac = MacAddress([0, 1, 2, 3, 4, 5]);
    let esi = EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    route.route = EvpnRoute::MacIp(EvpnMacIp {
        rd: "65000:100".parse().unwrap(),
        esi,
        ethernet_tag: EthernetTagId(0),
        mac,
        ip: None,
        label1: MplsLabel::new(101),
        label2: Some(MplsLabel::new(202)),
    });
    route.attributes = AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
        ExtendedCommunity::bgp_encapsulation(8),
    ])]);
    let req = proto::ListBestEvpnRoutesRequest {
        route_type_filter: 2,
        source_peer_filter: source.to_string(),
        rd_filter: "65000:100".into(),
        mac_filter: mac.to_string(),
        esi_filter: esi.to_string(),
        vni_filter: Some(202),
        page_size: 1,
        ..Default::default()
    };
    let (filter, identity) = evpn_loc_filter(&no_rib(), &req, None).await.unwrap();
    assert!(filter.as_ref().unwrap()(&route));
    let mut wrong = route.clone();
    wrong.attributes = AttrSet::new(Vec::new());
    assert!(
        !filter.as_ref().unwrap()(&wrong),
        "MPLS label cannot satisfy a VNI filter"
    );
    let mut wrong = route.clone();
    wrong.peer = PeerId::from_addr("192.0.2.2".parse().unwrap());
    assert!(!filter.as_ref().unwrap()(&wrong));
    for changed in [
        proto::ListBestEvpnRoutesRequest {
            vni_filter: Some(999),
            ..req.clone()
        },
        proto::ListBestEvpnRoutesRequest {
            mac_filter: "00:01:02:03:04:06".into(),
            ..req.clone()
        },
        proto::ListBestEvpnRoutesRequest {
            esi_filter: "00:01:02:03:04:05:06:07:08:0a".into(),
            ..req.clone()
        },
        proto::ListBestEvpnRoutesRequest {
            route_type_filter: 3,
            ..req.clone()
        },
    ] {
        assert!(!evpn_loc_filter(&no_rib(), &changed, None)
            .await
            .unwrap()
            .0
            .unwrap()(&route));
    }
    assert!(
        evpn_loc_filter(
            &no_rib(),
            &proto::ListBestEvpnRoutesRequest {
                mac_filter: "bad".into(),
                ..Default::default()
            },
            None
        )
        .await
        .is_err()
    );
    assert!(
        evpn_loc_filter(
            &no_rib(),
            &proto::ListBestEvpnRoutesRequest {
                esi_filter: "bad".into(),
                ..Default::default()
            },
            None
        )
        .await
        .is_err()
    );
    assert!(
        evpn_loc_filter(
            &no_rib(),
            &proto::ListBestEvpnRoutesRequest {
                vni_filter: Some(1 << 24),
                ..Default::default()
            },
            None
        )
        .await
        .is_err()
    );
    let (tx, mut rx) = mpsc::channel(1);
    let svc = RibService::new(tx);
    let task = tokio::spawn(async move {
        let Some(RibUpdate::QueryEvpnRoutesPage {
            scope,
            filter,
            page_size,
            after,
            reply,
            ..
        }) = rx.recv().await
        else {
            panic!("expected EVPN page");
        };
        assert_eq!(scope, RouteQueryScope::Best);
        assert_eq!(page_size, 1);
        assert!(after.is_none());
        assert!(filter.unwrap()(&route));
        reply
            .send(Ok(rustbgpd_rib::EvpnRoutePage {
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: vec![route],
                total: 2,
                has_more: true,
                version: RoutePageVersion {
                    epoch: 8,
                    generation: 9,
                },
            }))
            .unwrap();
    });
    let response = svc
        .list_best_evpn_routes(Request::new(req))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.routes.len(), 1);
    assert_eq!(response.total_count, 2);
    let cursor = decode_evpn_page_token(&response.next_page_token).unwrap();
    assert_eq!(cursor.scope, RouteQueryScope::Best);
    assert_eq!(cursor.query_identity, identity);
    assert_eq!(cursor.version.generation, 9);
    task.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one typed route fixture follows filter validation, page response and invalidated continuation"
)]
async fn vpn_family_page_response_filters_and_invalidation() {
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (_, _, route, _, _) = non_unicast_routes(peer);
    let (tx, mut rx) = mpsc::channel(1);
    let svc = RibService::new(tx);
    let task = tokio::spawn(async move {
        let Some(RibUpdate::QueryVpnRoutesPage {
            scope,
            filter,
            page_size,
            after,
            expected_version,
            reply,
        }) = rx.recv().await
        else {
            panic!("expected Vpn page");
        };
        assert_eq!(scope, RouteQueryScope::Advertised { peer: destination });
        assert_eq!(page_size, 1);
        assert!(after.is_none());
        assert!(expected_version.is_none());
        assert!(
            filter.as_ref().unwrap()(&route),
            "advertised destination must not filter source rows"
        );
        let mut wrong = route.clone();
        wrong.nlri.route_distinguisher = "65000:101".parse().unwrap();
        assert!(!filter.unwrap()(&wrong));
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: vec![route],
                total: 2,
                has_more: true,
                version: RoutePageVersion {
                    epoch: 1,
                    generation: 2,
                },
            }))
            .unwrap();
        let Some(RibUpdate::QueryVpnRoutesPage {
            after,
            expected_version,
            reply,
            ..
        }) = rx.recv().await
        else {
            panic!("expected continuation");
        };
        assert!(after.is_some());
        assert_eq!(expected_version.unwrap().generation, 2);
        reply.send(Err(RoutePageError::Invalidated)).unwrap();
    });
    let request = proto::ListVpnRibRoutesRequest {
        view: proto::FamilyRouteView::Advertised as i32,
        neighbor_address: destination.to_string(),
        page_size: 1,
        afi_safi: proto::AddressFamily::L3vpnIpv6Unicast as i32,
        prefix_filter: "2001:db8:100::".into(),
        prefix_filter_length: 64,
        rd_filter: "65000:100".into(),
        ..Default::default()
    };
    let response = svc
        .list_vpn_rib_routes(Request::new(request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.routes[0].peer_address, peer.to_string());
    assert_eq!(response.total_count, 2);
    let mut continuation = request.clone();
    continuation.page_token = response.next_page_token.clone();
    assert_eq!(
        svc.list_vpn_rib_routes(Request::new(continuation.clone()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Aborted
    );
    continuation.neighbor_address = peer.to_string();
    assert_eq!(
        svc.list_vpn_rib_routes(Request::new(continuation))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    for bad in [
        proto::ListVpnRibRoutesRequest {
            view: 99,
            ..request.clone()
        },
        proto::ListVpnRibRoutesRequest {
            neighbor_address: String::new(),
            ..request.clone()
        },
        proto::ListVpnRibRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            ..request.clone()
        },
        proto::ListVpnRibRoutesRequest {
            page_token: "malformed".into(),
            ..request.clone()
        },
    ] {
        assert_eq!(
            svc.list_vpn_rib_routes(Request::new(bad))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    task.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one typed route fixture follows filter validation, page response and invalidated continuation"
)]
async fn labeled_family_page_response_filters_and_invalidation() {
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (_, _, _, route, _) = non_unicast_routes(peer);
    let (tx, mut rx) = mpsc::channel(1);
    let svc = RibService::new(tx);
    let task = tokio::spawn(async move {
        let Some(RibUpdate::QueryLabeledRoutesPage {
            scope,
            filter,
            page_size,
            after,
            expected_version,
            reply,
        }) = rx.recv().await
        else {
            panic!("expected Labeled page");
        };
        assert_eq!(scope, RouteQueryScope::Advertised { peer: destination });
        assert_eq!(page_size, 1);
        assert!(after.is_none());
        assert!(expected_version.is_none());
        assert!(
            filter.as_ref().unwrap()(&route),
            "advertised destination must not filter source rows"
        );
        let mut wrong = route.clone();
        wrong.nlri.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:201::".parse().unwrap(), 64));
        assert!(!filter.unwrap()(&wrong));
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: vec![route],
                total: 2,
                has_more: true,
                version: RoutePageVersion {
                    epoch: 1,
                    generation: 2,
                },
            }))
            .unwrap();
        let Some(RibUpdate::QueryLabeledRoutesPage {
            after,
            expected_version,
            reply,
            ..
        }) = rx.recv().await
        else {
            panic!("expected continuation");
        };
        assert!(after.is_some());
        assert_eq!(expected_version.unwrap().generation, 2);
        reply.send(Err(RoutePageError::Invalidated)).unwrap();
    });
    let request = proto::ListLabeledRibRoutesRequest {
        view: proto::FamilyRouteView::Advertised as i32,
        neighbor_address: destination.to_string(),
        page_size: 1,
        afi_safi: proto::AddressFamily::Ipv6LabeledUnicast as i32,
        prefix_filter: "2001:db8:200::".into(),
        prefix_filter_length: 64,
        ..Default::default()
    };
    let response = svc
        .list_labeled_rib_routes(Request::new(request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.routes[0].peer_address, peer.to_string());
    assert_eq!(response.total_count, 2);
    let mut continuation = request.clone();
    continuation.page_token = response.next_page_token.clone();
    assert_eq!(
        svc.list_labeled_rib_routes(Request::new(continuation.clone()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Aborted
    );
    continuation.neighbor_address = peer.to_string();
    assert_eq!(
        svc.list_labeled_rib_routes(Request::new(continuation))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    for bad in [
        proto::ListLabeledRibRoutesRequest {
            view: 99,
            ..request.clone()
        },
        proto::ListLabeledRibRoutesRequest {
            neighbor_address: String::new(),
            ..request.clone()
        },
        proto::ListLabeledRibRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            ..request.clone()
        },
        proto::ListLabeledRibRoutesRequest {
            page_token: "malformed".into(),
            ..request.clone()
        },
    ] {
        assert_eq!(
            svc.list_labeled_rib_routes(Request::new(bad))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    task.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one typed route fixture follows filter validation, page response and invalidated continuation"
)]
async fn rtc_family_page_response_filters_and_invalidation() {
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (_, _, _, _, route) = non_unicast_routes(peer);
    let (tx, mut rx) = mpsc::channel(1);
    let svc = RibService::new(tx);
    let task = tokio::spawn(async move {
        let Some(RibUpdate::QueryRtcRoutesPage {
            scope,
            filter,
            page_size,
            after,
            expected_version,
            reply,
        }) = rx.recv().await
        else {
            panic!("expected Rtc page");
        };
        assert_eq!(scope, RouteQueryScope::Advertised { peer: destination });
        assert_eq!(page_size, 1);
        assert!(after.is_none());
        assert!(expected_version.is_none());
        assert!(
            filter.as_ref().unwrap()(&route),
            "advertised destination must not filter source rows"
        );
        let mut wrong = route.clone();
        wrong.nlri.origin_as = 65001;
        assert!(!filter.unwrap()(&wrong));
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: vec![route],
                total: 2,
                has_more: true,
                version: RoutePageVersion {
                    epoch: 1,
                    generation: 2,
                },
            }))
            .unwrap();
        let Some(RibUpdate::QueryRtcRoutesPage {
            after,
            expected_version,
            reply,
            ..
        }) = rx.recv().await
        else {
            panic!("expected continuation");
        };
        assert!(after.is_some());
        assert_eq!(expected_version.unwrap().generation, 2);
        reply.send(Err(RoutePageError::Invalidated)).unwrap();
    });
    let request = proto::ListRtcRibRoutesRequest {
        view: proto::FamilyRouteView::Advertised as i32,
        neighbor_address: destination.to_string(),
        page_size: 1,
        origin_as_filter: Some(0),
        ..Default::default()
    };
    let response = svc
        .list_rtc_rib_routes(Request::new(request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.routes[0].peer_address, peer.to_string());
    assert_eq!(response.total_count, 2);
    let mut continuation = request.clone();
    continuation.page_token = response.next_page_token.clone();
    assert_eq!(
        svc.list_rtc_rib_routes(Request::new(continuation.clone()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Aborted
    );
    continuation.neighbor_address = peer.to_string();
    assert_eq!(
        svc.list_rtc_rib_routes(Request::new(continuation))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    for bad in [
        proto::ListRtcRibRoutesRequest {
            view: 99,
            ..request.clone()
        },
        proto::ListRtcRibRoutesRequest {
            neighbor_address: String::new(),
            ..request.clone()
        },
    ] {
        assert_eq!(
            svc.list_rtc_rib_routes(Request::new(bad))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    task.await.unwrap();
}

#[tokio::test]
async fn grouped_vpn_resync_refusal_is_failed_precondition() {
    let (tx, mut rx) = mpsc::channel(1);
    let svc = RibService::new(tx);
    let actor = tokio::spawn(async move {
        let Some(RibUpdate::QueryVpnRoutesPage { reply, .. }) = rx.recv().await else {
            panic!("expected VPN page");
        };
        reply.send(Err(RoutePageError::ResyncInProgress)).unwrap();
    });
    let error = svc
        .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
            view: proto::FamilyRouteView::Advertised as i32,
            neighbor_address: "192.0.2.1".into(),
            ..Default::default()
        }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert_eq!(
        error.message(),
        "advertised VPN state is resynchronizing; retry after export settles"
    );
    actor.await.unwrap();
}

fn bgpls_route_with_payload(peer: IpAddr, nlri_type: u16, payload: Vec<u8>) -> BgpLsRibRoute {
    let mut route = bgpls_test_routes(peer).remove(0);
    route.nlri = rustbgpd_wire::bgpls::BgpLsNlri {
        nlri_type: rustbgpd_wire::bgpls::BgpLsNlriType::from_u16(nlri_type),
        route_distinguisher: None,
        payload: payload.into(),
    };
    route
}

/// A real actor walk returns every selected BGP-LS row exactly once, in
/// identity order, through continuation tokens; a cursor carrying a
/// maximum-length opaque NLRI still continues.
#[tokio::test]
async fn bgpls_pages_walk_every_route_once_through_the_real_rib() {
    let first: IpAddr = "192.0.2.1".parse().unwrap();
    let second: IpAddr = "192.0.2.2".parse().unwrap();
    let mut routes = bgpls_test_routes(first);
    // Seven short rows put the maximum-length NLRI at the third page tail.
    for index in 0..7u8 {
        routes.push(bgpls_route_with_payload(first, 0xfde9, vec![index; 3]));
    }
    routes.push(bgpls_route_with_payload(
        first,
        0xfdea,
        vec![0x5a; usize::from(u16::MAX)],
    ));
    routes.push(bgpls_route_with_payload(first, 0xfdeb, vec![1]));
    let foreign = bgpls_route_with_payload(second, 0xfdec, vec![2]);
    let (tx, rx) = mpsc::channel(8);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let actor = tokio::spawn(manager.run());
    let mut outbound = Vec::new();
    for (peer, announced) in [(first, routes), (second, vec![foreign])] {
        outbound.push(register_peer(&tx, PeerId::from_addr(peer), 0).await);
        tx.send(RibUpdate::BgpLsRoutesReceived {
            peer: PeerId::from_addr(peer),
            session_id: 0,
            announced,
            withdrawn: vec![],
        })
        .await
        .unwrap();
    }
    let service = RibService::new(tx.clone());
    let request = proto::ListBgpLsRibRoutesRequest {
        view: proto::FamilyRouteView::Best as i32,
        source_peer_filter: first.to_string(),
        page_size: 3,
        ..Default::default()
    };
    let mut walked = Vec::new();
    let mut next = request.clone();
    loop {
        let page = service
            .list_bgp_ls_rib_routes(Request::new(next.clone()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(page.total_count, 11);
        assert!(page.routes.len() <= 3);
        walked.extend(page.routes.into_iter().map(|route| {
            assert_eq!(route.peer_address, first.to_string());
            (
                route.afi_safi,
                route.nlri_type,
                route.route_distinguisher,
                route.payload,
            )
        }));
        if page.next_page_token.is_empty() {
            break;
        }
        next.page_token = page.next_page_token;
    }
    assert_eq!(walked.len(), 11);
    let mut sorted = walked.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(walked, sorted, "rows must be unique and in identity order");
    assert_eq!(walked[10].0, proto::AddressFamily::BgpLsVpn as i32);
    assert_eq!(walked[8].3.len(), usize::from(u16::MAX));

    let vpn_only = service
        .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
            afi_safi: proto::AddressFamily::BgpLsVpn as i32,
            nlri_type_filter: 0xfde8,
            ..request.clone()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(vpn_only.total_count, 1);
    assert_eq!(vpn_only.next_page_token, "");
    let received = service
        .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
            view: proto::FamilyRouteView::Received as i32,
            neighbor_address: second.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(received.total_count, 1);
    assert_eq!(received.routes[0].peer_address, second.to_string());
    drop((service, tx));
    actor.await.unwrap();
}

/// Altered, foreign, oversized and malformed BGP-LS tokens are rejected
/// before they reach the RIB actor.
#[tokio::test]
async fn bgpls_page_tokens_reject_forgery_and_foreign_queries() {
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let route = bgpls_test_routes(peer).remove(1);
    let scope = RouteQueryScope::Best;
    let identity = family_query_identity("bgpls", "None:None:0");
    let key = encode_bgpls_page_key(&route, &PeerScope::default());
    let token = encode_family_page_token(
        scope,
        &identity,
        &key,
        RoutePageVersion {
            epoch: 1,
            generation: 2,
        },
    );
    let (size, after, version) = family_page_params_within(
        u32::MAX,
        &token,
        scope,
        &identity,
        BGPLS_PAGE_TOKEN_MAX_LEN,
        parse_bgpls_page_key,
    )
    .unwrap();
    assert_eq!(size, 1000);
    assert_eq!(version.unwrap().generation, 2);
    let after = after.unwrap();
    assert_eq!(after.0, BgpLsFamily::LinkStateVpn);
    assert_eq!(after.2, route.nlri.route_distinguisher);
    assert_eq!(after.3, route.nlri.payload);
    for bad in [
        "linkstate~fde8~-~aabbcc~192.0.2.1",
        "linkstate~fde8~0000fde800000064~aabbcc~192.0.2.1~0",
        "linkstate_vpn~fde8~-~aabbcc~192.0.2.1~0",
        "linkstate~fde8~-~aabbc~192.0.2.1~0",
        "linkstate~fde~-~aabbcc~192.0.2.1~0",
        "other~fde8~-~aabbcc~192.0.2.1~0",
    ] {
        assert!(parse_bgpls_page_key(bad).is_err(), "{bad}");
    }

    let (tx, mut rx) = mpsc::channel(1);
    let service = RibService::new(tx);
    let request = proto::ListBgpLsRibRoutesRequest {
        view: proto::FamilyRouteView::Best as i32,
        page_token: token.clone(),
        ..Default::default()
    };
    let foreign = encode_family_page_token(
        scope,
        &family_query_identity("vpn", "None:None:0"),
        &key,
        RoutePageVersion::default(),
    );
    for bad in [
        token.replacen("aabbcc", "aabbcd", 1),
        format!("{token}0"),
        "garbage".to_string(),
        "x".repeat(BGPLS_PAGE_TOKEN_MAX_LEN + 1),
        foreign,
    ] {
        assert_eq!(
            service
                .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                    page_token: bad,
                    ..request.clone()
                }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    for bad in [
        proto::ListBgpLsRibRoutesRequest {
            nlri_type_filter: 1,
            ..request.clone()
        },
        proto::ListBgpLsRibRoutesRequest {
            afi_safi: proto::AddressFamily::BgpLs as i32,
            ..request.clone()
        },
        proto::ListBgpLsRibRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            page_token: String::new(),
            ..request.clone()
        },
    ] {
        assert_eq!(
            service
                .list_bgp_ls_rib_routes(Request::new(bad))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    assert!(
        rx.try_recv().is_err(),
        "rejections must not reach the actor"
    );
}

/// One IS-IS Link NLRI route `local -> remote` with an IGP metric and an
/// optional Link Local/Remote Identifier (TLV 258) separating parallel links.
fn topology_link_route(peer: IpAddr, local: u8, remote: u8, link_id: Option<u8>) -> BgpLsRibRoute {
    use rustbgpd_wire::{BgpLsTlv, encode_bgpls_tlvs};
    let encode = |tlvs: &[BgpLsTlv]| {
        let mut bytes = Vec::new();
        encode_bgpls_tlvs(tlvs, &mut bytes).unwrap();
        bytes::Bytes::from(bytes)
    };
    let node = |id: u8| {
        encode(&[
            BgpLsTlv::new(
                rustbgpd_wire::BGP_LS_TLV_AUTONOMOUS_SYSTEM,
                bytes::Bytes::from_static(&[0, 0, 0xfc, 0]),
            ),
            BgpLsTlv::new(
                rustbgpd_wire::BGP_LS_TLV_IGP_ROUTER_ID,
                bytes::Bytes::from(vec![0, 0, 0, 0, 0, id]),
            ),
        ])
    };
    let mut tlvs = vec![
        BgpLsTlv::new(
            rustbgpd_wire::BGP_LS_TLV_LOCAL_NODE_DESCRIPTORS,
            node(local),
        ),
        BgpLsTlv::new(
            rustbgpd_wire::BGP_LS_TLV_REMOTE_NODE_DESCRIPTORS,
            node(remote),
        ),
    ];
    if let Some(id) = link_id {
        tlvs.push(BgpLsTlv::new(
            258,
            bytes::Bytes::from(vec![0, 0, 0, id, 0, 0, 0, id]),
        ));
    }
    let mut payload = vec![2_u8];
    payload.extend_from_slice(&0_u64.to_be_bytes());
    payload.extend_from_slice(&encode(&tlvs));
    let metric = encode(&[BgpLsTlv::new(
        rustbgpd_wire::BGP_LS_TLV_IGP_METRIC,
        bytes::Bytes::from_static(&[0, 0, 10]),
    )]);
    let mut route = bgpls_test_routes(peer).remove(0);
    route.nlri = rustbgpd_wire::bgpls::BgpLsNlri {
        nlri_type: rustbgpd_wire::bgpls::BgpLsNlriType::Link,
        route_distinguisher: None,
        payload: payload.into(),
    };
    route.attributes = AttrSet::new(vec![rustbgpd_wire::PathAttribute::Unknown(
        rustbgpd_wire::RawAttribute {
            flags: 0x80,
            type_code: 29,
            data: metric,
        },
    )]);
    route
}

/// Real actor walks return every ORR node and link once in identity
/// order through continuation tokens, including two parallel links that
/// differ only in their Link NLRI, and follow BGP-LS changes between pages
/// while advancing the reported page version.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the topology mutation between the two real page reads"
)]
async fn orr_topology_pages_walk_every_element_once_through_the_real_rib() {
    let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let mut routes: Vec<_> = (1..=5)
        .map(|node| topology_link_route(peer.addr(), node, node % 5 + 1, None))
        .collect();
    routes.push(topology_link_route(peer.addr(), 1, 3, Some(1)));
    routes.push(topology_link_route(peer.addr(), 1, 3, Some(2)));
    let (tx, rx) = mpsc::channel(8);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let actor = tokio::spawn(manager.run());
    let _outbound = register_peer(&tx, peer, 0).await;
    tx.send(RibUpdate::BgpLsRoutesReceived {
        peer,
        session_id: 0,
        announced: routes,
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let service = RibService::new(tx.clone());

    let mut nodes = Vec::new();
    let mut node_versions = Vec::new();
    let mut node_mutated = false;
    let mut request = proto::ListOrrTopologyNodesRequest {
        page_size: 2,
        ..Default::default()
    };
    loop {
        let page = service
            .list_orr_topology_nodes(Request::new(request.clone()))
            .await
            .unwrap()
            .into_inner();
        node_versions.push(page.page_version.expect("nodes report page_version"));
        assert_eq!(page.total_count, if node_mutated { 6 } else { 5 });
        assert!(page.nodes.len() <= 2);
        nodes.extend(page.nodes.into_iter().map(|node| node.key));
        if page.next_page_token.is_empty() {
            break;
        }
        if !node_mutated {
            tx.send(RibUpdate::BgpLsRoutesReceived {
                peer,
                session_id: 0,
                announced: vec![topology_link_route(peer.addr(), 3, 6, None)],
                withdrawn: vec![],
            })
            .await
            .unwrap();
            node_mutated = true;
        }
        request.page_token = page.next_page_token;
    }
    assert!(node_versions.len() >= 2);
    assert_ne!(node_versions[0], *node_versions.last().unwrap());
    let mut sorted = nodes.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(nodes, sorted);
    assert_eq!(nodes.len(), 6);

    let mut links = Vec::new();
    let mut link_versions = Vec::new();
    let mut link_mutated = false;
    let mut request = proto::ListOrrTopologyLinksRequest {
        page_size: 1,
        ..Default::default()
    };
    loop {
        let page = service
            .list_orr_topology_links(Request::new(request.clone()))
            .await
            .unwrap()
            .into_inner();
        link_versions.push(page.page_version.expect("links report page_version"));
        assert_eq!(page.total_count, if link_mutated { 9 } else { 8 });
        links.extend(
            page.links
                .into_iter()
                .map(|link| (link.local_key, link.remote_key)),
        );
        if page.next_page_token.is_empty() {
            break;
        }
        if !link_mutated {
            tx.send(RibUpdate::BgpLsRoutesReceived {
                peer,
                session_id: 0,
                announced: vec![topology_link_route(peer.addr(), 2, 4, None)],
                withdrawn: vec![],
            })
            .await
            .unwrap();
            link_mutated = true;
        }
        request.page_token = page.next_page_token;
    }
    assert!(link_versions.len() >= 2);
    assert_ne!(link_versions[0], *link_versions.last().unwrap());
    assert_eq!(links.len(), 9, "parallel links are not skipped");
    assert!(links.windows(2).all(|pair| pair[0] <= pair[1]));
    let parallel = links
        .iter()
        .filter(|(local, remote)| local == &nodes[0] && remote == &nodes[2])
        .count();
    assert_eq!(parallel, 2);
    drop((service, tx));
    actor.await.unwrap();
}

/// Altered, foreign, oversized and malformed topology tokens, and a
/// signed link cursor that is not a Link NLRI, never reach the actor.
#[tokio::test]
async fn orr_topology_page_tokens_reject_forgery_and_foreign_queries() {
    let (tx, mut rx) = mpsc::channel(1);
    let service = RibService::new(tx);
    let scope = RouteQueryScope::Best;
    let version = RoutePageVersion {
        epoch: 1,
        generation: 2,
    };
    let nodes = family_query_identity("orr-nodes", "");
    let links = family_query_identity("orr-links", "");
    let node_token = encode_family_page_token(scope, &nodes, "02aabb", version);
    let link = topology_link_route("192.0.2.1".parse().unwrap(), 1, 2, None);
    let link_cursor = format!("-~{}", hex_octets(&link.nlri.payload));
    let link_token = encode_family_page_token(scope, &links, &link_cursor, version);
    let (_, after, _) = family_page_params_within(
        0,
        &link_token,
        scope,
        &links,
        BGPLS_PAGE_TOKEN_MAX_LEN,
        parse_orr_link_page_key,
    )
    .unwrap();
    let after = after.unwrap();
    assert_eq!(
        after.0,
        link.nlri.local_node_key().unwrap().as_bytes(),
        "the cursor re-derives the ordering key"
    );
    assert_eq!(after.1, link.nlri.remote_node_key().unwrap().as_bytes());

    let bad_nodes = [
        node_token.replacen("02aabb", "02aabc", 1),
        "garbage".to_string(),
        "x".repeat(BGPLS_PAGE_TOKEN_MAX_LEN + 1),
        encode_family_page_token(scope, &links, "02aabb", version),
        encode_family_page_token(scope, &nodes, "", version),
        encode_family_page_token(scope, &nodes, "0g", version),
    ];
    for token in bad_nodes {
        assert_eq!(
            service
                .list_orr_topology_nodes(Request::new(proto::ListOrrTopologyNodesRequest {
                    page_token: token,
                    ..Default::default()
                }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    let bad_links = [
        link_token.replacen('~', "~0", 1),
        node_token.clone(),
        encode_family_page_token(scope, &links, "-~02aabb", version),
        encode_family_page_token(scope, &links, "0102~00", version),
        encode_family_page_token(scope, &links, &link_cursor.replace('~', ""), version),
    ];
    for token in bad_links {
        assert_eq!(
            service
                .list_orr_topology_links(Request::new(proto::ListOrrTopologyLinksRequest {
                    page_token: token,
                    ..Default::default()
                }))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }
    assert!(
        rx.try_recv().is_err(),
        "rejections must not reach the actor"
    );
}

/// A continuation whose token names a neighbor deleted after its first page
/// is refused before the RIB is queried: the roster no longer resolves the
/// address to the token's peer handle, so the token's scope or filter
/// identity does not match. Unicast received pages, both EVPN peer pages and
/// source-filtered EVPN and VPN best pages answer alike.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture covers the unicast and both EVPN peer-scoped continuations"
)]
async fn peer_scoped_continuation_for_removed_neighbor_is_invalid_argument() {
    let address: IpAddr = "192.0.2.1".parse().unwrap();
    let peer = PeerId::from_addr(address);
    let (_publication, publication) = tokio::sync::watch::channel(None);
    let mut roster = crate::import_roster::test_support::publisher(
        vec![crate::import_roster::ImportRosterPeer {
            key: PeerKey::new(address, None, None),
            session_id: 1,
            publication,
            rib_peer: rustbgpd_transport::RibPeerSlot::assigned(peer),
        }],
        Vec::new(),
    );
    let (evpn, _, vpn, ..) = non_unicast_routes(address);
    let mut unicast = test_route(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
        Vec::new(),
    );
    unicast.peer = peer;
    let version = RoutePageVersion {
        epoch: 1,
        generation: 2,
    };
    let (tx, mut rx) = mpsc::channel(4);
    let actor = tokio::spawn(async move {
        let mut queries = 0;
        while let Some(update) = rx.recv().await {
            let update = match update {
                // The RIB keeps nothing for the removed neighbor.
                RibUpdate::QueryNeighborRibSnapshots { reply, .. } => {
                    reply
                        .send(rustbgpd_rib::NeighborRibSnapshotResponse {
                            snapshots: Vec::new(),
                            retained: Vec::new(),
                            comparison: None,
                            peer_scope: rustbgpd_rib::PeerScope::capture(),
                        })
                        .unwrap();
                    continue;
                }
                update => update,
            };
            queries += 1;
            match update {
                RibUpdate::QueryRoutesPage { reply, .. } => reply
                    .send(Ok(rustbgpd_rib::RoutePage {
                        routes: vec![unicast.clone()],
                        total: 2,
                        has_more: true,
                        version,
                        ..Default::default()
                    }))
                    .unwrap(),
                RibUpdate::QueryVpnRoutesPage { reply, .. } => reply
                    .send(Ok(rustbgpd_rib::RibRowsPage {
                        routes: vec![vpn.clone()],
                        total: 2,
                        has_more: true,
                        version,
                        peer_scope: rustbgpd_rib::PeerScope::default(),
                    }))
                    .unwrap(),
                RibUpdate::QueryEvpnRoutesPage { reply, .. } => reply
                    .send(Ok(rustbgpd_rib::EvpnRoutePage {
                        peer_scope: rustbgpd_rib::PeerScope::default(),
                        routes: vec![evpn.clone()],
                        total: 2,
                        has_more: true,
                        version,
                    }))
                    .unwrap(),
                _ => panic!("unexpected RIB update"),
            }
        }
        queries
    });
    let (peer_manager, _) = mpsc::channel(1);
    let service = RibService::new(tx.clone()).with_known_peer_queries(KnownPeerQueries {
        peer_manager,
        operator_lane: None,
        rib: tx,
        daemon_gate: crate::health_probe::DaemonGate::new(),
        roster: Some(roster.reader()),
    });
    let unicast_request = |page_token: String| {
        Request::new(proto::ListRoutesRequest {
            neighbor_address: address.to_string(),
            page_size: 1,
            page_token,
            ..Default::default()
        })
    };
    let evpn_request = |page_token: String| {
        Request::new(proto::ListPeerEvpnRoutesRequest {
            neighbor_address: address.to_string(),
            page_size: 1,
            page_token,
            ..Default::default()
        })
    };
    let unicast_token = service
        .list_received_routes(unicast_request(String::new()))
        .await
        .unwrap()
        .into_inner()
        .next_page_token;
    let received_token = service
        .list_received_evpn_routes(evpn_request(String::new()))
        .await
        .unwrap()
        .into_inner()
        .next_page_token;
    let advertised_token = service
        .list_advertised_evpn_routes(evpn_request(String::new()))
        .await
        .unwrap()
        .into_inner()
        .next_page_token;
    let best_evpn_request = |page_token: String| {
        Request::new(proto::ListBestEvpnRoutesRequest {
            source_peer_filter: address.to_string(),
            page_size: 1,
            page_token,
            ..Default::default()
        })
    };
    let source_filtered_vpn_request = |page_token: String| {
        Request::new(proto::ListVpnRibRoutesRequest {
            view: proto::FamilyRouteView::Best as i32,
            source_peer_filter: address.to_string(),
            page_size: 1,
            page_token,
            ..Default::default()
        })
    };
    let best_evpn_token = service
        .list_best_evpn_routes(best_evpn_request(String::new()))
        .await
        .unwrap()
        .into_inner()
        .next_page_token;
    let source_filtered_vpn_token = service
        .list_vpn_rib_routes(source_filtered_vpn_request(String::new()))
        .await
        .unwrap()
        .into_inner()
        .next_page_token;
    for token in [
        &unicast_token,
        &received_token,
        &advertised_token,
        &best_evpn_token,
        &source_filtered_vpn_token,
    ] {
        assert_ne!(token, "");
    }

    roster.publish(Vec::new(), Vec::new().into());
    for error in [
        service
            .list_received_routes(unicast_request(unicast_token))
            .await
            .unwrap_err(),
        service
            .list_received_evpn_routes(evpn_request(received_token))
            .await
            .unwrap_err(),
        service
            .list_advertised_evpn_routes(evpn_request(advertised_token))
            .await
            .unwrap_err(),
        service
            .list_best_evpn_routes(best_evpn_request(best_evpn_token))
            .await
            .unwrap_err(),
        service
            .list_vpn_rib_routes(source_filtered_vpn_request(source_filtered_vpn_token))
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
    }
    drop(service);
    assert_eq!(
        actor.await.unwrap(),
        5,
        "refused continuations never read routes"
    );
}

/// A continuation token is bound to each family's own filter fields:
/// changing any filter field of the same RPC, or presenting the token to
/// another bounded family RPC, is refused before the actor sees the request.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one mocked actor mints a real token for each bounded family and checks every filter field stays bound"
)]
async fn family_page_continuations_bind_each_family_filters() {
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let (evpn, mut bgpls_routes, vpn, labeled, rtc) = non_unicast_routes(peer);
    let bgpls_route = bgpls_routes.remove(0);
    let version = RoutePageVersion {
        epoch: 1,
        generation: 2,
    };
    let (tx, mut rx) = mpsc::channel(4);
    let actor = tokio::spawn(async move {
        let Some(RibUpdate::QueryVpnRoutesPage { reply, .. }) = rx.recv().await else {
            panic!("expected VPN page");
        };
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                routes: vec![vpn],
                total: 2,
                has_more: true,
                version,
                peer_scope: rustbgpd_rib::PeerScope::default(),
            }))
            .unwrap();
        let Some(RibUpdate::QueryLabeledRoutesPage { reply, .. }) = rx.recv().await else {
            panic!("expected labeled page");
        };
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                routes: vec![labeled],
                total: 2,
                has_more: true,
                version,
                peer_scope: rustbgpd_rib::PeerScope::default(),
            }))
            .unwrap();
        let Some(RibUpdate::QueryRtcRoutesPage { reply, .. }) = rx.recv().await else {
            panic!("expected RTC page");
        };
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                routes: vec![rtc],
                total: 2,
                has_more: true,
                version,
                peer_scope: rustbgpd_rib::PeerScope::default(),
            }))
            .unwrap();
        let Some(RibUpdate::QueryBgpLsRoutesPage { reply, .. }) = rx.recv().await else {
            panic!("expected BGP-LS page");
        };
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                routes: vec![bgpls_route],
                total: 2,
                has_more: true,
                version,
                peer_scope: rustbgpd_rib::PeerScope::default(),
            }))
            .unwrap();
        let Some(RibUpdate::QueryEvpnRoutesPage { reply, .. }) = rx.recv().await else {
            panic!("expected EVPN page");
        };
        reply
            .send(Ok(rustbgpd_rib::EvpnRoutePage {
                routes: vec![evpn],
                total: 2,
                has_more: true,
                version,
                peer_scope: rustbgpd_rib::PeerScope::default(),
            }))
            .unwrap();
    });
    let service = RibService::new(tx);
    let best = proto::FamilyRouteView::Best as i32;

    let vpn_request = proto::ListVpnRibRoutesRequest {
        view: best,
        page_size: 1,
        ..Default::default()
    };
    let vpn_page = service
        .list_vpn_rib_routes(Request::new(vpn_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(vpn_page.next_page_token, "");
    for changed in [
        proto::ListVpnRibRoutesRequest {
            rd_filter: "65000:100".into(),
            ..vpn_request.clone()
        },
        proto::ListVpnRibRoutesRequest {
            afi_safi: proto::AddressFamily::L3vpnIpv4Unicast as i32,
            ..vpn_request.clone()
        },
        proto::ListVpnRibRoutesRequest {
            prefix_filter: "2001:db8:100::".into(),
            prefix_filter_length: 64,
            ..vpn_request.clone()
        },
        proto::ListVpnRibRoutesRequest {
            prefix_filter: "2001:db8:100::".into(),
            prefix_filter_length: 64,
            longer_prefixes: true,
            ..vpn_request.clone()
        },
        proto::ListVpnRibRoutesRequest {
            source_peer_filter: "192.0.2.2".into(),
            ..vpn_request.clone()
        },
    ] {
        let request = proto::ListVpnRibRoutesRequest {
            page_token: vpn_page.next_page_token.clone(),
            ..changed
        };
        assert_eq!(
            service
                .list_vpn_rib_routes(Request::new(request))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    let labeled_request = proto::ListLabeledRibRoutesRequest {
        view: best,
        page_size: 1,
        ..Default::default()
    };
    let labeled_page = service
        .list_labeled_rib_routes(Request::new(labeled_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(labeled_page.next_page_token, "");
    for changed in [
        proto::ListLabeledRibRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv4LabeledUnicast as i32,
            ..labeled_request.clone()
        },
        proto::ListLabeledRibRoutesRequest {
            prefix_filter: "10.0.0.0".into(),
            prefix_filter_length: 24,
            ..labeled_request.clone()
        },
        proto::ListLabeledRibRoutesRequest {
            prefix_filter: "10.0.0.0".into(),
            prefix_filter_length: 24,
            longer_prefixes: true,
            ..labeled_request.clone()
        },
        proto::ListLabeledRibRoutesRequest {
            source_peer_filter: "192.0.2.2".into(),
            ..labeled_request.clone()
        },
    ] {
        let request = proto::ListLabeledRibRoutesRequest {
            page_token: labeled_page.next_page_token.clone(),
            ..changed
        };
        assert_eq!(
            service
                .list_labeled_rib_routes(Request::new(request))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    let rtc_request = proto::ListRtcRibRoutesRequest {
        view: best,
        page_size: 1,
        ..Default::default()
    };
    let rtc_page = service
        .list_rtc_rib_routes(Request::new(rtc_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(rtc_page.next_page_token, "");
    for changed in [
        proto::ListRtcRibRoutesRequest {
            route_target_filter: "65000:100".into(),
            ..rtc_request.clone()
        },
        proto::ListRtcRibRoutesRequest {
            origin_as_filter: Some(65000),
            ..rtc_request.clone()
        },
        proto::ListRtcRibRoutesRequest {
            source_peer_filter: "192.0.2.2".into(),
            ..rtc_request.clone()
        },
    ] {
        let request = proto::ListRtcRibRoutesRequest {
            page_token: rtc_page.next_page_token.clone(),
            ..changed
        };
        assert_eq!(
            service
                .list_rtc_rib_routes(Request::new(request))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    let bgpls_request = proto::ListBgpLsRibRoutesRequest {
        view: best,
        page_size: 1,
        ..Default::default()
    };
    let bgpls_page = service
        .list_bgp_ls_rib_routes(Request::new(bgpls_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(bgpls_page.next_page_token, "");
    for changed in [
        proto::ListBgpLsRibRoutesRequest {
            nlri_type_filter: 1,
            ..bgpls_request.clone()
        },
        proto::ListBgpLsRibRoutesRequest {
            afi_safi: proto::AddressFamily::BgpLsVpn as i32,
            ..bgpls_request.clone()
        },
        proto::ListBgpLsRibRoutesRequest {
            source_peer_filter: "192.0.2.2".into(),
            ..bgpls_request.clone()
        },
    ] {
        let request = proto::ListBgpLsRibRoutesRequest {
            page_token: bgpls_page.next_page_token.clone(),
            ..changed
        };
        assert_eq!(
            service
                .list_bgp_ls_rib_routes(Request::new(request))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    let evpn_request = proto::ListBestEvpnRoutesRequest {
        page_size: 1,
        ..Default::default()
    };
    let evpn_page = service
        .list_best_evpn_routes(Request::new(evpn_request.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_ne!(evpn_page.next_page_token, "");
    for changed in [
        proto::ListBestEvpnRoutesRequest {
            route_type_filter: 2,
            ..evpn_request.clone()
        },
        proto::ListBestEvpnRoutesRequest {
            rd_filter: "65000:100".into(),
            ..evpn_request.clone()
        },
        proto::ListBestEvpnRoutesRequest {
            source_peer_filter: "192.0.2.2".into(),
            ..evpn_request.clone()
        },
        proto::ListBestEvpnRoutesRequest {
            vni_filter: Some(100),
            ..evpn_request.clone()
        },
    ] {
        let request = proto::ListBestEvpnRoutesRequest {
            page_token: evpn_page.next_page_token.clone(),
            ..changed
        };
        assert_eq!(
            service
                .list_best_evpn_routes(Request::new(request))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    assert_eq!(
        service
            .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                view: best,
                page_token: vpn_page.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        service
            .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                view: best,
                page_token: vpn_page.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        service
            .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                view: best,
                page_token: vpn_page.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        service
            .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                view: best,
                page_token: bgpls_page.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        service
            .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                view: best,
                page_token: labeled_page.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        service
            .list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest {
                page_token: vpn_page.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        service
            .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                view: best,
                page_token: evpn_page.next_page_token.clone(),
                ..Default::default()
            }))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    actor.await.unwrap();
}

/// An advertised BGP-LS page carries each row's source peer, not the
/// destination named in the request.
#[tokio::test]
async fn bgpls_advertised_page_preserves_source_peer_address() {
    let source: IpAddr = "192.0.2.1".parse().unwrap();
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let route = bgpls_test_routes(source).remove(0);
    let (tx, mut rx) = mpsc::channel(1);
    let service = RibService::new(tx);
    let actor = tokio::spawn(async move {
        let Some(RibUpdate::QueryBgpLsRoutesPage { scope, reply, .. }) = rx.recv().await else {
            panic!("expected BGP-LS advertised page");
        };
        assert_eq!(scope, RouteQueryScope::Advertised { peer: destination });
        reply
            .send(Ok(rustbgpd_rib::RibRowsPage {
                routes: vec![route],
                total: 1,
                has_more: false,
                version: RoutePageVersion {
                    epoch: 1,
                    generation: 2,
                },
                peer_scope: rustbgpd_rib::PeerScope::default(),
            }))
            .unwrap();
    });
    let response = service
        .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
            view: proto::FamilyRouteView::Advertised as i32,
            neighbor_address: destination.to_string(),
            ..Default::default()
        }))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.total_count, 1);
    assert_eq!(response.routes[0].peer_address, source.to_string());
    actor.await.unwrap();
}

fn stable_evpn_nlris() -> [EvpnRoute; 6] {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnEadPerEs, EvpnEadPerEvi, EvpnEs, EvpnImet,
        EvpnIpPrefixRoute, EvpnIpPrefixValue, EvpnMacIp, Ipv4Prefix, MacAddress, MplsLabel,
    };
    let rd = "65000:100".parse().unwrap();
    let esi = EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let ethernet_tag = EthernetTagId(17);
    [
        EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd,
            esi,
            ethernet_tag: EthernetTagId::MAX_ET,
            label: MplsLabel::new(101),
        }),
        EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd,
            esi,
            ethernet_tag,
            label: MplsLabel::new(102),
        }),
        EvpnRoute::MacIp(EvpnMacIp {
            rd,
            esi,
            ethernet_tag,
            mac: MacAddress([2, 0, 0, 0, 0, 10]),
            ip: Some("192.0.2.12".parse().unwrap()),
            label1: MplsLabel::new(201),
            label2: Some(MplsLabel::new(202)),
        }),
        EvpnRoute::Imet(EvpnImet {
            rd,
            ethernet_tag,
            originator_ip: "2001:db8::13".parse().unwrap(),
        }),
        EvpnRoute::Es(EvpnEs {
            rd,
            esi,
            originator_ip: "2001:db8::14".parse().unwrap(),
        }),
        EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi,
            ethernet_tag,
            prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new("198.51.100.0".parse().unwrap(), 24)),
            gateway: "192.0.2.15".parse().unwrap(),
            label: MplsLabel::new(501),
        }),
    ]
}

#[tokio::test]
async fn stable_evpn_type_filters_select_only_that_type_in_each_view() {
    let source = PeerId::from_addr("192.0.2.1".parse().unwrap());
    let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (seed, ..) = non_unicast_routes(source.addr());
    let candidates = stable_evpn_nlris().map(|route| EvpnRibRoute {
        route,
        ..seed.clone()
    });
    let (tx, mut rx) = mpsc::channel(1);
    let service = RibService::new(tx);
    let scopes = [
        RouteQueryScope::Received { peer: Some(source) },
        RouteQueryScope::Advertised { peer: destination },
        RouteQueryScope::Best,
    ];
    let actor = tokio::spawn(async move {
        for expected_scope in scopes {
            for _ in 1..=5 {
                let Some(RibUpdate::QueryEvpnRoutesPage {
                    scope,
                    filter,
                    reply,
                    ..
                }) = rx.recv().await
                else {
                    panic!("expected EVPN page")
                };
                assert_eq!(scope, expected_scope);
                let routes: Vec<_> = candidates
                    .iter()
                    .filter(|route| filter.as_ref().is_none_or(|matches| matches(route)))
                    .cloned()
                    .collect();
                reply
                    .send(Ok(rustbgpd_rib::EvpnRoutePage {
                        total: routes.len() as u64,
                        routes,
                        ..Default::default()
                    }))
                    .unwrap();
            }
        }
    });
    for scope in scopes {
        for (route_type_filter, expected) in
            [(1, &[1, 1][..]), (2, &[2]), (3, &[3]), (4, &[4]), (5, &[5])]
        {
            let (routes, total) = match scope {
                RouteQueryScope::Best => {
                    let page = service
                        .list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest {
                            route_type_filter,
                            ..Default::default()
                        }))
                        .await
                        .unwrap()
                        .into_inner();
                    (page.routes, page.total_count)
                }
                RouteQueryScope::Received { peer: Some(peer) }
                | RouteQueryScope::Advertised { peer } => {
                    let req = Request::new(proto::ListPeerEvpnRoutesRequest {
                        neighbor_address: peer.to_string(),
                        route_type_filter,
                        ..Default::default()
                    });
                    let page = if matches!(scope, RouteQueryScope::Advertised { .. }) {
                        service.list_advertised_evpn_routes(req).await
                    } else {
                        service.list_received_evpn_routes(req).await
                    }
                    .unwrap()
                    .into_inner();
                    (page.routes, page.total_count)
                }
                RouteQueryScope::Received { peer: None } => unreachable!(),
            };
            assert_eq!(total, expected.len() as u64);
            assert_eq!(
                routes.iter().map(|r| r.route_type).collect::<Vec<_>>(),
                expected
            );
            assert!(routes.iter().all(|r| r.peer_address == "192.0.2.1"));
        }
    }
    actor.await.unwrap();
}

#[test]
fn stable_evpn_fields_keep_their_route_specific_values() {
    use rustbgpd_wire::ExtendedCommunity;
    let addr: IpAddr = "fe80::49".parse().unwrap();
    let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(addr, Some("swp49"), None));
    let peers = PeerScope::capture();
    let (mut row, ..) = non_unicast_routes(addr);
    row.peer = peer;
    row.next_hop = "2001:db8::99".parse().unwrap();
    row.attributes = AttrSet::new(vec![
        PathAttribute::AsPath(AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![65011, 65012]),
                AsPathSegment::AsSequence(vec![4_200_000_013]),
            ],
        }),
        PathAttribute::Communities(vec![0xfde8_000a]),
        PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::bgp_encapsulation(8)]),
    ]);
    let esi = "00:01:02:03:04:05:06:07:08:09";
    let expected = [
        (1, esi, "MAX_ET", "", "", "", "", 101, 0),
        (1, esi, "17", "", "", "", "", 102, 0),
        (
            2,
            esi,
            "17",
            "02:00:00:00:00:0a",
            "192.0.2.12",
            "",
            "",
            201,
            202,
        ),
        (3, "", "17", "", "2001:db8::13", "", "", 0, 0),
        (4, esi, "", "", "2001:db8::14", "", "", 0, 0),
        (
            5,
            esi,
            "17",
            "",
            "",
            "198.51.100.0/24",
            "192.0.2.15",
            501,
            0,
        ),
    ];
    for (route, fields) in stable_evpn_nlris().into_iter().zip(expected) {
        row.route = route;
        for flags in [(false, false), (true, false), (false, true)] {
            (row.is_stale, row.is_llgr_stale) = flags;
            let entry = evpn_route_to_proto_in(&row, &peers);
            assert_eq!(
                (
                    entry.route_type,
                    entry.esi.as_str(),
                    entry.ethernet_tag.as_str(),
                    entry.mac.as_str(),
                    entry.ip.as_str(),
                    entry.prefix.as_str(),
                    entry.gateway.as_str(),
                    entry.label,
                    entry.label2
                ),
                fields
            );
            assert_eq!(entry.rd, "65000:100");
            assert_eq!(entry.next_hop, "2001:db8::99");
            assert_eq!(entry.peer_address, "fe80::49");
            assert_eq!(entry.peer_interface, "swp49");
            assert_eq!(entry.as_path, [65011, 65012, 4_200_000_013]);
            assert_eq!(entry.communities, [0xfde8_000a]);
            assert_eq!(entry.extended_communities, [0x030c_0000_0000_0008]);
            assert_eq!(entry.tunnel_type, 8);
            assert_eq!((entry.stale, entry.llgr_stale), flags);
        }
    }
    assert!(peer.release());
}
