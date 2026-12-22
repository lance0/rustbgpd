//! Replies held across `RebindPeer`: an interface-only neighbor that learns
//! a new address after the RIB built a page must not move the page's rows
//! or its continuation cursor to the new address.

use super::*;

fn neighbor(addr: &str, interface: &str) -> PeerId {
    PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
        addr.parse().unwrap(),
        Some(interface),
    ))
}

async fn received_page(
    tx: &mpsc::Sender<RibUpdate>,
    after: Option<RouteQueryKey>,
    expected_version: Option<RoutePageVersion>,
) -> Result<RoutePage, RoutePageError> {
    let (reply, rx) = tokio::sync::oneshot::channel();
    tx.send(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope: RouteQueryScope::Received { peer: None },
        filter: None,
        after,
        expected_version,
        page_size: 1,
        reply,
    })
    .await
    .unwrap();
    rx.await.unwrap()
}

/// A route page converted after its source neighbor moved renders the
/// address the row had in the RIB turn that built the page, and its
/// continuation cursor names that address too, so the cursor keeps the
/// page's position. The continuation itself is refused: `RebindPeer`
/// advances the table version.
#[tokio::test]
async fn a_route_page_held_across_a_rebind_keeps_its_endpoint_and_cursor() {
    let (tx, rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        mpsc::channel(1).1,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let actor = tokio::spawn(manager.run());
    let moving = neighbor("fe80::1", "swp1");
    let staying = neighbor("fe80::5", "swp2");
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    let mut outbound = Vec::new();
    for (session_id, peer) in [(1, moving), (2, staying)] {
        outbound.push(super::family_pages::register_peer(&tx, peer, session_id).await);
        tx.send(RibUpdate::RoutesReceived {
            session_id,
            peer,
            announced: vec![Route {
                peer,
                ..test_route(prefix, vec![])
            }],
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
    let held = received_page(&tx, None, None).await.unwrap();
    assert!(held.has_more);
    assert_eq!(held.routes[0].peer, moving);

    tx.send(RibUpdate::RebindPeer {
        peer: moving,
        endpoint: rustbgpd_rib::PeerEndpoint::new("fe80::9".parse().unwrap(), Some("swp1")),
    })
    .await
    .unwrap();
    let fresh = received_page(&tx, None, None).await.unwrap();
    assert_eq!(
        fresh.routes[0].peer, staying,
        "the rebind purged the old rows"
    );

    let scope = RouteQueryScope::Received { peer: None };
    let identity = "0".repeat(64);
    let response = route_page_to_response(&held, scope, &identity, false, None);
    assert_eq!(response.routes[0].peer_address, "fe80::1");
    assert_eq!(response.routes[0].peer_interface, "");
    let cursor = decode_route_page_token(&response.next_page_token).unwrap();
    assert_eq!(
        cursor.after,
        (
            prefix,
            PageSource {
                addr: "fe80::1".parse().unwrap(),
                peer: moving
            },
            0
        )
    );
    assert!(matches!(
        received_page(&tx, Some(cursor.after), Some(cursor.version)).await,
        Err(RoutePageError::Invalidated)
    ));

    drop(tx);
    actor.await.unwrap();
    assert!(moving.release() && staying.release());
}

/// The family page rows and cursors (EVPN, BGP-LS, labeled, `FlowSpec`
/// selected and received; VPN and RTC format their cursors the same way)
/// resolve through the page's scope.
#[test]
fn family_page_rows_and_cursors_keep_the_endpoint_of_their_page() {
    let moving = neighbor("fe80::1", "swp1");
    let (mut evpn, mut bgpls, _, mut labeled, _) = non_unicast_routes("fe80::1".parse().unwrap());
    evpn.peer = moving;
    bgpls[0].peer = moving;
    labeled.peer = moving;
    let peers = PeerScope::capture();
    assert!(moving.rebind(rustbgpd_rib::PeerEndpoint::new(
        "fe80::9".parse().unwrap(),
        Some("swp1")
    )));
    assert_eq!(moving.to_string(), "fe80::9");

    assert_eq!(
        evpn_route_to_proto_in(&evpn, &peers).peer_address,
        "fe80::1"
    );
    assert_eq!(
        labeled_route_to_proto_in(&labeled, &peers).peer_address,
        "fe80::1"
    );
    assert_eq!(
        bgpls_route_to_proto_in(&bgpls[0], &peers).peer_address,
        "fe80::1"
    );
    assert!(encode_bgpls_page_key(&bgpls[0], &peers).contains("~fe80::1@"));
    let mut flowspec = flowspec_observation_route(vec![]);
    flowspec.peer = moving;
    assert_eq!(
        flowspec_route_to_proto_in(&flowspec, &peers).peer_address,
        "fe80::1"
    );
    let received = ReceivedFlowSpecRoute {
        route: flowspec.clone(),
        selected: true,
        validation: FlowSpecValidationStatus::Disabled,
        reason: None,
        pending: false,
        injection: None,
    };
    assert_eq!(
        received_flowspec_route_to_proto_in(&received, &peers)
            .route
            .unwrap()
            .peer_address,
        "fe80::1"
    );
    // A received row converts once and still equals the selected-row
    // conversion under the page's scope plus the received-row fields.
    let mut infeasible = received.clone();
    infeasible.route.path_id = 7;
    infeasible.route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
        PathAttribute::Communities(vec![0xFFFF_0001]),
    ]);
    infeasible.selected = false;
    infeasible.validation = FlowSpecValidationStatus::Infeasible;
    infeasible.reason = Some("unknown_neighbor_as");
    infeasible.pending = true;
    for row in [&received, &infeasible] {
        let expected = proto::ReceivedFlowSpecRouteEntry {
            route: Some(flowspec_route_to_proto_in(&row.route, &peers)),
            ..received_flowspec_route_to_proto(row)
        };
        assert_eq!(received_flowspec_route_to_proto_in(row, &peers), expected);
    }
    assert!(
        encode_flowspec_page_key(&flowspec, &peers)
            .unwrap()
            .contains("~fe80::1@")
    );
    let version = RoutePageVersion {
        epoch: 1,
        generation: 1,
    };
    let token =
        encode_evpn_page_token(RouteQueryScope::Best, "0:", &evpn, &peers, version).unwrap();
    let cursor = decode_evpn_page_token(&token).unwrap();
    assert_eq!(cursor.after.1.addr, "fe80::1".parse::<IpAddr>().unwrap());
    assert!(moving.release());
}

/// An explanation converted after its source neighbor moved names the
/// address the RIB explained, for the best route and every candidate.
#[test]
fn an_explanation_held_across_a_rebind_keeps_its_endpoints() {
    let moving = neighbor("fe80::1", "swp1");
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    let route = Route {
        peer: moving,
        ..test_route(prefix, vec![])
    };
    let explanation = rustbgpd_rib::ExplainBestPath {
        best_aspa_invalid_hop: None,
        peer_scope: PeerScope::capture(),
        prefix,
        best: Some(route.clone()),
        candidates: vec![rustbgpd_rib::BestPathCandidate {
            aspa_invalid_hop: None,
            route: Route {
                path_id: 2,
                ..route
            },
            vs_best_reason: rustbgpd_rib::BestPathReason::LowerPathId,
            vs_best_ordering: std::cmp::Ordering::Greater,
            advertised_path_id: 0,
            vs_best_detail: "path_id 2 > 0".to_string(),
            multipath: rustbgpd_rib::MultipathEligibility::None,
        }],
        peer: Some(moving),
        orr_vantage: None,
        add_path_send_max: 0,
        best_reason: Some(rustbgpd_rib::BestPathReason::LowerPathId),
        best_reason_detail: "path_id 0 < 2".to_string(),
    };
    assert!(moving.rebind(rustbgpd_rib::PeerEndpoint::new(
        "fe80::9".parse().unwrap(),
        Some("swp1")
    )));

    let response = explain_best_path_to_proto(explanation);
    assert_eq!(response.best_route.unwrap().peer_address, "fe80::1");
    assert_eq!(
        response.candidates[0].route.as_ref().unwrap().peer_address,
        "fe80::1"
    );
    assert_eq!(response.peer_address, "fe80::1");
    assert!(moving.release());
}

/// EVPN rows and every neighbor an EVPN explanation names tell two neighbors
/// on one link-local address apart, as of the RIB turn that built the reply.
#[tokio::test]
async fn evpn_replies_name_the_interface_of_link_local_neighbors() {
    let (tx, rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(
        rx,
        mpsc::channel(1).1,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let actor = tokio::spawn(manager.run());
    let peers = [neighbor("fe80::1", "eth0"), neighbor("fe80::1", "eth1")];
    let shared = non_unicast_routes("192.0.2.9".parse().unwrap()).0;
    let mut outbound = Vec::new();
    for (session_id, peer) in (1..).zip(peers) {
        outbound.push(super::family_pages::register_peer(&tx, peer, session_id).await);
        tx.send(RibUpdate::RoutesReceived {
            session_id,
            peer,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![EvpnRibRoute {
                peer,
                ..shared.clone()
            }],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }

    let (reply, held) = tokio::sync::oneshot::channel();
    tx.send(RibUpdate::ExplainEvpnRoute {
        key: shared.key(),
        received_from: Some(peers[1]),
        advertised_to: Some(peers[0]),
        srv6_argument_companion: None,
        reply,
    })
    .await
    .unwrap();
    let mut held = held.await.unwrap();
    held.srv6_argument = Some(rustbgpd_rib::update::ExplainSrv6Argument {
        companion_key: shared.key(),
        companion: held.received.clone(),
        scope: RouteQueryScope::Received {
            peer: Some(peers[1]),
        },
        status: rustbgpd_rib::update::Srv6ArgumentStatus::Unavailable,
        detail: String::new(),
        sid: None,
        association: "caller_selected",
    });
    let best = RibService::new(tx.clone())
        .list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest::default()))
        .await
        .unwrap()
        .into_inner();
    let source =
        |route: &proto::EvpnRouteEntry| (route.peer_address.clone(), route.peer_interface.clone());
    let scoped = |interface: &str| ("fe80::1".to_string(), interface.to_string());
    assert_eq!(
        best.routes.iter().map(source).collect::<Vec<_>>(),
        [scoped("eth0")]
    );
    let row = evpn_route_to_proto_in(held.received.as_ref().unwrap(), &PeerScope::capture());
    assert_eq!(source(&row), scoped("eth1"));
    let numbered = evpn_route_to_proto_in(&shared, &PeerScope::capture());
    assert_eq!(source(&numbered), ("192.0.2.9".into(), String::new()));

    // The reply keeps its own turn's endpoints when a neighbor moves.
    assert!(peers[1].rebind(rustbgpd_rib::PeerEndpoint::new(
        "fe80::9".parse().unwrap(),
        Some("eth9")
    )));
    let response = explain_evpn_to_proto(held, proto::EvpnRouteSelector::default(), None);
    assert_eq!(
        (response.received_from, response.received_from_interface),
        scoped("eth1")
    );
    assert_eq!(source(&response.received.unwrap()), scoped("eth1"));
    assert_eq!(source(&response.compared.unwrap()), scoped("eth1"));
    assert_eq!(source(&response.best.unwrap()), scoped("eth0"));
    assert_eq!(source(&response.selection_best.unwrap()), scoped("eth0"));
    let export = response.export.unwrap();
    assert_eq!((export.peer_address, export.peer_interface), scoped("eth0"));
    let argument = response.srv6_argument.unwrap();
    assert_eq!(
        (argument.scope_peer, argument.scope_peer_interface),
        scoped("eth1")
    );
    assert_eq!(source(&argument.companion.unwrap()), scoped("eth1"));

    drop(tx);
    actor.await.unwrap();
    assert!(peers[0].release() && peers[1].release());
}
