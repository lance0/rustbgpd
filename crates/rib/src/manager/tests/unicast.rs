use super::*;
use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::test_support::peer_v4;
use rustbgpd_policy::{
    NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
};

fn no_advertise_chain(peer_context: bool, add: bool) -> PolicyChain {
    let statement = PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Permit,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: peer_context
            .then_some(NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![65100],
                peer_groups: vec![],
            })
            .map(Into::into),
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications {
            communities_add: add
                .then_some(rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
                .into_iter()
                .collect(),
            communities_remove: (!add)
                .then_some(rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
                .into_iter()
                .collect(),
            ..RouteModifications::default()
        },
    };
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

pub(super) fn no_advertise_removal_chain(peer_context: bool) -> PolicyChain {
    no_advertise_chain(peer_context, false)
}

pub(super) fn no_advertise_addition_chain(peer_context: bool) -> PolicyChain {
    no_advertise_chain(peer_context, true)
}

pub(super) fn with_no_advertise(mut route: Route) -> Route {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
        ]));
    });
    route
}

fn with_partial_community(mut route: Route, community: u32) -> Route {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::CommunitiesPartial(vec![community]));
    });
    route
}

fn with_otc(mut route: Route, asn: u32) -> Route {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(asn));
    });
    route
}

fn with_partial_otc(mut route: Route, asn: u32) -> Route {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomerPartial(asn));
    });
    route
}

/// Apply every queued update to the receiver's wire, withdrawals first as
/// the transport sends them.
fn apply_unicast_updates(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    state: &mut HashMap<(Prefix, u32), Route>,
) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        for withdrawn in update.unicast_withdrawals().copied().collect::<Vec<_>>() {
            state.remove(&withdrawn);
        }
        for route in update.announce.iter() {
            state.insert((route.prefix, route.path_id), route.clone());
        }
    }
}

#[tokio::test]
async fn partial_communities_enforce_no_export_and_no_advertise() {
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.90".parse().unwrap());
    let source = PeerId::from_addr("198.51.100.90".parse().unwrap());
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 119, 0), 24);
    let plain = make_route(prefix, Ipv4Addr::new(198, 51, 100, 90));
    for community in [
        rustbgpd_wire::COMMUNITY_NO_EXPORT,
        rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
    ] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![plain.clone()],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        let _ = query_best_routes(&tx).await;
        let announced = out_rx
            .try_recv()
            .map(delivered)
            .expect("plain route is announced");
        assert_eq!(announced.announce.len(), 1);

        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![with_partial_community(plain.clone(), community)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        let _ = query_best_routes(&tx).await;
        let withdrawn = out_rx
            .try_recv()
            .map(delivered)
            .expect("Partial well-known community withdraws prior route");
        assert!(withdrawn.announce.is_empty());
        assert_eq!(
            withdrawn.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(prefix), 0)]
        );
    }

    drop(tx);
    handle.await.unwrap();
}

fn partial_community_export_policy(
    added_community: u32,
    added_extended: ExtendedCommunity,
    added_large: rustbgpd_wire::LargeCommunity,
) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                communities_add: vec![added_community],
                extended_communities_add: vec![added_extended],
                large_communities_add: vec![added_large],
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Deny,
    }])
}

fn assert_partial_community_export(
    advertised: &Route,
    communities: [u32; 2],
    extended: [ExtendedCommunity; 2],
    large: [rustbgpd_wire::LargeCommunity; 2],
) {
    assert!(matches!(
        advertised
            .attributes
            .iter()
            .find(|attr| attr.communities().is_some()),
        Some(PathAttribute::CommunitiesPartial(values)) if values == &communities
    ));
    assert!(matches!(
        advertised
            .attributes
            .iter()
            .find(|attr| attr.extended_communities().is_some()),
        Some(PathAttribute::ExtendedCommunitiesPartial(values)) if values == &extended
    ));
    assert!(matches!(
        advertised
            .attributes
            .iter()
            .find(|attr| attr.large_communities().is_some()),
        Some(PathAttribute::LargeCommunitiesPartial(values)) if values == &large
    ));

    let mut wire = Vec::new();
    rustbgpd_wire::attribute::encode_path_attributes(
        &advertised.attributes,
        &mut wire,
        true,
        false,
    )
    .unwrap();
    let assert_partial_frame = |type_code: u8, value: &[u8]| {
        let mut expected = vec![0xe0, type_code, u8::try_from(value.len()).unwrap()];
        expected.extend_from_slice(value);
        assert!(
            wire.windows(expected.len())
                .any(|window| window == expected),
            "missing Partial type {type_code} frame in {wire:02x?}"
        );
    };
    let communities_value = communities
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    assert_partial_frame(8, &communities_value);
    let extended_value = extended
        .into_iter()
        .flat_map(|value| value.as_u64().to_be_bytes())
        .collect::<Vec<_>>();
    assert_partial_frame(16, &extended_value);
    let large_value = large
        .into_iter()
        .flat_map(|value| {
            [value.global_admin, value.local_data1, value.local_data2]
                .into_iter()
                .flat_map(u32::to_be_bytes)
        })
        .collect::<Vec<_>>();
    assert_partial_frame(32, &large_value);
}

#[tokio::test]
async fn partial_community_attributes_survive_policy_update_group_and_wire_encoding() {
    let community = (65_000u32 << 16) | 0x0064;
    let added_community = (65_000u32 << 16) | 0x00c8;
    let extended = ExtendedCommunity::new(0x0002_FDE8_0000_0064);
    let added_extended = ExtendedCommunity::new(0x0002_FDE8_0000_00C8);
    let large = rustbgpd_wire::LargeCommunity::new(65_000, 1, 100);
    let added_large = rustbgpd_wire::LargeCommunity::new(65_000, 1, 200);
    let export_policy =
        partial_community_export_policy(added_community, added_extended, added_large);

    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.91".parse().unwrap());
    let source = PeerId::from_addr("198.51.100.91".parse().unwrap());
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: Some(export_policy),
        sendable_families: ipv4_sendable(),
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 120, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(198, 51, 100, 91));
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.extend([
            PathAttribute::CommunitiesPartial(vec![community]),
            PathAttribute::ExtendedCommunitiesPartial(vec![extended]),
            PathAttribute::LargeCommunitiesPartial(vec![large]),
        ]);
    });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    let update = out_rx
        .try_recv()
        .map(delivered)
        .expect("route is exported after policy");
    let advertised = update.announce.first().expect("one route announced");
    assert_partial_community_export(
        advertised,
        [community, added_community],
        [extended, added_extended],
        [large, added_large],
    );

    drop(tx);
    handle.await.unwrap();
}

async fn seed_three_dual_stack_candidates(
    tx: &mpsc::Sender<RibUpdate>,
) -> (Ipv4Prefix, Ipv6Prefix) {
    fn received(route: Route) -> RibUpdate {
        RibUpdate::RoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        }
    }

    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new("2001:db8:700::".parse().unwrap(), 48);
    for host in 1..=3 {
        let v4_route = make_route(v4, Ipv4Addr::new(10, 0, 0, host));
        tx.send(registering_peer_up(v4_route.peer, 0))
            .await
            .unwrap();
        tx.send(received(v4_route)).await.unwrap();
        let v6_route = make_v6_route(v6, format!("2001:db8:700::{host}").parse().unwrap());
        tx.send(registering_peer_up(v6_route.peer, 0))
            .await
            .unwrap();
        tx.send(received(v6_route)).await.unwrap();
    }
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(result.await.unwrap(), 2);
    (v4, v6)
}

/// Add-Path for IPv4 and IPv6 unicast at `limits`, in that order.
fn dual_stack_add_path_peer_up(
    peer: PeerId,
    session_id: u64,
    limits: [u32; 2],
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: dual_stack_sendable().into_iter().zip(limits).collect(),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    }
}

async fn receive_dual_stack_dump(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> HashMap<(Prefix, u32), Route> {
    let mut state = HashMap::new();
    let mut eor = HashSet::new();
    while eor.len() < 2 {
        let update = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("deferred initial dump should complete")
            .expect("outbound channel should stay open");
        for route in update.announce.iter() {
            state.insert((route.prefix, route.path_id), route.clone());
        }
        for withdrawn in update.unicast_withdrawals().copied().collect::<Vec<_>>() {
            state.remove(&withdrawn);
        }
        eor.extend(update.end_of_rib);
    }
    state
}

fn path_count(state: &HashMap<(Prefix, u32), Route>, prefix: Prefix) -> usize {
    state
        .keys()
        .filter(|(candidate, _)| *candidate == prefix)
        .count()
}

/// Starting the session's record without its exact limits makes the IPv6
/// assertion red: the deferred first dump falls back to the scalar limit.
#[tokio::test]
async fn deferred_registration_stages_current_session_paths_limit() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.initial_dump_defer_min_routes = 0;
    let handle = tokio::spawn(manager.run());
    let (v4, v6) = seed_three_dual_stack_candidates(&tx).await;
    let peer = PeerId::from_addr("192.0.2.70".parse().unwrap());
    let (out_tx, mut out_rx) = mpsc::channel(32);

    tx.try_send(dual_stack_add_path_peer_up(peer, 7, [1, 2], out_tx))
        .unwrap();

    let initial = receive_dual_stack_dump(&mut out_rx).await;
    assert_eq!(path_count(&initial, Prefix::V4(v4)), 1);
    assert_eq!(path_count(&initial, Prefix::V6(v6)), 2);
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "the first dump must run once"
    );
    drop(tx);
    handle.await.unwrap();
}

/// Deferred registration must use the newest session's IPv6 limit.
#[tokio::test]
async fn deferred_registration_rejects_superseded_session_paths_limit() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.initial_dump_defer_min_routes = 0;
    let handle = tokio::spawn(manager.run());
    let (v4, v6) = seed_three_dual_stack_candidates(&tx).await;
    let peer = PeerId::from_addr("192.0.2.71".parse().unwrap());
    let (old_tx, mut old_rx) = mpsc::channel(32);
    let (new_tx, mut new_rx) = mpsc::channel(32);

    tx.try_send(dual_stack_add_path_peer_up(peer, 7, [1, 2], old_tx))
        .unwrap();
    tx.try_send(dual_stack_add_path_peer_up(peer, 8, [1, 1], new_tx))
        .unwrap();

    let initial = receive_dual_stack_dump(&mut new_rx).await;
    assert_eq!(path_count(&initial, Prefix::V4(v4)), 1);
    assert_eq!(path_count(&initial, Prefix::V6(v6)), 1);
    assert!(
        old_rx.try_recv().map(delivered).is_err(),
        "superseded session emitted a dump"
    );

    for (afi, safi) in dual_stack_sendable() {
        tx.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer,
            session_id: 8,
            afi,
            safi,
        })
        .await
        .unwrap();
    }
    let refreshed = receive_dual_stack_dump(&mut new_rx).await;
    assert_eq!(path_count(&refreshed, Prefix::V4(v4)), 1);
    assert_eq!(path_count(&refreshed, Prefix::V6(v6)), 1);
    drop(tx);
    handle.await.unwrap();
}

/// Operator-triggered outbound refresh is a one-peer replay of the exact
/// currently exportable inventory. Removing the force insertion makes the
/// target announcement assertion time out (ordinary equality suppression wins);
/// broadening the target makes the sibling-empty assertion red; replaying
/// withdrawn, source-split, RFC 1997-rejected, or unsendable routes makes the
/// exact-prefix assertion red.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture proves typed rejection, exact peer scope, and every retained export gate"
)]
async fn refresh_peer_outbound_replays_only_the_target_exportable_inventory() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.30".parse().unwrap());
    let sibling = PeerId::from_addr("192.0.2.31".parse().unwrap());
    let sibling_deny = PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }]);
    let mut receivers = Vec::new();

    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: target,
        reply,
        done: None,
    })
    .await
    .unwrap();
    assert!(
        matches!(
            result.await.unwrap(),
            Err(crate::RibCommandError::NotFound(_))
        ),
        "an unregistered peer must retain the typed not-found class"
    );

    for peer in [target, sibling] {
        let (out_tx, mut out_rx) = mpsc::channel(16);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 7,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: (peer == sibling).then(|| sibling_deny.clone()),
            sendable_families: dual_stack_sendable(),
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
        drain_eor(&mut out_rx).await;
        receivers.push((peer, out_rx));
    }

    let source = Ipv4Addr::new(198, 51, 100, 10);
    let kept_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let withdrawn_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![
            make_route(kept_prefix, source),
            make_route(withdrawn_prefix, source),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![],
        withdrawn: vec![(Prefix::V4(withdrawn_prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // A target-sourced route is present in the Loc-RIB but split-horizon
    // excluded for that target. A NO_ADVERTISE route and a VPN route that
    // neither peer negotiated are likewise never part of its exportable view.
    let target_source = match target.addr() {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => unreachable!("fixture is IPv4"),
    };
    tx.send(RibUpdate::RoutesReceived {
        session_id: 7,
        peer: target,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24),
            target_source,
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
    let rejected = with_no_advertise(make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116, 0), 24),
        source,
    ));
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![rejected],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let v6 = Ipv6Prefix::new("2001:db8:676::".parse().unwrap(), 64);
    let v6_route = make_v6_route(v6, "2001:db8:676::1".parse().unwrap());
    tx.send(registering_peer_up(v6_route.peer, 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: v6_route.peer,
        announced: vec![v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![make_vpn_rib_route(source, 117, 16, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    for (_, out_rx) in &mut receivers {
        while out_rx.try_recv().map(delivered).is_ok() {}
    }

    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: target,
        reply,
        done: None,
    })
    .await
    .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));

    let (_, target_rx) = receivers
        .iter_mut()
        .find(|(peer, _)| *peer == target)
        .unwrap();
    let refreshed = tokio::time::timeout(Duration::from_millis(100), target_rx.recv())
        .await
        .expect("force refresh must enqueue the target's retained exportable route")
        .expect("target outbound channel stays open");
    assert_eq!(
        refreshed
            .announce
            .iter()
            .map(|route| route.prefix)
            .collect::<HashSet<_>>(),
        HashSet::from([Prefix::V4(kept_prefix), Prefix::V6(v6)])
    );
    assert!(refreshed.vpn_announce.is_empty());
    assert_eq!(refreshed.unicast_withdrawals().count(), 0);

    let (_, sibling_rx) = receivers
        .iter_mut()
        .find(|(peer, _)| *peer == sibling)
        .unwrap();
    assert!(
        sibling_rx.try_recv().map(delivered).is_err(),
        "a one-peer refresh must not emit to a sibling"
    );

    // Force the denied sibling after the target-only empty-input pass. If
    // that pass erased the sibling's retained denial inventory, this
    // re-evaluation publishes a duplicate PolicyFiltered transition.
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: sibling,
        reply,
        done: None,
    })
    .await
    .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    let sibling_history = query_route_event_history(
        &tx,
        Some(sibling),
        Some(Afi::Ipv4),
        Some(Prefix::V4(kept_prefix)),
        10,
    )
    .await;
    assert_eq!(
        sibling_history
            .iter()
            .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
            .count(),
        1,
        "refreshing another peer must preserve this sibling's denial inventory"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A grouped and a genuinely private single-best target must both apply
/// RFC 1997 before a permit policy that removes `NO_ADVERTISE`. Replacing
/// an advertised route with the scoped form withdraws it, clears logical
/// advertised state, and explains the same pre-policy stop on both paths.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario proves grouped/private staging, policy order, withdrawal, state, and explain parity"
)]
async fn no_advertise_precedes_policy_for_grouped_and_private_single_best() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let grouped_a: IpAddr = "192.0.2.30".parse().unwrap();
    let grouped_b: IpAddr = "192.0.2.31".parse().unwrap();
    let private: IpAddr = "192.0.2.32".parse().unwrap();
    let mut receivers = Vec::new();

    for (peer, peer_context) in [(grouped_a, false), (grouped_b, false), (private, true)] {
        let (out_tx, mut out_rx) = mpsc::channel(16);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer: PeerId::from_addr(peer),
            session_id: 0,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: Some(no_advertise_removal_chain(peer_context)),
            sendable_families: ipv4_sendable(),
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
        drain_eor(&mut out_rx).await;
        receivers.push((peer, out_rx));
    }

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24);
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 10));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let plain = make_route(prefix, Ipv4Addr::new(198, 51, 100, 10));
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![plain.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    for (_, out_rx) in &mut receivers {
        let update = out_rx
            .try_recv()
            .map(delivered)
            .expect("plain route announced after sync");
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.unicast_withdrawals().count(), 0);
    }

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![with_no_advertise(plain.clone())],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    for (peer, out_rx) in &mut receivers {
        let update = out_rx
            .try_recv()
            .map(delivered)
            .expect("NO_ADVERTISE replacement withdrawn after sync");
        assert!(
            update.announce.is_empty(),
            "{peer} must not receive the route"
        );
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(prefix), 0)]
        );

        let response = collect_advertised_routes(&tx, PeerId::from_addr(*peer)).await;
        assert!(response.is_empty());

        let explain =
            query_explain_advertised_route(&tx, PeerId::from_addr(*peer), Prefix::V4(prefix)).await;
        assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
        assert_eq!(
            explain.update_group_id.is_some(),
            *peer != private,
            "group membership must distinguish shared from private staging"
        );
        let stop = explain
            .gates
            .iter()
            .find(|step| step.verdict == crate::update::ExportGateVerdict::Stop)
            .unwrap();
        assert_eq!(
            (stop.gate, stop.code),
            ("no_advertise", "no_advertise_suppressed")
        );
        assert!(
            explain.modifications.communities_remove.is_empty(),
            "the pre-policy stop must occur before the configured removal"
        );
    }

    // Restore a plain source route under the removal policy, then replace
    // each target's policy with one that adds NO_ADVERTISE. The post-policy
    // guard must withdraw the route on both staging shapes.
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![plain],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    for (_, out_rx) in &mut receivers {
        let update = out_rx
            .try_recv()
            .map(delivered)
            .expect("plain replacement announced after query synchronization");
        assert_eq!(update.announce.len(), 1);
    }

    for (peer, _) in &receivers {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: PeerId::from_addr(*peer),
            export_policy: Some(no_advertise_addition_chain(*peer == private)),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(response.await.unwrap(), Ok(()));
    }
    let _ = query_best_routes(&tx).await;

    for (peer, out_rx) in &mut receivers {
        let mut saw_withdraw = false;
        while let Ok(update) = out_rx.try_recv().map(delivered) {
            assert!(
                update.announce.is_empty(),
                "policy-added NO_ADVERTISE must not be announced to {peer}"
            );
            saw_withdraw |= update
                .unicast_withdrawals()
                .copied()
                .collect::<Vec<_>>()
                .contains(&(Prefix::V4(prefix), 0));
        }
        assert!(saw_withdraw, "policy replacement must withdraw from {peer}");

        let response = collect_advertised_routes(&tx, PeerId::from_addr(*peer)).await;
        assert!(response.is_empty());

        let explain =
            query_explain_advertised_route(&tx, PeerId::from_addr(*peer), Prefix::V4(prefix)).await;
        assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
        assert_eq!(
            explain.update_group_id.is_some(),
            *peer != private,
            "replacement keeps grouped/private staging distinction"
        );
        assert_eq!(
            explain.gates.last().map(|step| (step.gate, step.code)),
            Some(("no_advertise", "no_advertise_policy_suppressed"))
        );
        assert!(
            explain
                .modifications
                .communities_add
                .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE),
            "explain shows the policy modification that triggered suppression"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario proves grouped/private OTC commit, withdrawal, explain, and cleanup parity"
)]
async fn otc_is_rejected_before_grouped_and_private_adj_rib_out_commit() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let grouped = PeerId::from_addr("192.0.2.10".parse().unwrap());
    let private = PeerId::from_addr("192.0.2.11".parse().unwrap());
    let mut receivers = Vec::new();

    for (peer, per_client_best) in [(grouped, false), (private, true)] {
        tx.send(RibUpdate::SetPeerExportContext {
            peer,
            session_id: 7,
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
        })
        .await
        .unwrap();
        let (out_tx, mut out_rx) = mpsc::channel(16);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 7,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            // The private peer must stay on the per-peer path: since the
            // ADR-0126 classifier flip a unicast-only per-client-best
            // session groups, so the private side negotiates VPNv4 too —
            // the residual `per_client_best` fallback — which leaves its
            // IPv4-unicast OTC flow under test unchanged.
            sendable_families: if per_client_best {
                vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)]
            } else {
                ipv4_sendable()
            },
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
        drain_eor(&mut out_rx).await;
        receivers.push((peer, out_rx));
    }

    let advertised_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let source = Ipv4Addr::new(198, 51, 100, 1);
    let advertised = make_route(advertised_prefix, source);
    // A permitted control makes each forced replay independently observable.
    let control_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 0), 24);
    tx.send(registering_peer_up(advertised.peer, 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: advertised.peer,
        announced: vec![advertised.clone(), make_route(control_prefix, source)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for (_, out_rx) in &mut receivers {
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .unwrap();
        assert_eq!(update.announce.len(), 2);
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert!(update.otc_blocked.is_empty());
    }

    let blocked_replacement = with_partial_otc(advertised, 64512);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: blocked_replacement.peer,
        announced: vec![blocked_replacement],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for (_, out_rx) in &mut receivers {
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .unwrap();
        assert!(update.announce.is_empty());
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(advertised_prefix), 0)]
        );
        assert_eq!(update.otc_blocked.len(), 1);
        assert_eq!(update.otc_blocked[0].prefix, Prefix::V4(advertised_prefix));
        assert!(
            update.otc_blocked[0]
                .attributes
                .iter()
                .any(|attr| { matches!(attr, PathAttribute::OnlyToCustomerPartial(64512)) })
        );
    }

    let never_advertised_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);
    let never_advertised = with_otc(
        make_route(never_advertised_prefix, Ipv4Addr::new(198, 51, 100, 2)),
        64512,
    );
    tx.send(registering_peer_up(never_advertised.peer, 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: never_advertised.peer,
        announced: vec![never_advertised],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for (peer, out_rx) in &mut receivers {
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .unwrap();
        assert!(update.announce.is_empty());
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert_eq!(update.otc_blocked.len(), 1);
        assert!(
            update.otc_blocked[0]
                .attributes
                .iter()
                .any(|attr| matches!(attr, PathAttribute::OnlyToCustomer(64512)))
        );

        let explain = query_explain_advertised_route(
            &tx,
            PeerId::from_addr((*peer).addr()),
            Prefix::V4(never_advertised_prefix),
        )
        .await;
        assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
        let stop = explain
            .gates
            .iter()
            .find(|step| step.verdict == crate::update::ExportGateVerdict::Stop)
            .unwrap();
        assert_eq!((stop.gate, stop.code), ("otc", "otc_egress_blocked"));
    }

    for (peer, _) in &receivers {
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::RefreshPeerOutbound {
            peer: PeerId::from_addr((*peer).addr()),
            reply,
            done: None,
        })
        .await
        .unwrap();
        assert_eq!(result.await.unwrap(), Ok(()));
    }
    let _ = query_best_routes(&tx).await;
    for (peer, out_rx) in &mut receivers {
        let mut replayed = Vec::new();
        while let Ok(update) = out_rx.try_recv().map(delivered) {
            replayed.extend(update.announce.iter().map(|route| route.prefix));
            assert!(
                update.otc_blocked.is_empty(),
                "force resync repeated an unchanged OTC edge"
            );
        }
        assert_eq!(replayed, [Prefix::V4(control_prefix)], "{peer} replay");
    }
    for (peer, _) in &receivers {
        tx.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: PeerId::from_addr((*peer).addr()),
            session_id: 7,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .await
        .unwrap();
    }
    for (_, out_rx) in &mut receivers {
        let refresh = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .unwrap();
        assert_eq!(refresh.refresh_markers.len(), 2);
        assert!(
            refresh.otc_blocked.is_empty(),
            "route refresh repeated an unchanged OTC edge"
        );
    }

    let now_permitted = make_route(never_advertised_prefix, Ipv4Addr::new(198, 51, 100, 2));
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: now_permitted.peer,
        announced: vec![now_permitted],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for (_, out_rx) in &mut receivers {
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .unwrap();
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert!(
            update.otc_blocked.is_empty(),
            "a permitted replacement must clear the prior OTC denial residue"
        );
    }

    let blocked_again = with_otc(
        make_route(never_advertised_prefix, Ipv4Addr::new(198, 51, 100, 2)),
        64512,
    );
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: blocked_again.peer,
        announced: vec![blocked_again],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for (_, out_rx) in &mut receivers {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .expect("outbound update timed out")
                .map(delivered)
                .unwrap()
                .otc_blocked
                .len(),
            1
        );
    }

    tx.send(RibUpdate::PeerDown {
        peer: grouped,
        session_id: 7,
    })
    .await
    .unwrap();
    let (out_tx, mut rejoined_rx) = mpsc::channel(16);
    tx.send(RibUpdate::SetPeerExportContext {
        peer: grouped,
        session_id: 8,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: grouped,
        session_id: 8,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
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
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), rejoined_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .unwrap()
            .otc_blocked
            .len(),
        2
    );

    drop(tx);
    handle.await.unwrap();
}

async fn assert_otc_backpressure_dedup(per_client_best: bool) {
    tokio::time::pause();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.20".parse().unwrap());
    tx.send(RibUpdate::SetPeerExportContext {
        peer: target,
        session_id: 7,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(1);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 7,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        // Keep the per-client-best variant genuinely private post
        // ADR-0126: a non-unicast-only session takes the residual
        // fallback (the grouped per-client-best backpressure path is
        // covered by the update-group OTC suite).
        sendable_families: if per_client_best {
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)]
        } else {
            ipv4_sendable()
        },
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();

    let blocked = with_otc(
        make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 120, 0), 24),
            Ipv4Addr::new(198, 51, 100, 20),
        ),
        64512,
    );
    tx.send(registering_peer_up(blocked.peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: blocked.peer,
        announced: vec![blocked],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;

    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
    }
    drain_eor(&mut out_rx).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let recovered = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .expect("outbound update timed out")
        .map(delivered)
        .unwrap();
    assert!(recovered.announce.is_empty());
    assert_eq!(recovered.otc_blocked.len(), 1);
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: target,
        reply,
        done: None,
    })
    .await
    .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    let _ = query_best_routes(&tx).await;
    while let Ok(update) = out_rx.try_recv().map(delivered) {
        assert!(
            update.otc_blocked.is_empty(),
            "force retry repeated an unchanged OTC edge"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn grouped_otc_backpressure_emits_one_deduplicated_diagnostic_on_recovery() {
    assert_otc_backpressure_dedup(false).await;
}

#[tokio::test]
async fn private_otc_backpressure_emits_one_deduplicated_diagnostic_on_recovery() {
    assert_otc_backpressure_dedup(true).await;
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the route batch literal carries every supported family as one transaction"
)]
async fn grouped_otc_source_withdraw_clears_pending_diagnostic_before_recovery() {
    tokio::time::pause();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.21".parse().unwrap());
    tx.send(RibUpdate::SetPeerExportContext {
        peer: target,
        session_id: 8,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(1);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 8,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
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

    let blocked = with_otc(
        make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 121, 0), 24),
            Ipv4Addr::new(198, 51, 100, 21),
        ),
        64512,
    );
    let blocked_key = (blocked.prefix, blocked.path_id);
    tx.send(registering_peer_up(blocked.peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: blocked.peer,
        announced: vec![blocked.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: blocked.peer,
        announced: vec![],
        withdrawn: vec![blocked_key],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    drain_eor(&mut out_rx).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "empty dirty resync leaked an obsolete OTC diagnostic"
    );

    let permitted = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 122, 0), 24),
        Ipv4Addr::new(198, 51, 100, 22),
    );
    tx.send(registering_peer_up(permitted.peer, 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: permitted.peer,
        announced: vec![permitted.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let recovered = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .expect("outbound update timed out")
        .map(delivered)
        .unwrap();
    assert_eq!(recovered.announce.len(), 1);
    assert_eq!(recovered.announce[0].prefix, permitted.prefix);
    assert!(
        recovered.otc_blocked.is_empty(),
        "withdrawn source must not leak an obsolete OTC diagnostic"
    );

    drop(tx);
    handle.await.unwrap();
}

fn assert_one_dual_stack_eor(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    let update = out_rx
        .try_recv()
        .map(delivered)
        .expect("registration sends its markers");
    assert!(update.announce.is_empty());
    assert_eq!(update.unicast_withdrawals().count(), 0);
    assert_eq!(
        update.end_of_rib,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]
    );
    assert!(
        matches!(
            out_rx.try_recv().map(delivered),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "registration must send its markers exactly once"
    );
}

#[test]
fn paths_limit_applies_only_to_the_listed_send_families() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (out_tx, mut out_rx) = mpsc::channel(8);
    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));

    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 7,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![((Afi::Ipv4, Safi::Unicast), 8)],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    assert_one_dual_stack_eor(&mut out_rx);

    assert_eq!(
        manager.peer_add_path_send_limits[&peer],
        HashMap::from([((Afi::Ipv4, Safi::Unicast), 8)]),
        "a family outside the send list has no exact limit"
    );
    assert_eq!(manager.add_path_send_max_for_prefix(peer, &v4), 8);
    assert_eq!(manager.add_path_send_max_for_prefix(peer, &v6), 0);
}

#[test]
fn paths_limit_survives_collision_failback() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = PeerId::from_addr("192.0.2.3".parse().unwrap());
    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
    let peer_up = |session_id, limits: [u32; 2], outbound_tx| RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: dual_stack_sendable().into_iter().zip(limits).collect(),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    };

    // Survivor session comes up with its per-family limits.
    let (survivor_tx, _survivor_rx) = mpsc::channel(16);
    manager.handle_update(peer_up(7, [2, 5], survivor_tx));
    assert_eq!(manager.add_path_send_max_for_prefix(peer, &v4), 2);
    assert_eq!(manager.add_path_send_max_for_prefix(peer, &v6), 5);

    // RFC 4271 §6.8 collision window: the loser's PeerUp replaces the
    // registration and its limits, then goes down — the registration fails
    // back to the survivor.
    let (loser_tx, _loser_rx) = mpsc::channel(16);
    manager.handle_update(peer_up(8, [1, 1], loser_tx));
    assert_eq!(manager.add_path_send_max_for_prefix(peer, &v4), 1);
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 8,
    });

    // The failback replay must restore the survivor's per-family caps, not
    // clamp every family to the scalar minimum.
    assert_eq!(
        manager.add_path_send_max_for_prefix(peer, &v4),
        2,
        "collision failback lost the survivor's per-family Paths-Limit map"
    );
    assert_eq!(manager.add_path_send_max_for_prefix(peer, &v6), 5);
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end dual-stack scenario covers initial dump, churn, withdrawal, and refresh replay"
)]
async fn paths_limit_drives_dual_stack_initial_churn_withdraw_and_refresh() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6 = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let mut v4_routes = Vec::new();
    let mut v6_routes = Vec::new();
    for host in 1..=3 {
        let v4_route = make_route(v4, Ipv4Addr::new(10, 0, 0, host));
        tx.send(registering_peer_up(v4_route.peer, 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: v4_route.peer,
            announced: vec![v4_route.clone()],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        v4_routes.push(v4_route);

        let v6_route = make_v6_route(v6, format!("2001:db8::{host}").parse().unwrap());
        tx.send(registering_peer_up(v6_route.peer, 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: v6_route.peer,
            announced: vec![v6_route.clone()],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        v6_routes.push(v6_route);
    }
    let (sync_tx, sync_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: sync_tx })
        .await
        .unwrap();
    assert_eq!(sync_rx.await.unwrap(), 2);

    let target = PeerId::from_addr("192.0.2.9".parse().unwrap());
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 7,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![
            ((Afi::Ipv4, Safi::Unicast), 1),
            ((Afi::Ipv6, Safi::Unicast), 2),
        ],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    let (sync_tx, sync_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: sync_tx })
        .await
        .unwrap();
    let _ = sync_rx.await.unwrap();
    let mut wire = HashMap::new();
    apply_unicast_updates(&mut out_rx, &mut wire);
    assert_eq!(wire.keys().filter(|(p, _)| *p == Prefix::V4(v4)).count(), 1);
    assert_eq!(wire.keys().filter(|(p, _)| *p == Prefix::V6(v6)).count(), 2);
    let initial = wire.clone();

    let withdrawn_v6_peer = v6_routes[0].peer;
    for route in [v4_routes.remove(0), v6_routes.remove(0)] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![],
            withdrawn: vec![(route.prefix, route.path_id)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }
    let (sync_tx, sync_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: sync_tx })
        .await
        .unwrap();
    let _ = sync_rx.await.unwrap();
    apply_unicast_updates(&mut out_rx, &mut wire);
    assert_eq!(wire.keys().filter(|(p, _)| *p == Prefix::V4(v4)).count(), 1);
    assert_eq!(wire.keys().filter(|(p, _)| *p == Prefix::V6(v6)).count(), 2);
    // Every surviving IPv6 path keeps its path ID; only the withdrawn
    // path's key changes hands.
    let survivors = initial
        .iter()
        .filter(|(key, route)| key.0 == Prefix::V6(v6) && route.peer != withdrawn_v6_peer)
        .collect::<Vec<_>>();
    assert!(!survivors.is_empty());
    for (key, route) in survivors {
        assert_eq!(wire.get(key).map(|route| route.peer), Some(route.peer));
    }

    let sources = |wire: &HashMap<(Prefix, u32), Route>| {
        wire.iter()
            .map(|(key, route)| (*key, route.peer))
            .collect::<HashMap<_, _>>()
    };
    let before_refresh = sources(&wire);
    for (afi, safi) in [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)] {
        tx.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: target,
            session_id: 7,
            afi,
            safi,
        })
        .await
        .unwrap();
    }
    let (sync_tx, sync_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: sync_tx })
        .await
        .unwrap();
    let _ = sync_rx.await.unwrap();
    apply_unicast_updates(&mut out_rx, &mut wire);
    assert_eq!(wire.keys().filter(|(p, _)| *p == Prefix::V4(v4)).count(), 1);
    assert_eq!(wire.keys().filter(|(p, _)| *p == Prefix::V6(v6)).count(), 2);
    // ROUTE-REFRESH re-sends each path at the path ID the peer holds, not
    // at its rank.
    assert_eq!(sources(&wire), before_refresh);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn routes_received_and_queried() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn closed_query_channel_does_not_block_primary_channel() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();

    let count = tokio::time::timeout(Duration::from_secs(1), reply_rx)
        .await
        .expect("query should not stall when query channel is closed")
        .unwrap();
    assert_eq!(count, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn large_routes_received_batch_preserves_final_state() {
    let (tx, rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let next_hop = Ipv4Addr::new(10, 0, 0, 1);
    let routes: Vec<Route> = (0..2500).map(|i| make_indexed_route(i, next_hop)).collect();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();

    let count = tokio::time::timeout(Duration::from_secs(2), reply_rx)
        .await
        .expect("large chunked batch should still converge")
        .unwrap();
    assert_eq!(count, 2500);

    drop(tx);
    handle.await.unwrap();
}

/// PR3: a multi-chunk initial-load flood (>1024 routes in one batch)
/// distributes to each peer as ONE coalesced `OutboundRouteUpdate`, not one
/// per 1024-route chunk. `recompute_best` still runs per chunk (see
/// `query_channel_observes_partial_progress_during_large_batch`), so only
/// outbound distribution is deferred to batch-end. Asserts both the
/// coalescing (single outbound message) and correctness (every route is
/// advertised).
#[tokio::test]
async fn multi_chunk_flood_coalesces_into_one_outbound_batch() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Register an outbound observer peer first and drain its initial EoR.
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
    drain_eor(&mut out_rx).await;

    // Flood 2500 routes (3 chunks at the 1024 chunk size) from a source peer.
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let next_hop = Ipv4Addr::new(10, 0, 0, 1);
    let route_count = 2500_u32;
    let routes: Vec<Route> = (0..route_count)
        .map(|i| make_indexed_route(i, next_hop))
        .collect();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Collect outbound updates until every route is advertised, counting how
    // many distinct OutboundRouteUpdate messages it took.
    let mut announced = 0usize;
    let mut messages = 0usize;
    while announced < route_count as usize {
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update should arrive")
            .expect("outbound channel open");
        messages += 1;
        announced += update.announce.len();
    }
    assert_eq!(
        announced, route_count as usize,
        "every flooded route must be advertised"
    );
    assert_eq!(
        messages, 1,
        "a multi-chunk flood must coalesce into one outbound batch, got {messages}"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn query_channel_observes_partial_progress_during_large_batch() {
    let (tx, rx) = mpsc::channel(64);
    let (query_tx, query_rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let next_hop = Ipv4Addr::new(10, 0, 0, 1);
    let route_count = 20_000_u32;
    let routes: Vec<Route> = (0..route_count)
        .map(|i| make_indexed_route(i, next_hop))
        .collect();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tokio::task::yield_now().await;

    let (reply_tx, reply_rx) = oneshot::channel();
    query_tx
        .send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();

    let count = tokio::time::timeout(Duration::from_secs(2), reply_rx)
        .await
        .expect("priority query should respond during chunked processing")
        .unwrap();
    assert!(count > 0, "query should observe some inserted routes");
    assert!(
        count < route_count as usize,
        "query should be serviced before the full batch completes"
    );

    drop(tx);
    drop(query_tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn peer_down_clears_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .await
    .unwrap();

    let routes = query_received_routes(&tx, peer).await;
    assert!(routes.is_empty());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn withdrawal_removes_route() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    let prefix1 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let prefix2 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![
            make_route(prefix1, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(prefix2, Ipv4Addr::new(10, 0, 0, 1)),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix1), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let routes = query_received_routes(&tx, peer).await;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix, Prefix::V4(prefix2));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn query_all_peers() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
            Ipv4Addr::new(10, 0, 0, 1),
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

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24),
            Ipv4Addr::new(10, 0, 0, 2),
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

    let routes = collect_query_routes(&tx, RouteQueryScope::Received { peer: None }).await;
    assert_eq!(routes.len(), 2);

    drop(tx);
    handle.await.unwrap();
}

// --- Loc-RIB integration tests ---

#[tokio::test]
async fn best_routes_returns_winner() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();

    // Peer1: local_pref 100
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 1), 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Peer2: local_pref 200 — should win
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 2), 200)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();

    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer2);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn peer_down_promotes_second_best() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 1), 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 2), 200)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Peer2 goes down — peer1 should be promoted
    tx.send(RibUpdate::PeerDown {
        peer: peer2,
        session_id: 0,
    })
    .await
    .unwrap();

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();

    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer1);

    drop(tx);
    handle.await.unwrap();
}

// Route-server mode has no local IGP resolver (ADR-0066). A covering
// route disappearing must not erase the dependent path from Adj-RIB-In.
#[tokio::test]
async fn rfc_rule_received_path_survives_loss_of_next_hop_cover() {
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let alternate = Ipv4Addr::new(10, 0, 0, 2);
    for address in [source, alternate] {
        tx.send(registering_peer_up(peer_v4(address), 0))
            .await
            .unwrap();
    }
    let dest = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let cover = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let mut input = make_route_with_lp(dest, source, 100);
    let next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    input.next_hop = next_hop;
    let update = |address, announced, withdrawn| RibUpdate::RoutesReceived {
        peer: peer_v4(address),
        session_id: 0,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    let covering = || make_route_with_lp(cover, source, 100);
    tx.send(update(source, vec![covering(), input], vec![]))
        .await
        .unwrap();
    tx.send(update(
        alternate,
        vec![make_route_with_lp(dest, alternate, 200)],
        vec![],
    ))
    .await
    .unwrap();
    tx.send(update(source, vec![], vec![(Prefix::V4(cover), 0)]))
        .await
        .unwrap();
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_v4(alternate));
    let retained = query_received_routes(&tx, peer_v4(source)).await;
    assert_eq!(retained.len(), 1);
    assert_eq!(
        (retained[0].prefix, retained[0].next_hop),
        (Prefix::V4(dest), next_hop)
    );

    tx.send(update(source, vec![covering()], vec![]))
        .await
        .unwrap();
    tx.send(update(alternate, vec![], vec![(Prefix::V4(dest), 0)]))
        .await
        .unwrap();
    let best = query_best_routes(&tx).await;
    let winner = best
        .iter()
        .find(|row| row.prefix == Prefix::V4(dest))
        .unwrap();
    assert_eq!((winner.peer, winner.next_hop), (peer_v4(source), next_hop));
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn withdrawal_updates_best() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 1), 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 2), 200)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Peer2 withdraws the prefix
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();

    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer1);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn different_best_per_prefix() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16);
    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();

    // Peer1 wins prefix_a (higher LP), peer2 wins prefix_b (higher LP)
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![
            make_route_with_lp(prefix_a, Ipv4Addr::new(1, 0, 0, 1), 200),
            make_route_with_lp(prefix_b, Ipv4Addr::new(1, 0, 0, 1), 100),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![
            make_route_with_lp(prefix_a, Ipv4Addr::new(1, 0, 0, 2), 100),
            make_route_with_lp(prefix_b, Ipv4Addr::new(1, 0, 0, 2), 200),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();

    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 2);

    let best_a = best
        .iter()
        .find(|r| r.prefix == Prefix::V4(prefix_a))
        .unwrap();
    let best_b = best
        .iter()
        .find(|r| r.prefix == Prefix::V4(prefix_b))
        .unwrap();
    assert_eq!(best_a.peer, peer1);
    assert_eq!(best_b.peer, peer2);

    drop(tx);
    handle.await.unwrap();
}

// --- M3 outbound distribution tests ---

#[tokio::test]
async fn peer_up_triggers_initial_table_dump() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Inject a route from source
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Register target for outbound
    let (out_tx, mut out_rx) = mpsc::channel(64);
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

    // Should receive initial table dump
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
    assert_eq!(update.unicast_withdrawals().count(), 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn route_change_distributes_to_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn single_best_send_normalizes_path_id_to_zero() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    route.path_id = 42;

    tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: route.peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .expect("outbound update timed out")
        .map(delivered)
        .unwrap();
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
    assert_eq!(update.announce[0].path_id, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn split_horizon_prevents_echo() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    // The route is FROM this peer — should not be sent back
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Force a query to serialize the event loop
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    // Channel should be empty (no outbound update sent)
    assert!(out_rx.try_recv().map(delivered).is_err());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn query_peer_groups_returns_current_policy_context() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("transit".to_string()),
    })
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerGroups { reply: reply_tx })
        .await
        .unwrap();
    assert!(
        !reply_rx.await.unwrap().contains_key(&peer),
        "staged identity is not installed"
    );
    let (out_tx, _out_rx) = mpsc::channel(64);
    tx.send(super::lifecycle::session_peer_up(
        peer,
        0,
        out_tx,
        ipv4_sendable(),
    ))
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerGroups { reply: reply_tx })
        .await
        .unwrap();

    let groups = reply_rx.await.unwrap();
    assert_eq!(groups.get(&peer).map(String::as_str), Some("transit"));

    drop(tx);
    handle.await.unwrap();
}

/// Like [`make_route`] but with iBGP origin (iBGP-learned route).
fn make_ibgp_route(prefix: Ipv4Prefix, next_hop: Ipv4Addr) -> Route {
    Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(next_hop),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(next_hop),
        attributes: AttrSet::new(vec![]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: session_router_id(IpAddr::V4(next_hop)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

#[tokio::test]
async fn ibgp_route_not_sent_to_ibgp_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Source: iBGP peer
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Target: iBGP peer (is_ebgp: false)
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // iBGP-learned route should NOT be sent to iBGP peer
    assert!(out_rx.try_recv().map(delivered).is_err());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn ibgp_route_sent_to_ebgp_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Source: iBGP peer
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Target: eBGP peer (is_ebgp: true)
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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

    // Initial dump includes the route (iBGP→eBGP is allowed)
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));

    // Then EoR
    drain_eor(&mut out_rx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn ebgp_route_sent_to_ibgp_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Source: eBGP peer
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Target: iBGP peer (is_ebgp: false)
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // Initial dump includes the route (eBGP→iBGP is allowed)
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));

    // Then EoR
    drain_eor(&mut out_rx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn ibgp_split_horizon_withdraw_on_best_change() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Setup: eBGP source announces route, iBGP target receives it
    let ebgp_source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(ebgp_source, 0)).await.unwrap();
    let ibgp_target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Register iBGP target peer
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: ibgp_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // eBGP route → should be advertised to iBGP peer
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: ebgp_source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);

    // Now the eBGP source goes down, replaced by iBGP source
    tx.send(RibUpdate::PeerDown {
        peer: ebgp_source,
        session_id: 0,
    })
    .await
    .unwrap();

    // Withdraw should be sent to iBGP target
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.unicast_withdrawals().count(), 1);

    // iBGP source announces the same prefix
    let ibgp_source = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    tx.send(registering_peer_up(ibgp_source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: ibgp_source,
        announced: vec![make_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 3))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Force serialization
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    // iBGP-learned route should NOT be sent to iBGP peer
    assert!(out_rx.try_recv().map(delivered).is_err());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn local_route_sent_to_ibgp_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Register iBGP target peer first
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Inject a local route
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let route = Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: LOCAL_PEER,
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    // Local route SHOULD be sent to iBGP peer (unlike iBGP-learned routes)
    let update = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn local_route_in_initial_table_to_ibgp_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Inject a local route first
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let route = Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: LOCAL_PEER,
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    // Register iBGP target peer — should receive local route in initial dump
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // Initial dump should include the local route
    let update = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));

    // Then EoR
    drain_eor(&mut out_rx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn peer_down_cleans_up_outbound() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (out_tx, _out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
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

    tx.send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .await
    .unwrap();

    // Query advertised routes — should be empty after PeerDown
    let routes = collect_advertised_routes(&tx, peer).await;
    assert!(routes.is_empty());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn inject_route_enters_loc_rib_and_distributes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16);
    let route = Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: LOCAL_PEER,
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    // Should be in Loc-RIB
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix, Prefix::V4(prefix));

    // Should have been distributed
    let update = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(update.announce.len(), 1);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn withdraw_injected_removes_and_distributes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16);
    let route = Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: LOCAL_PEER,
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    // Consume the inject announcement
    let _ = out_rx.recv().await.map(delivered);

    // Now withdraw
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::WithdrawInjected {
        prefix: Prefix::V4(prefix),
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    // Should receive withdrawal
    let update = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(update.unicast_withdrawals().count(), 1);
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>()[0],
        (Prefix::V4(prefix), 0)
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn distribute_changes_filters_unsendable_families() {
    use rustbgpd_wire::Ipv6Prefix;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);

    // Register peer with IPv4-only sendable families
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
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);

    let v4_route = make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1));
    let v6_route = Route {
        prefix: Prefix::V6(v6_prefix),
        next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: source,
        attributes: AttrSet::new(vec![]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(source.addr()),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };

    // Send both IPv4 and IPv6 routes
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![v4_route, v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Should only receive IPv4 route
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(v4_prefix));
    assert_eq!(update.unicast_withdrawals().count(), 0);

    // Adj-RIB-Out should only contain IPv4
    let advertised = collect_advertised_routes(&tx, target).await;
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].prefix, Prefix::V4(v4_prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn send_initial_table_filters_unsendable_families() {
    use rustbgpd_wire::Ipv6Prefix;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);

    let v4_route = make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1));
    let v6_route = Route {
        prefix: Prefix::V6(v6_prefix),
        next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: source,
        attributes: AttrSet::new(vec![]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(source.addr()),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };

    // Pre-populate Loc-RIB with both IPv4 and IPv6 routes
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![v4_route, v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Register peer with IPv4-only sendable families — initial dump
    // should filter out the IPv6 route
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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

    // Initial table dump should only contain IPv4
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(v4_prefix));
    assert_eq!(update.unicast_withdrawals().count(), 0);

    // Adj-RIB-Out should only contain IPv4
    let advertised = collect_advertised_routes(&tx, target).await;
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].prefix, Prefix::V4(v4_prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn dual_stack_peer_receives_both_families() {
    use rustbgpd_wire::Ipv6Prefix;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);

    let v4_route = make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1));
    let v6_route = Route {
        prefix: Prefix::V6(v6_prefix),
        next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: source,
        attributes: AttrSet::new(vec![]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(source.addr()),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };

    // Pre-populate Loc-RIB
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![v4_route, v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Register peer with dual-stack sendable families
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
        sendable_families: dual_stack_sendable(),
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

    // Should receive both routes in initial dump
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 2);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rr_client_route_reflected_to_all_ibgp() {
    // When RR receives a route from a client, it should reflect to all
    // iBGP peers (both clients and non-clients), except the source.
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let client_target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let nonclient_target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));

    // Register source as iBGP client
    let (out_tx_src, _) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: source,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx_src,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // Register client target
    let (client_tx, mut client_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: client_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut client_rx).await;

    // Register non-client target
    let (nonclient_tx, mut nonclient_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: nonclient_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: nonclient_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut nonclient_rx).await;

    // Source client sends a route
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(super::lifecycle::test_routes_received(
        source,
        vec![make_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 4))],
    ))
    .await
    .unwrap();

    // Both targets should receive the reflected route
    let client_update = client_rx.recv().await.map(delivered).unwrap();
    assert!(
        !client_update.announce.is_empty(),
        "client should receive reflected route"
    );

    let nonclient_update = nonclient_rx.recv().await.map(delivered).unwrap();
    assert!(
        !nonclient_update.announce.is_empty(),
        "non-client should receive route reflected from client"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rr_nonclient_route_reflected_to_clients_only() {
    // Route from non-client → reflect to clients only (not non-clients).
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)); // non-client
    let client_target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let nonclient_target = peer_v4(Ipv4Addr::new(10, 0, 0, 4));

    // Register source as non-client
    let (out_tx_src, _) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: PeerId::from_addr(source),
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx_src,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // Register client target
    let (client_tx, mut client_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: client_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut client_rx).await;

    // Register non-client target
    let (nonclient_tx, mut nonclient_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: nonclient_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: nonclient_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut nonclient_rx).await;

    // Source sends a route
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(super::lifecycle::test_routes_received(
        PeerId::from_addr(source),
        vec![make_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 2))],
    ))
    .await
    .unwrap();

    // Client should get the route
    let update_c = client_rx.recv().await.map(delivered).unwrap();
    assert!(
        !update_c.announce.is_empty(),
        "client should receive non-client route"
    );

    // Non-client should NOT get the route (suppressed by RR)
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        nonclient_rx.try_recv().map(delivered).is_err(),
        "non-client should not receive non-client route"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn non_rr_ibgp_split_horizon_unchanged() {
    // Without cluster_id (no RR), standard split-horizon applies
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));

    // Register target first (Loc-RIB empty, clean EoR)
    let (out_tx, mut out_rx) = mpsc::channel(16);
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Source sends iBGP route
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 2))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // iBGP route should be suppressed (standard split-horizon)
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "iBGP route should be suppressed without RR"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rr_ebgp_route_to_all_ibgp() {
    // eBGP-learned routes should go to all iBGP peers regardless of RR role
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)); // iBGP non-client

    // Register target first (Loc-RIB empty, clean EoR)
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: PeerId::from_addr(target),
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // eBGP source sends a route
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 5));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 5))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert!(
        !update.announce.is_empty(),
        "eBGP route should reach iBGP non-client"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rr_local_route_to_all_ibgp() {
    // Local routes should pass to all iBGP peers even with RR
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));

    // Register target first (Loc-RIB empty, clean EoR)
    let (out_tx, mut out_rx) = mpsc::channel(16);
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Inject local route
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let route = Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: LOCAL_PEER,
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };
    let (reply_tx, _) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();

    let update = out_rx.recv().await.map(delivered).unwrap();
    assert!(
        !update.announce.is_empty(),
        "local route should reach iBGP non-client via RR"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Register an iBGP/eBGP test peer with its own outbound receiver and drain
/// its initial End-of-RIB marker.
async fn matrix_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    addr: IpAddr,
    is_ebgp: bool,
    route_reflector_client: bool,
    sendable_families: Vec<(Afi, Safi)>,
    add_path_send_families: Vec<((Afi, Safi), u32)>,
) -> (PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let peer = PeerId::from_addr(addr);
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families,
        is_ebgp,
        route_reflector_client,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families,
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    (peer, out_rx)
}

fn assert_one_reflected_announce(update: &OutboundRouteUpdate, expected: &Route, context: &str) {
    assert_eq!(update.announce.len(), 1, "{context}");
    let route = &update.announce[0];
    assert_eq!(route.prefix, expected.prefix, "{context}");
    assert_eq!(route.next_hop, expected.next_hop, "{context}");
    assert_eq!(route.attributes, expected.attributes, "{context}");
    assert_eq!(route.peer, expected.peer, "{context}");
    assert_eq!(route.origin_type, expected.origin_type, "{context}");
    assert_eq!(route.peer_router_id, expected.peer_router_id, "{context}");
    assert_eq!(route.path_id, 0, "{context}");
}

fn assert_no_reflected_copy(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, context: &str) {
    while let Ok(update) = rx.try_recv() {
        let update = delivered(update);
        assert!(
            update
                .announce
                .iter()
                .enumerate()
                .all(|(index, _)| !update.announces(index)),
            "{context}: source received a reflected copy of its own route"
        );
        assert_eq!(
            update.unicast_withdrawals().count(),
            0,
            "{context}: source received a withdrawal"
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one dual-stack route-reflector matrix across source classes and both target roles"
)]
async fn run_reflection_matrix(rr: bool) {
    let families = [
        (
            "ipv4",
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        ),
        (
            "ipv6",
            Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48)),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V6("2001:db8::10".parse().unwrap()),
            IpAddr::V6("2001:db8::11".parse().unwrap()),
            IpAddr::V6("2001:db8::12".parse().unwrap()),
        ),
    ];
    // (label, is_ebgp, is_rr_client, origin, RR client target, RR non-client target)
    let sources = [
        (
            "client",
            false,
            true,
            crate::route::RouteOrigin::Ibgp,
            true,
            true,
        ),
        (
            "non-client",
            false,
            false,
            crate::route::RouteOrigin::Ibgp,
            true,
            false,
        ),
        (
            "ebgp",
            true,
            false,
            crate::route::RouteOrigin::Ebgp,
            true,
            true,
        ),
        (
            "local",
            false,
            false,
            crate::route::RouteOrigin::Local,
            true,
            true,
        ),
    ];
    let attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65000])],
        }),
        PathAttribute::LocalPref(250),
        PathAttribute::Communities(vec![0xFDE8_002A]),
    ]);

    for (family, prefix, next_hop, source_addr, client_addr, nonclient_addr) in families {
        for (source_label, is_ebgp, is_client, origin, rr_client_ok, rr_nonclient_ok) in sources {
            let context = format!("{family}/{source_label}/rr={rr}");
            let (tx, rx) = mpsc::channel(64);
            let manager = RibManager::new(
                rx,
                dummy_query_rx(),
                None,
                rr.then_some(Ipv4Addr::new(10, 255, 0, 1)),
                BgpMetrics::new(),
            );
            let handle = tokio::spawn(manager.run());

            let mut route = match prefix {
                Prefix::V4(p) => make_route(p, Ipv4Addr::UNSPECIFIED),
                Prefix::V6(p) => make_v6_route(p, Ipv6Addr::UNSPECIFIED),
            };
            route.attributes = attrs.clone();
            route.origin_type = origin;
            let is_local = origin == crate::route::RouteOrigin::Local;
            route.next_hop = if is_local {
                match prefix {
                    Prefix::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    Prefix::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                }
            } else {
                next_hop
            };
            route.peer = if is_local {
                LOCAL_PEER
            } else {
                PeerId::from_addr(source_addr)
            };
            route.peer_router_id = if is_local {
                Ipv4Addr::UNSPECIFIED
            } else {
                session_router_id(source_addr)
            };

            let mut source_rx = None;
            if !is_local {
                let (source_peer, rx) = matrix_peer_up(
                    &tx,
                    source_addr,
                    is_ebgp,
                    is_client,
                    dual_stack_sendable(),
                    Vec::new(),
                )
                .await;
                assert_eq!(source_peer, route.peer, "{context}");
                source_rx = Some(rx);
            }
            let (_, mut client_rx) = matrix_peer_up(
                &tx,
                client_addr,
                false,
                true,
                dual_stack_sendable(),
                Vec::new(),
            )
            .await;
            let (_, mut nonclient_rx) = matrix_peer_up(
                &tx,
                nonclient_addr,
                false,
                false,
                dual_stack_sendable(),
                Vec::new(),
            )
            .await;

            let expected = route.clone();
            if is_local {
                assert_eq!(
                    inject_route(&tx, route).await,
                    crate::update::InjectOutcome::Created,
                    "{context}"
                );
            } else {
                tx.send(RibUpdate::RoutesReceived {
                    session_id: 0,
                    peer: expected.peer,
                    announced: vec![route],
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
            let _ = query_best_routes(&tx).await;

            let (client_ok, nonclient_ok) = if rr {
                (rr_client_ok, rr_nonclient_ok)
            } else if origin == crate::route::RouteOrigin::Ibgp {
                (false, false)
            } else {
                (true, true)
            };
            if client_ok {
                let update = fixture_update(client_rx.recv()).await;
                assert_one_reflected_announce(&update, &expected, &format!("{context}/client"));
            } else {
                assert!(
                    client_rx.try_recv().map(delivered).is_err(),
                    "{context}: client target must not receive the route"
                );
            }
            if nonclient_ok {
                let update = fixture_update(nonclient_rx.recv()).await;
                assert_one_reflected_announce(&update, &expected, &format!("{context}/non-client"));
            } else {
                assert!(
                    nonclient_rx.try_recv().map(delivered).is_err(),
                    "{context}: non-client target must not receive the route"
                );
            }
            if let Some(mut rx) = source_rx {
                assert_no_reflected_copy(&mut rx, &format!("{context}/source"));
            }

            drop(tx);
            handle.await.unwrap();
        }
    }
}

#[tokio::test]
async fn rr_reflection_matrix_covers_both_families_all_source_classes_and_targets() {
    run_reflection_matrix(true).await;
}

#[tokio::test]
async fn non_rr_split_horizon_covers_both_families_all_source_classes_and_targets() {
    run_reflection_matrix(false).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "one IPv6 Add-Path reflection scenario with withdrawal and single-path negatives"
)]
#[tokio::test]
async fn rr_add_path_reflects_ipv6_paths_limits_and_withdrawal() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    let handle = tokio::spawn(manager.run());
    let v6 = Ipv6Prefix::new("2001:db8:4::".parse().unwrap(), 48);
    let nh_x: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    let nh_y: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
    let source_x = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let source_y = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    for source in [source_x, source_y] {
        let mut up = registering_peer_up(source, 0);
        if let RibUpdate::PeerUp {
            is_ebgp, peer_asn, ..
        } = &mut up
        {
            *is_ebgp = false;
            *peer_asn = 65000;
        }
        tx.send(up).await.unwrap();
    }
    let v6_only = || vec![(Afi::Ipv6, Safi::Unicast)];
    let (_, mut add_path_rx) = matrix_peer_up(
        &tx,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        false,
        true,
        v6_only(),
        add_path_limits([(Afi::Ipv6, Safi::Unicast)], 2),
    )
    .await;
    let (_, mut single_rx) = matrix_peer_up(
        &tx,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
        false,
        true,
        v6_only(),
        Vec::new(),
    )
    .await;
    let (_, mut wrong_family_rx) = matrix_peer_up(
        &tx,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        false,
        true,
        v6_only(),
        add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2),
    )
    .await;
    let (_, mut limit_one_rx) = matrix_peer_up(
        &tx,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)),
        false,
        true,
        v6_only(),
        add_path_limits([(Afi::Ipv6, Safi::Unicast)], 1),
    )
    .await;

    let route = |source: PeerId, next_hop: Ipv6Addr| {
        let mut route = make_v6_route(v6, next_hop);
        route.peer = source;
        route.peer_router_id = session_router_id(source.addr());
        route.origin_type = crate::route::RouteOrigin::Ibgp;
        route.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(100),
        ]);
        route
    };
    for (peer, route) in [
        (source_x, route(source_x, nh_x)),
        (source_y, route(source_y, nh_y)),
    ] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer,
            announced: vec![route],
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
    let _ = query_best_routes(&tx).await;

    let mut add_path = HashMap::new();
    apply_unicast_updates(&mut add_path_rx, &mut add_path);
    assert_eq!(add_path.len(), 2);
    assert!(add_path.keys().all(|(prefix, _)| *prefix == Prefix::V6(v6)));
    let mut path_ids = add_path
        .keys()
        .map(|(_, path_id)| *path_id)
        .collect::<Vec<_>>();
    path_ids.sort_unstable();
    path_ids.dedup();
    assert_eq!(path_ids.len(), 2);
    for hop in [nh_x, nh_y] {
        assert!(
            add_path
                .values()
                .any(|route| route.next_hop == IpAddr::V6(hop))
        );
    }

    let mut single = HashMap::new();
    apply_unicast_updates(&mut single_rx, &mut single);
    assert_eq!(single.len(), 1);
    let ((prefix, path_id), route) = single.iter().next().unwrap();
    assert_eq!(*prefix, Prefix::V6(v6));
    assert_eq!(*path_id, 0);
    assert_eq!(route.next_hop, IpAddr::V6(nh_x));

    for (label, rx, expects_add_path) in [
        ("IPv4-only Add-Path", &mut wrong_family_rx, false),
        ("send limit 1", &mut limit_one_rx, true),
    ] {
        let mut state = HashMap::new();
        apply_unicast_updates(rx, &mut state);
        assert_eq!(state.len(), 1, "{label}");
        let ((prefix, path_id), route) = state.iter().next().unwrap();
        assert_eq!(*prefix, Prefix::V6(v6), "{label}");
        if expects_add_path {
            assert_ne!(*path_id, 0, "{label}");
        } else {
            assert_eq!(*path_id, 0, "{label}");
        }
        assert_eq!(route.next_hop, IpAddr::V6(nh_x), "{label}");
    }

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source_y,
        announced: vec![],
        withdrawn: vec![(Prefix::V6(v6), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    apply_unicast_updates(&mut add_path_rx, &mut add_path);
    assert_eq!(add_path.len(), 1);
    let ((prefix, path_id), route) = add_path.iter().next().unwrap();
    assert_eq!(*prefix, Prefix::V6(v6));
    assert_ne!(*path_id, 0);
    assert_eq!(route.peer, source_x);
    assert_eq!(route.next_hop, IpAddr::V6(nh_x));
    apply_unicast_updates(&mut single_rx, &mut single);
    assert_eq!(single.len(), 1);
    assert_eq!(
        single.values().next().map(|route| route.next_hop),
        Some(IpAddr::V6(nh_x))
    );

    drop(tx);
    handle.await.unwrap();
}

// --- RPKI integration tests ---

#[tokio::test]
async fn link_local_only_next_hop_change_is_re_advertised() {
    // RFC 2545 §3: an IPv6 next hop can carry a global address plus a
    // link-local companion. A same-peer re-announce that changes only the
    // link-local half is a Loc-RIB change and must reach downstream peers.
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("2001:db8::90".parse().unwrap());
    let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: false,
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48);
    let mut route = make_v6_route(prefix, source);
    route.link_local_next_hop = Some("fe80::1".parse().unwrap());
    tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: PeerId::from_addr(IpAddr::V6(source)),
        announced: vec![route.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    let announced = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .expect("outbound update timed out")
        .map(delivered)
        .expect("initial route is announced");
    assert_eq!(announced.announce.len(), 1);
    assert_eq!(
        announced.announce[0].link_local_next_hop,
        Some("fe80::1".parse().unwrap())
    );

    route.link_local_next_hop = Some("fe80::2".parse().unwrap());
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: PeerId::from_addr(IpAddr::V6(source)),
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    let re_advertised = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
        .await
        .expect("outbound update timed out")
        .map(delivered)
        .expect("link-local-only next-hop change is re-advertised");
    assert_eq!(re_advertised.announce.len(), 1);
    assert_eq!(re_advertised.announce[0].prefix, Prefix::V6(prefix));
    assert_eq!(
        re_advertised.announce[0].link_local_next_hop,
        Some("fe80::2".parse().unwrap())
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn link_local_next_hop_scope_change_is_re_advertised() {
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("2001:db8::90".parse().unwrap());
    let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: false,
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
    drain_eor(&mut out_rx).await;

    let prefix = Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48);
    let mut route = make_v6_route(prefix, source);
    route.next_hop = "fe80::1".parse().unwrap();
    tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
    for (step, ifindex) in [Some(7), Some(8), None, Some(7), Some(7)]
        .into_iter()
        .enumerate()
    {
        route.next_hop_scope = ifindex.map(|ifindex| {
            Box::new(crate::route::NextHopScope {
                interface: Arc::from("eth1"),
                ifindex,
            })
        });
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: PeerId::from_addr(IpAddr::V6(source)),
            announced: vec![route.clone()],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        let best = query_best_routes(&tx).await;
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].next_hop_scope, route.next_hop_scope);
        if step == 4 {
            assert!(matches!(
                out_rx.try_recv().map(delivered),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            continue;
        }
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .expect("scope change is re-advertised");
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.announce[0].prefix, route.prefix);
        assert_eq!(update.announce[0].next_hop, route.next_hop);
        assert_eq!(update.announce[0].next_hop_scope, route.next_hop_scope);
        assert_eq!(update.unicast_withdrawals().count(), 0);
    }
    drop(tx);
    handle.await.unwrap();
}

/// RFC 9234 section 5 E2 blocks OTC-tagged routes only toward Providers,
/// Peers and Route Servers. With the Provider or RS local role the neighbor
/// is a Customer or RS-Client, and an OTC-tagged unicast route is still
/// advertised, unchanged, with no OTC denial.
#[tokio::test]
async fn otc_tagged_unicast_is_advertised_toward_customer_and_route_server_client() {
    for role in [
        rustbgpd_wire::BgpRole::Provider,
        rustbgpd_wire::BgpRole::RouteServer,
    ] {
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let handle = tokio::spawn(manager.run());
        let peer = PeerId::from_addr("192.0.2.10".parse().unwrap());
        tx.send(RibUpdate::SetPeerExportContext {
            peer,
            session_id: 7,
            local_role: Some(role),
        })
        .await
        .unwrap();
        let (out_tx, mut out_rx) = mpsc::channel(16);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 7,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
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
        drain_eor(&mut out_rx).await;

        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let route = with_otc(make_route(prefix, Ipv4Addr::new(198, 51, 100, 1)), 64512);
        tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update timed out")
            .map(delivered)
            .unwrap();
        assert!(update.otc_blocked.is_empty(), "role {role:?}");
        assert_eq!(update.announce.len(), 1, "role {role:?}");
        assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
        assert!(
            update.announce[0]
                .attributes
                .iter()
                .any(|attr| matches!(attr, PathAttribute::OnlyToCustomer(64512))),
            "role {role:?} must carry the OTC unchanged"
        );

        drop(tx);
        handle.await.unwrap();
    }
}

async fn inject_local_unicast(
    tx: &mpsc::Sender<RibUpdate>,
    next_hop: IpAddr,
    communities: Vec<u32>,
) -> crate::update::InjectOutcome {
    let mut route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::UNSPECIFIED,
    );
    route.next_hop = next_hop;
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::Communities(communities),
    ]);
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap()
}

async fn withdraw_local_unicast(
    tx: &mpsc::Sender<RibUpdate>,
    allow_missing: bool,
) -> Result<bool, crate::update::RibCommandError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::WithdrawInjected {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
        path_id: 0,
        allow_missing,
        owner: String::new(),
        override_owner: false,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().map(|removal| removal.removed)
}

/// Unicast injection outcomes come from the local Adj-RIB-In and match what
/// reaches the wire: an identical re-add is `Unchanged` and sends nothing, a
/// next-hop or attribute change is `Replaced` and re-announces, and while a
/// received route out-selects the local one, a local change is still
/// `Replaced` although nothing moves on the wire. A missing withdrawal is
/// `NotFound` unless `allow_missing` is set.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript walks every local inject outcome against the Adj-RIB-In"
)]
async fn local_unicast_inject_outcome_tracks_local_adj_rib_in() {
    use crate::update::InjectOutcome;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.91".parse().unwrap());
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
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
    drain_eor(&mut out_rx).await;

    let self_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let specific = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        inject_local_unicast(&tx, self_hop, vec![1]).await,
        InjectOutcome::Created
    );
    let update = out_rx
        .try_recv()
        .map(delivered)
        .expect("created route announces");
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].next_hop, self_hop);

    assert_eq!(
        inject_local_unicast(&tx, self_hop, vec![1]).await,
        InjectOutcome::Unchanged
    );
    let _ = query_best_routes(&tx).await;
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "identical re-add stays silent"
    );

    for (next_hop, communities) in [(self_hop, vec![2]), (specific, vec![2])] {
        assert_eq!(
            inject_local_unicast(&tx, next_hop, communities).await,
            InjectOutcome::Replaced
        );
        let update = out_rx
            .try_recv()
            .map(delivered)
            .expect("replacement re-announces");
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.announce[0].next_hop, next_hop);
    }

    // A received route with a higher LOCAL_PREF now owns Loc-RIB.
    let source = Ipv4Addr::new(198, 51, 100, 91);
    let mut received = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24), source);
    received.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(200),
    ]);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![received],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_v4(source));
    let update = out_rx
        .try_recv()
        .map(delivered)
        .expect("received route takes over");
    assert_eq!(update.announce[0].peer, peer_v4(source));

    assert_eq!(
        inject_local_unicast(&tx, specific, vec![3]).await,
        InjectOutcome::Replaced
    );
    assert_eq!(
        inject_local_unicast(&tx, specific, vec![3]).await,
        InjectOutcome::Unchanged
    );
    let _ = query_best_routes(&tx).await;
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "masked replacement stays silent"
    );

    assert_eq!(withdraw_local_unicast(&tx, false).await, Ok(true));
    assert!(matches!(
        withdraw_local_unicast(&tx, false).await,
        Err(crate::update::RibCommandError::NotFound(_))
    ));
    assert_eq!(withdraw_local_unicast(&tx, true).await, Ok(false));

    drop(tx);
    handle.await.unwrap();
}

fn local_valid_candidate(communities: Vec<u32>) -> Route {
    let mut route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        Ipv4Addr::UNSPECIFIED,
    );
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(rustbgpd_wire::AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65000])],
        }),
        PathAttribute::LocalPref(300),
        PathAttribute::Communities(communities),
    ]);
    route
}

async fn inject_route(tx: &mpsc::Sender<RibUpdate>, route: Route) -> crate::update::InjectOutcome {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectRoute {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap()
}

async fn install_vrp_10_0_0_0_24_as65000(tx: &mpsc::Sender<RibUpdate>) {
    let table = Arc::new(rustbgpd_rpki::VrpTable::new(vec![
        rustbgpd_rpki::VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65000,
        },
    ]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate::new(table, None).into(),
        admission: None,
    })
    .await
    .unwrap();
}

async fn ebgp_target_up(tx: &mpsc::Sender<RibUpdate>) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: PeerId::from_addr("192.0.2.92".parse().unwrap()),
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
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
    drain_eor(&mut out_rx).await;
    out_rx
}

/// An identical re-add after RPKI revalidation keeps the stored local route
/// and its Valid state. The injected route (`LOCAL_PREF` 300) and a received
/// route (`LOCAL_PREF` 200) for the same prefix and origin both become Valid;
/// if the retry reset the local route to `NotFound`, the received route would
/// win on origin validation and the wire would change.
#[tokio::test]
async fn unchanged_reinjection_keeps_rpki_state_and_selection() {
    use crate::update::InjectOutcome;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let mut out_rx = ebgp_target_up(&tx).await;

    assert_eq!(
        inject_route(&tx, local_valid_candidate(vec![1])).await,
        InjectOutcome::Created
    );
    let source = Ipv4Addr::new(198, 51, 100, 92);
    let mut received = make_route_with_as_path(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        source,
        vec![65000],
    );
    AttrSet::edit(&mut received.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::LocalPref(_)));
        attrs.push(PathAttribute::LocalPref(200));
    });

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![received],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    install_vrp_10_0_0_0_24_as65000(&tx).await;

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, LOCAL_PEER);
    assert_eq!(
        best[0].validation_state,
        rustbgpd_wire::RpkiValidation::Valid
    );
    while out_rx.try_recv().map(delivered).is_ok() {}
    let stored_at = query_received_routes(&tx, LOCAL_PEER).await[0].received_at;

    // The retry carries a later receipt stamp; the stored route keeps its own.
    let mut retry = local_valid_candidate(vec![1]);
    retry.received_at = crate::route::ReceivedAt::from_instant(
        std::time::Instant::now() + std::time::Duration::from_secs(5),
    );
    assert_ne!(retry.received_at, stored_at);
    assert_eq!(inject_route(&tx, retry).await, InjectOutcome::Unchanged);
    assert_eq!(
        query_received_routes(&tx, LOCAL_PEER).await[0].received_at,
        stored_at,
        "an UNCHANGED re-add does not touch the stored route"
    );
    let best = query_best_routes(&tx).await;
    assert_eq!(best[0].peer, LOCAL_PEER, "the injected route still wins");
    assert_eq!(
        best[0].validation_state,
        rustbgpd_wire::RpkiValidation::Valid
    );
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "no UPDATE or withdraw on a retry"
    );

    drop(tx);
    handle.await.unwrap();
}

/// An injected route is validated against the current VRP table when it is
/// created or replaced, not left `NotFound` until the next covering VRP change.
#[tokio::test]
async fn injected_route_is_rpki_validated_on_insert() {
    use crate::update::InjectOutcome;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    install_vrp_10_0_0_0_24_as65000(&tx).await;

    for (communities, expected) in [
        (vec![1], InjectOutcome::Created),
        (vec![2], InjectOutcome::Replaced),
    ] {
        assert_eq!(
            inject_route(&tx, local_valid_candidate(communities)).await,
            expected
        );
        let local = query_received_routes(&tx, LOCAL_PEER).await;
        assert_eq!(local.len(), 1);
        assert_eq!(
            local[0].validation_state,
            rustbgpd_wire::RpkiValidation::Valid,
            "{expected:?}"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

/// Add-Path does not use the per-client-best OTC skip. A higher-ranked
/// path carrying OTC keeps its rank toward a local Customer and is withheld
/// at commit, so a lower clean path neither takes its place at cap 1 nor
/// moves to its key at cap 2. The diagnostic names the withheld rank, never
/// the path-ID-zero row of the per-client-best arm. Red proof: applying
/// that arm's OTC skip to every multipath walk sends the clean path at cap
/// 1 and gives it the first key at cap 2.
#[test]
fn add_path_otc_blocked_path_keeps_its_rank() {
    use rustbgpd_wire::Ipv6Prefix;
    use std::collections::BTreeSet;

    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 170, 0), 24));
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:170::".parse().unwrap(), 48));
    let marked_source = Ipv4Addr::new(198, 51, 100, 171);
    let clean_source = Ipv4Addr::new(198, 51, 100, 172);
    for send_max in [1, 2] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let target = PeerId::from_addr("192.0.2.170".parse().unwrap());
        manager.handle_update(RibUpdate::SetPeerExportContext {
            peer: target,
            session_id: 0,
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
        });
        let (outbound_tx, mut out_rx) = mpsc::channel(64);
        manager.handle_update(dual_stack_add_path_peer_up(
            target,
            0,
            [send_max; 2],
            outbound_tx,
        ));
        while out_rx.try_recv().is_ok() {}

        for (source, local_pref) in [(marked_source, 200), (clean_source, 100)] {
            let mut routes = Vec::new();
            for prefix in [v4, v6] {
                let mut route = make_route_with_lp(
                    Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 32),
                    source,
                    local_pref,
                );
                route.prefix = prefix;
                if matches!(prefix, Prefix::V6(_)) {
                    route.next_hop = IpAddr::V6("2001:db8:ffff::1".parse().unwrap());
                }
                routes.push(if source == marked_source {
                    with_otc(route, 64512)
                } else {
                    route
                });
            }
            register_test_peer(&mut manager, peer_v4(source), 0);
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: peer_v4(source),
                announced: routes,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            drain_route_chunks(&mut manager);
        }

        let mut announced = BTreeSet::new();
        let mut blocked = BTreeSet::new();
        while let Ok(update) = out_rx.try_recv() {
            announced.extend(
                update
                    .announce
                    .iter()
                    .map(|r| (r.prefix, r.peer, r.path_id)),
            );
            blocked.extend(
                update
                    .otc_blocked
                    .iter()
                    .map(|r| (r.prefix, r.peer, r.path_id)),
            );
        }
        let held: BTreeSet<_> = manager.adj_ribs_out[&target]
            .iter()
            .map(|r| (r.prefix, r.peer, r.path_id))
            .collect();
        let rows = |peer: Ipv4Addr, path_id: u32| -> BTreeSet<_> {
            [v4, v6]
                .into_iter()
                .map(|prefix| (prefix, peer_v4(peer), path_id))
                .collect()
        };
        let expected = if send_max == 1 {
            BTreeSet::new()
        } else {
            rows(clean_source, 2)
        };
        assert_eq!(announced, expected, "send_max {send_max}");
        assert_eq!(held, expected, "send_max {send_max}");
        assert_eq!(blocked, rows(marked_source, 1), "send_max {send_max}");
    }
}

/// The policy counts of a row displaced during a first build see its
/// `AS_PATH`.
#[test]
fn a_displaced_first_build_row_is_judged_by_its_as_path() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut route = make_route(prefix, Ipv4Addr::new(198, 51, 100, 10));
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65000, 65200])],
        }));
    });
    let chain = policy::deny_as_path_65200();
    let hits = rustbgpd_policy::PolicyHitCounters::for_chain(chain.compiled());
    let mut memo = crate::manager::distribution::ExportMemo::default();
    RibManager::count_displaced_first_group_winner(&route, &chain, &hits, &mut memo);
    assert_eq!(hits.term_hits(0, 0), Some(1));
}
