use super::*;
use rustbgpd_rib::AttrSet;

mod clean_reload;
mod clean_reload_random;

#[tokio::test]
async fn process_update_accepts_ipv4_mp_link_local_for_scoped_unnumbered_peer() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let next_hop: Ipv6Addr = "fe80::1".parse().unwrap();
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: IpAddr::V6(next_hop),
            link_local_next_hop: Some(next_hop),
            announced: vec![NlriEntry {
                path_id: 0,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            }],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].next_hop, IpAddr::V6(next_hop));
    assert_eq!(announced[0].link_local_next_hop, Some(next_hop));
    let scope = announced[0]
        .next_hop_scope
        .as_ref()
        .expect("link-local next-hop must carry scope toward FIB");
    assert_eq!(scope.interface.as_ref(), "eth1");
    assert_eq!(scope.ifindex, 7);
}

#[tokio::test]
async fn import_policy_next_hop_rewrite_clears_ipv4_mp_link_local_companion() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let replacement_next_hop: IpAddr = "2001:db8::99".parse().unwrap();
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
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
                set_next_hop: Some(rustbgpd_policy::NextHopAction::Specific(
                    replacement_next_hop,
                )),
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Deny,
    }])));
    let received_next_hop: Ipv6Addr = "fe80::1".parse().unwrap();
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: IpAddr::V6(received_next_hop),
            link_local_next_hop: Some(received_next_hop),
            announced: vec![NlriEntry {
                path_id: 0,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            }],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].next_hop, replacement_next_hop);
    assert_eq!(announced[0].link_local_next_hop, None);
    assert_eq!(announced[0].next_hop_scope, None);
}

/// A scoped link-local peer that did not negotiate Extended Next Hop must
/// not import an IPv4-over-IPv6 link-local `MP_REACH`. Without RFC 8950 the
/// 32-octet next hop is not the expected length (RFC 7606 §7.11), so the
/// session resets rather than dropping the route silently. The positive case
/// is `process_update_accepts_ipv4_mp_link_local_for_scoped_unnumbered_peer`.
#[tokio::test]
async fn process_update_rejects_ipv4_mp_link_local_without_extended_nexthop() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.link_local_next_hop = true;
    install_test_negotiated_session(&mut session, negotiated);
    rfc7606_drain(&mut rib_rx);
    let next_hop: Ipv6Addr = "fe80::1".parse().unwrap();
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            next_hop: IpAddr::V6(next_hop),
            link_local_next_hop: Some(next_hop),
            announced: vec![NlriEntry {
                path_id: 0,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            }],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
    session.process_update(update).await;
    while let Ok(message) = rib_rx.try_recv() {
        assert!(
            !matches!(message, RibUpdate::RoutesReceived { .. }),
            "no route may reach the RIB"
        );
    }
    assert_ne!(session.fsm.state(), SessionState::Established);
    let notification = read_until_notification(&mut server).await;
    assert_eq!(
        notification.code,
        rustbgpd_wire::notification::NotificationCode::UpdateMessage
    );
    assert_eq!(
        notification.subcode,
        rustbgpd_wire::notification::update_subcode::OPTIONAL_ATTRIBUTE_ERROR
    );
}

/// RFC 4659 §3.2.1 requires a 24- or 48-octet VPN-IPv6 next hop; a 12-octet
/// RD + IPv4 next hop under AFI 2 / SAFI 128 is malformed at decode and resets
/// the session with NOTIFICATION 3/9 without installing any `VPNv6` route.
#[tokio::test]
async fn process_update_rejects_vpnv6_12_byte_next_hop_without_installing_route() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::MplsVpn)];
    install_test_negotiated_session(&mut session, negotiated);
    rfc7606_drain(&mut rib_rx);

    let mut path_attrs = Vec::new();
    rustbgpd_wire::attribute::encode_path_attributes(
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ],
        &mut path_attrs,
        true,
        false,
    )
    .unwrap();
    let nlri_route = rustbgpd_wire::VpnNlri {
        labels: vec![rustbgpd_wire::MplsLabelEntry::try_new(16_000, 0, true).unwrap()],
        route_distinguisher: rustbgpd_wire::RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]),
        prefix: rustbgpd_wire::VpnPrefix::v6("2001:db8:1::".parse().unwrap(), 48).unwrap(),
    };
    let mut nlri = Vec::new();
    rustbgpd_wire::vpn::encode_vpnv6_nlri(&[nlri_route], &mut nlri).unwrap();
    let mut mp_value = Vec::new();
    mp_value.extend_from_slice(&(Afi::Ipv6 as u16).to_be_bytes());
    mp_value.push(Safi::MplsVpn as u8);
    mp_value.push(12); // invalid 12-octet RD + IPv4 next hop for VPNv6
    mp_value.extend_from_slice(&[0; 8]);
    mp_value.extend_from_slice(&[192, 0, 2, 1]);
    mp_value.push(0); // Reserved
    mp_value.extend_from_slice(&nlri);
    path_attrs.push(0x80); // Optional
    path_attrs.push(14); // MP_REACH_NLRI
    path_attrs.push(u8::try_from(mp_value.len()).unwrap());
    path_attrs.extend_from_slice(&mp_value);

    let update = UpdateMessage {
        withdrawn_routes: bytes::Bytes::new(),
        path_attributes: bytes::Bytes::from(path_attrs),
        nlri: bytes::Bytes::new(),
    };
    session.process_update(update).await;

    while let Ok(message) = rib_rx.try_recv() {
        assert!(
            !matches!(message, RibUpdate::VpnRoutesReceived { .. }),
            "12-octet VPNv6 next hop must not install any route in the RIB"
        );
    }
    assert_ne!(session.fsm.state(), SessionState::Established);
    let notification = read_until_notification(&mut server).await;
    assert_eq!(
        notification.code,
        rustbgpd_wire::notification::NotificationCode::UpdateMessage
    );
    assert_eq!(
        notification.subcode,
        rustbgpd_wire::notification::update_subcode::OPTIONAL_ATTRIBUTE_ERROR
    );
}

/// ADR-0107 strict-peer ownership covers IPv4 `MP_REACH` with a 4-octet
/// next hop on a session without Extended Next Hop, now that the form is
/// imported: a foreign next hop must be rejected, not slip past the gate.
#[tokio::test]
async fn strict_peer_next_hop_rejects_foreign_ipv4_mp_without_extended_nexthop() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.next_hop_ownership_strict_peer = true;
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let update = |next_hop: Ipv4Addr| {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                Afi::Ipv4,
                IpAddr::V4(next_hop),
                vec![NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                }],
            ))),
        ];
        UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach)
    };
    session
        .process_update(update(Ipv4Addr::new(10, 0, 0, 2)))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1, "conforming next hop must be accepted");
    session
        .process_update(update(Ipv4Addr::new(10, 0, 0, 9)))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected RoutesReceived");
    };
    assert!(announced.is_empty(), "foreign next hop must be rejected");
    assert_eq!(
        withdrawn,
        vec![(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            0
        )]
    );
}

#[tokio::test]
async fn process_update_ignores_ipv4_body_nlri_for_scoped_unnumbered_peer() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
    ];
    let update = UpdateMessage::build(
        &[],
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24),
        }],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert!(
        rib_rx.try_recv().is_err(),
        "scoped link-local peers must not import IPv4 body NLRI"
    );
}

#[tokio::test]
async fn route_server_client_extended_nexthop_preserves_ipv6_next_hop() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let v6_nh: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let update = OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            next_hop: IpAddr::V6(v6_nh),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
            ]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }]
        .into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    };
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .unwrap();
    assert_eq!(mp.afi, Afi::Ipv4);
    assert_eq!(mp.safi, Safi::Unicast);
    assert_eq!(mp.next_hop, IpAddr::V6(v6_nh));
}

#[tokio::test]
async fn unnumbered_ipv4_extended_nexthop_sends_link_local_mp_reach() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let update = OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![make_route(100)].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    };
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("IPv4 unnumbered must use MP_REACH");
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
    assert_eq!(mp.afi, Afi::Ipv4);
    assert_eq!(mp.safi, Safi::Unicast);
    assert_eq!(mp.next_hop, IpAddr::V6(link_local));
    assert_eq!(mp.link_local_next_hop, Some(link_local));
}

#[tokio::test]
async fn unnumbered_ipv4_recomputes_link_local_companion_after_next_hop_self() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let remote_ll: Ipv6Addr = "fe80::2".parse().unwrap();
    let mut route = make_route(100);
    route.next_hop = IpAddr::V6(remote_ll);
    route.link_local_next_hop = Some(remote_ll);
    let update = OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![route].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    };
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("IPv4 unnumbered must use MP_REACH");
    let local_ll: Ipv6Addr = "fe80::1".parse().unwrap();
    assert_eq!(mp.next_hop, IpAddr::V6(local_ll));
    assert_eq!(
        mp.link_local_next_hop,
        Some(local_ll),
        "next-hop-self must not preserve the original remote link-local companion"
    );
}

#[tokio::test]
async fn extended_nexthop_clears_companion_when_primary_next_hop_is_rewritten() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    let (client, mut server) = connected_ipv6_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, true);
    session.negotiated = Some(Arc::new(negotiated));
    let mut route = make_route(100);
    route.next_hop = IpAddr::V6("2001:db8::2".parse().unwrap());
    route.link_local_next_hop = Some("fe80::2".parse().unwrap());
    let update = OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![route].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    };
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("IPv4 extended next-hop must use MP_REACH");
    assert_eq!(mp.next_hop, IpAddr::V6("2001:db8::1".parse().unwrap()));
    assert_eq!(
        mp.link_local_next_hop, None,
        "stale link-local companion must be cleared when the primary next-hop changes"
    );
}

#[tokio::test]
async fn unnumbered_ipv4_without_extended_nexthop_does_not_fallback_to_body_nlri() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    let update = OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![make_route(100)].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    };
    session.send_route_update(update);
    let mut header = [0_u8; 19];
    let result =
        tokio::time::timeout(Duration::from_millis(100), server.read_exact(&mut header)).await;
    assert!(
        result.is_err(),
        "scoped link-local peer must fail closed instead of sending IPv4 body NLRI"
    );
}

#[tokio::test]
async fn ipv4_route_with_ipv6_next_hop_gates_reflection_on_extended_nexthop() {
    let mut route = make_route(100);
    route.next_hop = "2001:db8::1".parse().unwrap();
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
    });

    for (remote_asn, route_server_client) in [(65001, false), (65002, true)] {
        for extended_nexthop in [true, false] {
            let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
            session.config.route_server_client = route_server_client;
            session.negotiated = Some(Arc::new(negotiated_session(remote_asn, extended_nexthop)));
            let profile = session.publish_export_profile();
            let result = profile.probe_announcement(ExportCandidate::Unicast {
                route: &route,
                next_hop_override: None,
            });
            if extended_nexthop {
                result.unwrap();
                let export::PreparedUnicastCandidate::Mp { next_hop, .. } =
                    profile.prepare_unicast_candidate(&route, None).unwrap()
                else {
                    panic!("IPv6 next-hop reflection must use MP_REACH");
                };
                assert_eq!(next_hop, route.next_hop);
            } else {
                let Err(error) = result else {
                    panic!("unchanged IPv6 next-hop requires Extended Next Hop");
                };
                assert_eq!(error, ExportProbeError::Ipv4RequiresExtendedNextHop);
            }
        }
    }
}

#[tokio::test]
async fn ipv4_route_with_ipv6_next_hop_allows_ipv4_rewrite_without_extended_nexthop() {
    use rustbgpd_policy::NextHopAction;

    let mut route = make_route(100);
    route.next_hop = "2001:db8::1".parse().unwrap();
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
    });
    let local_ipv4 = Ipv4Addr::new(10, 0, 0, 1);
    let specific_ipv4 = Ipv4Addr::new(192, 0, 2, 99);

    for (remote_asn, route_server_client, nh_override, expected) in [
        (65002, false, None, local_ipv4),
        (65001, false, Some(NextHopAction::Self_), local_ipv4),
        (65002, true, Some(NextHopAction::Self_), local_ipv4),
        (
            65001,
            false,
            Some(NextHopAction::Specific(IpAddr::V4(specific_ipv4))),
            specific_ipv4,
        ),
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
        session.config.route_server_client = route_server_client;
        session.negotiated = Some(Arc::new(negotiated_session(remote_asn, false)));
        let profile = session.publish_export_profile();
        profile
            .probe_announcement(ExportCandidate::Unicast {
                route: &route,
                next_hop_override: nh_override.as_ref(),
            })
            .unwrap();
        let export::PreparedUnicastCandidate::Ipv4Body { attrs, .. } = profile
            .prepare_unicast_candidate(&route, nh_override.as_ref())
            .unwrap()
        else {
            panic!("IPv4 rewrite without Extended Next Hop must use body NLRI");
        };
        assert!(attrs.contains(&PathAttribute::NextHop(expected)));
    }
}

#[tokio::test]
async fn route_server_client_ipv6_preserves_next_hop() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let v6_nh: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let update = OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![Route {
            prefix: Prefix::V6(Ipv6Prefix::new(v6_nh, 64)),
            next_hop: IpAddr::V6(v6_nh),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
            ]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }]
        .into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    };
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .unwrap();
    assert_eq!(mp.afi, Afi::Ipv6);
    assert_eq!(mp.safi, Safi::Unicast);
    assert_eq!(mp.next_hop, IpAddr::V6(v6_nh));
    assert_eq!(mp.link_local_next_hop, None);
}

#[tokio::test]
async fn ipv6_next_hop_self_clears_stale_link_local_companion() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let remote_global: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let mut route = make_v6_unicast_route(remote_global);
    route.link_local_next_hop = Some("fe80::2".parse().unwrap());
    let update = OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![route].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    };
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .unwrap();
    assert_eq!(mp.afi, Afi::Ipv6);
    assert_eq!(mp.safi, Safi::Unicast);
    assert_eq!(mp.next_hop, IpAddr::V6("2001:db8::1".parse().unwrap()));
    assert_eq!(
        mp.link_local_next_hop, None,
        "IPv6 next-hop-self must not preserve an upstream link-local companion"
    );
}

#[tokio::test]
async fn scoped_peer_does_not_send_ipv6_unicast_with_link_local_primary_next_hop() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
    configure_scoped_link_local_peer(&mut session);
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    let mut negotiated = negotiated_session(65001, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let route = make_v6_unicast_route("2001:db8::2".parse().unwrap());
    assert_eq!(
        prepared_next_hop(
            session
                .publish_export_profile()
                .prepare_unicast_candidate(&route, Some(&rustbgpd_policy::NextHopAction::Self_))
        ),
        Err(ExportProbeError::MissingIpv6NextHop),
        "IPv6 unicast must not reuse the IPv4 ENHE scoped link-local relaxation"
    );
}

/// ADR-0107 strict-peer `NEXT_HOP` ownership, classic IPv4 body NLRI: a
/// conforming next-hop (the session's own address) is accepted; a foreign
/// next-hop is rejected pre-policy — withdrawals from the same UPDATE
/// still flow, a previously accepted identity is retired treat-as-withdraw
/// style, and a first-seen rejection stays silent. The spoofed UPDATE
/// carries RFC 7999 BLACKHOLE, pinning ADR-0107 §5: a community is never
/// an ownership bypass. Break-to-red: eager prototype construction fails the
/// conforming zero count; per-identity ownership construction fails count one.
#[tokio::test]
async fn strict_peer_next_hop_rejects_foreign_ipv4_body_and_withdraws_replacement() {
    use rustbgpd_telemetry::reason_labels::ImportRejectReason;

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.next_hop_ownership_strict_peer = true;
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let accepted = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let first_seen = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let withdrawn_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let attrs = |next_hop: Ipv4Addr, blackhole: bool| {
        let mut attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(next_hop),
        ];
        if blackhole {
            // RFC 7999 BLACKHOLE (65535:666).
            attrs.push(PathAttribute::Communities(vec![0xFFFF_029A]));
        }
        attrs
    };
    // Conforming: the wire next-hop is the advertising session's address.
    session
        .process_update(UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: accepted,
            }],
            &[],
            &attrs(Ipv4Addr::new(10, 0, 0, 2), false),
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(
        announced.len(),
        1,
        "conforming next-hop must be accepted under strict_peer"
    );
    assert_eq!(rejected_route_prototype_builds(&session), 0);
    // Foreign next-hop (another member's address) + BLACKHOLE: rejected
    // pre-policy; the accepted identity is withdrawn, the first-seen one
    // stays silent, and the explicit withdrawal is preserved.
    session
        .process_update(UpdateMessage::build(
            &[
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: accepted,
                },
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: first_seen,
                },
            ],
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: withdrawn_prefix,
            }],
            &attrs(Ipv4Addr::new(10, 0, 0, 9), true),
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected RoutesReceived");
    };
    assert!(
        announced.is_empty(),
        "foreign next-hop must be rejected even with BLACKHOLE attached"
    );
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn.contains(&(Prefix::V4(withdrawn_prefix), 0)));
    assert!(
        withdrawn.contains(&(Prefix::V4(accepted), 0)),
        "rejected replacement must retire the exact prior identity"
    );
    assert!(
        !withdrawn.contains(&(Prefix::V4(first_seen), 0)),
        "first-seen rejections must stay silent"
    );
    assert_eq!(session.known_prefix_count(), 0);
    let retained = session.rejected_routes.snapshot();
    assert_eq!(retained.len(), 2);
    assert_eq!(retained[0].1.rejected_at, retained[1].1.rejected_at);
    assert_eq!(rejected_route_prototype_builds(&session), 1);
    for (key, entry) in retained {
        assert!(
            key == retention_key(accepted) || key == retention_key(first_seen),
            "ownership retention must keep each rejected identity"
        );
        assert_eq!(entry.reason, ImportRejectReason::NextHopOwnership);
        assert_eq!(entry.next_hop, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))));
    }
}

/// ADR-0107 strict-peer over MP IPv6 unicast: a conforming global
/// next-hop is accepted; a foreign one is rejected with exact replacement
/// withdrawal and explain tombstones (mirrors the OTC sibling test).
#[expect(
    clippy::too_many_lines,
    reason = "pins conforming acceptance, foreign rejection, replacement withdrawal, first-seen gating, and explain tombstones in one flow"
)]
#[tokio::test]
async fn strict_peer_next_hop_rejects_foreign_ipv6_mp_and_withdraws_replacement() {
    use super::import_decision_cache::{CachedOutcome, ImportDecisionKey, LookupResult};
    use rustbgpd_wire::{MpReachNlri, NlriEntry};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.next_hop_ownership_strict_peer = true;
    session.import_explain_enabled = true;
    session.peer_ip = "2001:db8::2".parse().unwrap();
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    let accepted = Prefix::V6(Ipv6Prefix::new("2001:db8:473:1::".parse().unwrap(), 64));
    let first_seen = Prefix::V6(Ipv6Prefix::new("2001:db8:473:2::".parse().unwrap(), 64));
    let attrs = |next_hop: &str, announced: Vec<NlriEntry>| {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: next_hop.parse().unwrap(),
                link_local_next_hop: None,
                announced,
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ]
    };
    session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &attrs(
                "2001:db8::2",
                vec![NlriEntry {
                    path_id: 0,
                    prefix: accepted,
                }],
            ),
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected conforming MP route accepted");
    };
    assert_eq!(announced.len(), 1);

    session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &attrs(
                "2001:db8::99",
                vec![
                    NlriEntry {
                        path_id: 0,
                        prefix: accepted,
                    },
                    NlriEntry {
                        path_id: 0,
                        prefix: first_seen,
                    },
                ],
            ),
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("accepted replacement must become a withdrawal")
    else {
        panic!("expected RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(accepted, 0)]);
    assert_eq!(session.known_prefix_count(), 0);
    assert!(
        rib_rx.try_recv().is_err(),
        "first-seen rejects must stay silent"
    );
    let key = |prefix| ImportDecisionKey {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
        prefix,
        path_id: 0,
    };
    match session
        .import_decision_cache
        .lookup(&key(accepted), session.import_policy_generation)
    {
        LookupResult::Hit(decision) => {
            assert_eq!(decision.outcome, CachedOutcome::Withdrawn);
        }
        other => panic!("expected ownership-withdrawn {accepted}, got {other:?}"),
    }
    assert!(matches!(
        session
            .import_decision_cache
            .lookup(&key(first_seen), session.import_policy_generation),
        LookupResult::NotSeen
    ));
}

/// An IPv4 session cannot own an IPv6 `MP_REACH_NLRI` next hop; strict-peer
/// rejects the replacement as foreign and retires an existing route.
#[tokio::test]
async fn strict_peer_ipv4_session_rejects_ipv6_mp_replacement() {
    use rustbgpd_telemetry::reason_labels::ImportRejectReason;
    use rustbgpd_wire::{MpReachNlri, NlriEntry};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:737::".parse().unwrap(), 48));
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            "2001:db8::2".parse().unwrap(),
            vec![NlriEntry { path_id: 0, prefix }],
        ))),
    ];
    session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial route");
    };
    assert_eq!(announced.len(), 1);

    session.config.next_hop_ownership_strict_peer = true;
    session
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;

    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("foreign replacement must withdraw")
    else {
        panic!("expected RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(prefix, 0)]);
    let retained = session.rejected_routes.snapshot();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].1.reason, ImportRejectReason::NextHopOwnership);
    assert_eq!(retained[0].1.next_hop, Some("2001:db8::2".parse().unwrap()));
}

/// iBGP body NLRI without `NEXT_HOP` is missing a well-known attribute, so a
/// replacement withdraws the earlier route (RFC 4271 §5.1.3, RFC 7606 §3(d)).
/// The transport address family makes no difference; see the IPv4 case below.
#[tokio::test]
async fn ibgp_body_nlri_without_next_hop_over_ipv6_transport_is_withdrawn() {
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
    ];
    let build = |attrs: &[PathAttribute]| {
        UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 9, 0, 0), 24),
            }],
            &[],
            attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    };
    let update = || build(&attrs);
    let mut with_next_hop = attrs.clone();
    with_next_hop.push(PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)));
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 9, 0, 0), 24));
    // (announced next hops, withdrawn prefixes) the session sent to the RIB.
    let received = |rib_rx: &mut mpsc::Receiver<RibUpdate>| -> (Vec<IpAddr>, Vec<Prefix>) {
        let (mut next_hops, mut withdrawn_prefixes) = (Vec::new(), Vec::new());
        while let Ok(update) = rib_rx.try_recv() {
            if let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = update
            {
                next_hops.extend(announced.iter().map(|route| route.next_hop));
                withdrawn_prefixes.extend(withdrawn.iter().map(|(prefix, _)| *prefix));
            }
        }
        (next_hops, withdrawn_prefixes)
    };

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    session.peer_ip = "2001:db8::2".parse().unwrap();
    install_test_negotiated_session(&mut session, negotiated_session(65001, false));
    // Announced with an explicit NEXT_HOP first, so the RIB holds the route
    // the treat-as-withdraw must remove.
    session.process_update(build(&with_next_hop)).await;
    assert_eq!(
        received(&mut rib_rx),
        (vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))], Vec::new())
    );
    session.process_update(update()).await;
    assert_eq!(received(&mut rib_rx), (Vec::new(), vec![prefix]));
}

#[tokio::test]
async fn rfc4271_ibgp_classic_replacement_without_next_hop_withdraws_over_ipv4() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    install_test_negotiated_session(&mut session, negotiated_session(65001, false));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut attrs = rfc7606_attr_bytes(&[0x40, 5, 4, 0, 0, 0, 100]);
    session
        .process_update(rfc7606_update(attrs.clone(), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected the original announcement");
    };
    assert_eq!(announced[0].prefix, Prefix::V4(prefix));

    attrs.drain(13..20); // Remove only NEXT_HOP, retaining LOCAL_PREF.
    session
        .process_update(rfc7606_update(attrs, &[prefix]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected a replacement withdrawal");
    };
    assert!(announced.is_empty(), "must not invent a session next hop");
    assert_eq!(withdrawn, [(Prefix::V4(prefix), 0)]);
}

/// A dual-family strict-peer session with the member at `peer_ip`.
fn strict_peer_session(peer_ip: &str) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.next_hop_ownership_strict_peer = true;
    session.peer_ip = peer_ip.parse().unwrap();
    let mut negotiated = negotiated_session(65002, true);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    (session, rib_rx)
}

/// An UPDATE as BIRD and FRR send it: the next hops verbatim on the wire.
fn next_hops_update(afi: Afi, next_hops: &[&str]) -> UpdateMessage {
    let next_hops: Vec<_> = next_hops.iter().map(|hop| hop.parse().unwrap()).collect();
    raw_unicast_mp_reach_update(afi, &next_hops, 0)
}

/// The amended ADR-0107 §2: a directly connected member sends its global
/// address and a link-local companion (RFC 2545 §3), for IPv6 and for
/// RFC 8950 IPv4 routes. The global address decides, and a companion, the
/// member's own or another member's, is not stored and reaches no member.
#[tokio::test]
async fn strict_peer_accepts_the_own_global_next_hop_without_its_companion() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for companion in ["fe80::2", "fe80::99"] {
            let (mut session, mut rib_rx) = strict_peer_session("2001:db8::2");
            session
                .process_update(next_hops_update(afi, &["2001:db8::2", companion]))
                .await;
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = rib_rx.try_recv().expect("the route is accepted")
            else {
                panic!("expected RoutesReceived");
            };
            assert_eq!(withdrawn, [] as [(rustbgpd_wire::Prefix, u32); 0]);
            let [route] = announced.as_slice() else {
                panic!("expected one route: {announced:?}");
            };
            assert_eq!(route.prefix, unicast_prefix(afi));
            assert_eq!(route.next_hop, session.peer_ip);
            assert_eq!(route.link_local_next_hop, None, "{afi:?} {companion}");
            assert_eq!(route.next_hop_scope, None);
            assert!(session.rejected_routes.snapshot().is_empty());

            for scoped in [false, true] {
                let (mut other, _rib_rx) = make_test_session_with_rib(65001, 65003);
                other.config.route_server_client = true;
                if scoped {
                    configure_scoped_link_local_peer(&mut other);
                }
                let mp = exported_unchanged_next_hop(other, 65003, route.clone()).await;
                assert_eq!(mp.next_hop, session.peer_ip);
                assert_eq!(mp.link_local_next_hop, None, "scoped={scoped}");
            }
        }
    }
}

/// A foreign global next hop is rejected with and without a companion, and
/// so is one whose companion is the member's own. Each rejection withdraws
/// the route accepted before it.
#[tokio::test]
async fn strict_peer_rejects_a_foreign_global_next_hop_beside_any_companion() {
    let foreign = "2001:db8::99";
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for next_hops in [
            &[foreign][..],
            &[foreign, "fe80::2"],
            &[foreign, "fe80::99"],
        ] {
            let (mut session, mut rib_rx) = strict_peer_session("2001:db8::2");
            for (next_hops, accepted) in
                [(&["2001:db8::2", "fe80::2"][..], true), (next_hops, false)]
            {
                session
                    .process_update(next_hops_update(afi, next_hops))
                    .await;
                let RibUpdate::RoutesReceived {
                    announced,
                    withdrawn,
                    ..
                } = rib_rx.try_recv().unwrap()
                else {
                    panic!("expected RoutesReceived");
                };
                assert_eq!(announced.len(), usize::from(accepted), "{next_hops:?}");
                let expected = if accepted {
                    vec![]
                } else {
                    vec![(unicast_prefix(afi), 0)]
                };
                assert_eq!(withdrawn, expected, "{next_hops:?}");
            }
            assert_eq!(ownership_rejections(&session), ["foreign_next_hop"]);
        }
    }
}

/// On an interface-bound link-local session export could forward a companion
/// to another session on that interface, so a pair still fails closed there,
/// even with the session's own address in it.
#[tokio::test]
async fn strict_peer_rejects_a_companion_on_a_link_local_session() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for companion in ["fe80::2", "fe80::99"] {
            let (mut session, mut rib_rx) = strict_peer_session("fe80::2");
            configure_scoped_link_local_peer(&mut session);
            session
                .process_update(next_hops_update(afi, &["2001:db8::2", companion]))
                .await;
            assert!(rib_rx.try_recv().is_err(), "{afi:?} {companion}");
            assert_eq!(
                ownership_rejections(&session),
                ["unverified_link_local_companion"]
            );
        }
    }
}

/// The ownership reason of each retained rejection.
fn ownership_rejections(session: &PeerSession) -> Vec<String> {
    use rustbgpd_telemetry::reason_labels::ImportRejectReason;
    let rejected = session.rejected_routes.snapshot();
    rejected
        .into_iter()
        .map(|(_, entry)| {
            assert_eq!(entry.reason, ImportRejectReason::NextHopOwnership);
            entry.detail.expect("the ownership reason")
        })
        .collect()
}

/// The ownership gate is opt-in: without `next_hop_ownership =
/// "strict_peer"` a third-party next-hop keeps flowing (RFC 7947
/// transparency), pinning that ADR-0107 changes nothing by default.
#[tokio::test]
async fn next_hop_ownership_disabled_by_default_accepts_foreign_next_hop() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 9)),
    ];
    session
        .process_update(UpdateMessage::build(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(
        announced.len(),
        1,
        "default (unset) must preserve transparent behavior"
    );
}

/// Send one outbound update to an Extended Next Hop session and return the
/// raw UPDATE as written to the wire.
async fn send_extended_nexthop_update(
    route_server_client: bool,
    scoped: bool,
    announce: Vec<Route>,
    withdraw: Vec<(Prefix, u32)>,
) -> UpdateMessage {
    let next_hop_override = vec![None; announce.len()];
    send_unicast_update(
        true,
        route_server_client,
        scoped,
        announce,
        next_hop_override,
        withdraw,
    )
    .await
}

/// Send one outbound unicast update and return the raw UPDATE as written.
async fn send_unicast_update(
    extended_nexthop: bool,
    route_server_client: bool,
    scoped: bool,
    announce: Vec<Route>,
    next_hop_override: Vec<Option<rustbgpd_policy::NextHopAction>>,
    withdraw: Vec<(Prefix, u32)>,
) -> UpdateMessage {
    send_unicast_update_with_local_addr(
        None,
        extended_nexthop,
        route_server_client,
        scoped,
        announce,
        next_hop_override,
        withdraw,
    )
    .await
}

/// Send one outbound unicast update with an optional socket-local address
/// override for fixtures that need a routable IPv4 transport.
async fn send_unicast_update_with_local_addr(
    local_addr: Option<IpAddr>,
    extended_nexthop: bool,
    route_server_client: bool,
    scoped: bool,
    announce: Vec<Route>,
    next_hop_override: Vec<Option<rustbgpd_policy::NextHopAction>>,
    withdraw: Vec<(Prefix, u32)>,
) -> UpdateMessage {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    if scoped {
        configure_scoped_link_local_peer(&mut session);
    }
    session.config.route_server_client = route_server_client;
    session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    if let Some(local_addr) = local_addr {
        session.test_set_export_local_addr(Some(local_addr));
    }
    session.negotiated = Some(Arc::new(negotiated_session(65002, extended_nexthop)));
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.next_hop_override = next_hop_override.into();
    update.announce = announce.into();
    update.withdraw = withdraw;
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    msg
}

#[tokio::test]
async fn scoped_extended_nexthop_global_self_hop_has_no_link_local_companion() {
    let msg =
        send_unicast_update(true, false, true, vec![make_route(100)], vec![None], vec![]).await;
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("scoped IPv4 uses MP_REACH");
    assert_eq!((mp.afi, mp.safi), (Afi::Ipv4, Safi::Unicast));
    assert_eq!(mp.next_hop, "2001:db8::1".parse::<IpAddr>().unwrap());
    assert_eq!(mp.link_local_next_hop, None);
}

/// Send one unchanged-next-hop route carrying a link-local companion through
/// the real export path and return the companion that reached the wire.
async fn exported_link_local_companion(
    remote_asn: u32,
    route_server_client: bool,
    scoped_outbound: bool,
    source_ifindex: Option<u32>,
    afi: Afi,
) -> Option<Ipv6Addr> {
    let primary: IpAddr = "2001:db8::2".parse().unwrap();
    let companion: Ipv6Addr = "fe80::a8c1:1".parse().unwrap();
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix = match afi {
        Afi::Ipv4 => Prefix::V4(v4_prefix),
        _ => Prefix::V6(Ipv6Prefix::new("2001:db8:5::".parse().unwrap(), 48)),
    };
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
    session.config.route_server_client = route_server_client;
    if scoped_outbound {
        configure_scoped_link_local_peer(&mut session);
    }
    let mut route = make_sourced_route(Ipv4Addr::new(10, 0, 0, 3), v4_prefix, 65003);
    route.prefix = prefix;
    route.next_hop = primary;
    route.link_local_next_hop = Some(companion);
    route.next_hop_scope = source_ifindex.map(|ifindex| {
        Box::new(rustbgpd_rib::NextHopScope {
            interface: Arc::from("eth1"),
            ifindex,
        })
    });
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
    });
    let mp = exported_unchanged_next_hop(session, remote_asn, route).await;
    assert_eq!((mp.afi, mp.safi), (afi, Safi::Unicast));
    assert_eq!(mp.next_hop, primary, "the global next hop stays unchanged");
    assert_eq!(mp.announced, vec![NlriEntry { path_id: 0, prefix }]);
    mp.link_local_next_hop
}

/// Send one route through the real export path without a next-hop change and
/// return the `MP_REACH_NLRI` that reached the wire.
async fn exported_unchanged_next_hop(
    mut session: PeerSession,
    remote_asn: u32,
    route: Route,
) -> MpReachNlri {
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(remote_asn, true);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce = vec![route].into();
    update.next_hop_override = vec![None].into();
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    parsed
        .attributes
        .into_iter()
        .find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(*mp),
            _ => None,
        })
        .expect("IPv6 primary uses MP_REACH")
}

/// The export policy runs in the RIB, before the writer sees the route.
/// A new global address must not be paired with the old router's link-local.
#[expect(
    clippy::too_many_lines,
    reason = "keep the same-link reflection setup, RIB policy and decoded wire controls together"
)]
#[tokio::test]
async fn reflected_ipv6_rewrite_drops_the_received_companion_on_the_same_link() {
    use rustbgpd_policy::NextHopAction;

    let received = "2001:db8::3".parse().unwrap();
    let companion = "fe80::3".parse().unwrap();
    let local = "2001:db8::1".parse().unwrap();
    let other = "2001:db8::4".parse().unwrap();
    for (action, primary, secondary) in [
        (None, received, Some(companion)),
        (Some(NextHopAction::Self_), local, None),
        (
            Some(NextHopAction::Specific(IpAddr::V6(other))),
            other,
            None,
        ),
    ] {
        let (mut session, rib_rx) = make_test_session_with_rib(65001, 65001);
        configure_scoped_link_local_peer(&mut session);
        let cluster = Ipv4Addr::new(10, 0, 0, 1);
        session.config.cluster_id = Some(cluster);
        session.config.route_reflector_client = true;
        session.config.local_ipv6_nexthop = Some(local);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut negotiated = negotiated_session(65001, false);
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(negotiated));
        session.publish_export_profile();

        let (_query_tx, query_rx) = mpsc::channel(8);
        let manager =
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, Some(cluster), BgpMetrics::new());
        let task = tokio::spawn(manager.run());
        let source = PeerId::from_addr(IpAddr::V6(companion));
        let originator = Ipv4Addr::new(10, 0, 0, 3);
        let target = session.rib_peer();
        let tx = &session.rib_tx;
        let register = |peer, peer_router_id, outbound_tx, export_policy| RibUpdate::PeerUp {
            peer,
            peer_router_id,
            outbound_tx,
            export_policy,
            peer_asn: 65001,
            session_id: 0,
            supersedes: None,
            sendable_families: vec![(Afi::Ipv6, Safi::Unicast)],
            is_ebgp: false,
            route_reflector_client: peer == target,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        };
        let (source_tx, _source_rx) = mpsc::channel(8);
        tx.send(register(source, originator, source_tx, None))
            .await
            .unwrap();
        let mut route = make_v6_unicast_route(received);
        route.peer = source;
        route.peer_router_id = originator;
        route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
        route.link_local_next_hop = Some(companion);
        route.next_hop_scope = session.link_local_next_hop_scope.clone().map(Box::new);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::LocalPref(100));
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
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer: target,
            session_id: 0,
            encoder: session.export_encoder.clone(),
        })
        .await
        .unwrap();
        let (out, mut rx) = mpsc::channel(8);
        tx.send(register(
            target,
            Ipv4Addr::new(10, 0, 0, 2),
            out,
            action.map(set_next_hop_import),
        ))
        .await
        .unwrap();
        let dump = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dump.announce.len(), 1);
        session.send_route_update(dump);
        let Message::Update(frame) = read_single_bgp_message(&mut server).await else {
            panic!("expected reflected UPDATE");
        };
        task.abort();
        let attrs = frame.parse(true, false, &[]).unwrap().attributes;
        assert!(attrs.contains(&PathAttribute::OriginatorId(originator)));
        assert!(attrs.contains(&PathAttribute::ClusterList(vec![cluster])));
        let mp = attrs
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .unwrap();
        assert_eq!(mp.next_hop, IpAddr::V6(primary));
        assert_eq!(
            mp.link_local_next_hop, secondary,
            "reflected primary {primary}"
        );
    }
}

/// RFC 2545 §3: a received link-local companion is forwarded only to a peer
/// on the link it was received from. Everyone else gets the 16-octet form.
#[tokio::test]
async fn unchanged_next_hop_forwards_link_local_companion_only_on_its_link() {
    let companion: Ipv6Addr = "fe80::a8c1:1".parse().unwrap();
    // (case, remote ASN, route-server client, scoped outbound, source ifindex, kept)
    let cases = [
        (
            "route-server client off link",
            65002,
            true,
            false,
            None,
            false,
        ),
        (
            "route-server client, scoped source",
            65002,
            true,
            false,
            Some(7),
            false,
        ),
        (
            "route-server client same interface",
            65002,
            true,
            true,
            Some(7),
            true,
        ),
        (
            "route-server client other interface",
            65002,
            true,
            true,
            Some(8),
            false,
        ),
        (
            "ibgp over global transport",
            65001,
            false,
            false,
            None,
            false,
        ),
        (
            "ibgp over global transport, scoped source",
            65001,
            false,
            false,
            Some(7),
            false,
        ),
        ("same interface", 65001, false, true, Some(7), true),
        ("other interface", 65001, false, true, Some(8), false),
        (
            "scoped outbound, unscoped source",
            65001,
            false,
            true,
            None,
            false,
        ),
    ];
    for (case, remote_asn, rs_client, scoped, source_ifindex, kept) in cases {
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            assert_eq!(
                Box::pin(exported_link_local_companion(
                    remote_asn,
                    rs_client,
                    scoped,
                    source_ifindex,
                    afi
                ))
                .await,
                kept.then_some(companion),
                "{case} {afi:?}"
            );
        }
    }
}

#[tokio::test]
async fn received_link_local_companion_records_the_receiving_interface() {
    for scoped in [false, true] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        if scoped {
            configure_scoped_link_local_peer(&mut session);
        }
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(negotiated));
        let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:5::".parse().unwrap(), 48));
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: "2001:db8::2".parse().unwrap(),
                link_local_next_hop: Some("fe80::a8c1:1".parse().unwrap()),
                announced: vec![NlriEntry { path_id: 0, prefix }],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
        session.process_update(update).await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected RoutesReceived");
        };
        assert_eq!(announced.len(), 1);
        assert_eq!(
            announced[0].link_local_next_hop,
            Some("fe80::a8c1:1".parse().unwrap())
        );
        assert_eq!(
            announced[0]
                .next_hop_scope
                .as_deref()
                .map(|scope| (scope.interface.as_ref(), scope.ifindex)),
            scoped.then_some(("eth1", 7)),
            "scoped={scoped}"
        );
    }
}

/// `(type code, value)` for each attribute in an encoded path-attribute block.
pub(super) fn attribute_values(mut attrs: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while let [flags, code, rest @ ..] = attrs {
        let (len, rest) = if flags & 0x10 == 0 {
            (usize::from(rest[0]), &rest[1..])
        } else {
            (
                usize::from(u16::from_be_bytes([rest[0], rest[1]])),
                &rest[2..],
            )
        };
        out.push((*code, &rest[..len]));
        attrs = &rest[len..];
    }
    out
}

/// Attribute type codes present in an encoded path-attribute block.
fn attribute_type_codes(attrs: &[u8]) -> Vec<u8> {
    attribute_values(attrs)
        .into_iter()
        .map(|(code, _)| code)
        .collect()
}

#[tokio::test]
async fn extended_nexthop_ipv4_next_hop_uses_body_nlri() {
    // Route-server client route passed through with its IPv4 next hop.
    let msg = send_extended_nexthop_update(true, false, vec![make_route(100)], vec![]).await;
    assert!(msg.withdrawn_routes.is_empty());
    assert_eq!(&msg.nlri[..], &[24, 10, 0, 0], "10.0.0.0/24 in body NLRI");
    let codes = attribute_type_codes(&msg.path_attributes);
    assert!(!codes.contains(&14), "no MP_REACH_NLRI: {codes:?}");
    // NEXT_HOP: flags 0x40, type 3, length 4, 10.0.0.2.
    assert!(
        msg.path_attributes
            .windows(7)
            .any(|w| w == [0x40, 3, 4, 10, 0, 0, 2]),
        "classic NEXT_HOP 10.0.0.2 expected"
    );
}

#[tokio::test]
async fn extended_nexthop_ipv4_withdrawal_uses_body_withdrawn_routes() {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let msg = send_extended_nexthop_update(true, false, vec![], vec![(prefix, 0)]).await;
    assert_eq!(&msg.withdrawn_routes[..], &[24, 10, 0, 0]);
    assert!(msg.path_attributes.is_empty(), "no MP_UNREACH_NLRI");
    assert!(msg.nlri.is_empty());
}

#[tokio::test]
async fn extended_nexthop_ipv6_next_hop_still_uses_mp_reach() {
    let mut route = make_route(100);
    route.next_hop = IpAddr::V6("2001:db8::2".parse().unwrap());
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
    });
    let msg = send_extended_nexthop_update(true, false, vec![route], vec![]).await;
    assert!(msg.nlri.is_empty(), "IPv4 NLRI must stay in MP_REACH_NLRI");
    let mut codes = attribute_type_codes(&msg.path_attributes);
    codes.sort_unstable();
    assert_eq!(codes, vec![1, 2, 14]);
    let parsed = msg.parse(true, false, &[]).unwrap();
    assert!(
        parsed
            .attributes
            .contains(&PathAttribute::Origin(Origin::Igp))
    );
    assert!(parsed.attributes.contains(&PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65002])],
    })));
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("MP_REACH_NLRI");
    assert_eq!((mp.afi, mp.safi), (Afi::Ipv4, Safi::Unicast));
    assert_eq!(mp.next_hop, IpAddr::V6("2001:db8::2".parse().unwrap()));
}

/// eBGP over IPv4 with both unicast families and Extended Next Hop for IPv4,
/// but no `local_ipv6_nexthop`: IPv4 routes fall back to the local IPv4
/// address as classic `NEXT_HOP` instead of being refused for lack of an
/// IPv6 next hop. A scoped link-local session still refuses.
#[tokio::test]
async fn ebgp_extended_nexthop_without_ipv6_next_hop_sends_ipv4_body() {
    for scoped in [false, true] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        if scoped {
            configure_scoped_link_local_peer(&mut session);
        }
        let (client, mut server) = connected_stream_pair().await;
        let local = match client.local_addr().unwrap().ip() {
            IpAddr::V4(local) => local,
            IpAddr::V6(_) => unreachable!("IPv4 loopback stream"),
        };
        session.test_install_stream(client);
        let mut negotiated = negotiated_session(65002, true);
        negotiated.negotiated_families =
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(negotiated));
        let profile = session.publish_export_profile();
        let route = make_route(100);
        let prepared = profile.prepare_unicast_candidate(&route, None);
        let probe = profile.probe_announcement(ExportCandidate::Unicast {
            route: &route,
            next_hop_override: None,
        });
        if scoped {
            assert_eq!(prepared.err(), Some(ExportProbeError::MissingIpv6NextHop));
            assert_eq!(probe.err(), Some(ExportProbeError::MissingIpv6NextHop));
            continue;
        }
        let Ok(export::PreparedUnicastCandidate::Ipv4Body { attrs, .. }) = prepared else {
            panic!("IPv4 route must prepare as body NLRI: {:?}", prepared.err());
        };
        let next_hops: Vec<_> = attrs
            .iter()
            .filter(|attr| matches!(attr, PathAttribute::NextHop(_)))
            .collect();
        assert_eq!(next_hops, [&PathAttribute::NextHop(local)]);
        assert_eq!(probe.err(), None, "preflight must agree");

        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(profile);
        update.next_hop_override = vec![None].into();
        update.announce = vec![route].into();
        session.send_route_update(update);
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected UPDATE");
        };
        assert_eq!(&msg.nlri[..], &[24, 10, 0, 0], "10.0.0.0/24 in body NLRI");
        let codes = attribute_type_codes(&msg.path_attributes);
        assert!(!codes.contains(&14), "no MP_REACH_NLRI: {codes:?}");
        let octets = local.octets();
        assert!(
            msg.path_attributes
                .windows(7)
                .any(|w| w == [0x40, 3, 4, octets[0], octets[1], octets[2], octets[3]]),
            "classic NEXT_HOP {local} expected"
        );
    }
}

#[tokio::test]
async fn ebgp_extended_nexthop_over_ipv4_keeps_body_with_configured_ipv6() {
    let local = Ipv4Addr::new(192, 0, 2, 10);
    for action in [None, Some(rustbgpd_policy::NextHopAction::Self_)] {
        let msg = send_unicast_update_with_local_addr(
            Some(IpAddr::V4(local)),
            true,
            false,
            false,
            vec![make_route(100)],
            vec![action],
            vec![],
        )
        .await;
        assert_eq!(&msg.nlri[..], &[24, 10, 0, 0]);
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert!(parsed.attributes.contains(&PathAttribute::NextHop(local)));
        assert!(!attribute_type_codes(&msg.path_attributes).contains(&14));
    }
}

#[tokio::test]
async fn ebgp_extended_nexthop_over_loopback_next_hop_passes_receiver_validation() {
    let configured: IpAddr = "2001:db8::1".parse().unwrap();
    for action in [None, Some(rustbgpd_policy::NextHopAction::Self_)] {
        let msg = send_unicast_update(
            true,
            false,
            false,
            vec![make_route(100)],
            vec![action],
            vec![],
        )
        .await;
        let parsed = msg.parse(true, false, &[]).unwrap();
        let has_body_nlri = !parsed.announced.is_empty();
        let has_nlri = has_body_nlri
            || parsed
                .attributes
                .iter()
                .any(|attr| matches!(attr, PathAttribute::MpReachNlri(_)));
        let validation = rustbgpd_wire::validate::validate_update_attributes(
            &parsed.attributes,
            has_nlri,
            has_body_nlri,
        );
        assert!(
            validation.is_ok(),
            "Extended Next Hop with a configured IPv6 next hop must pass receiver validation: {validation:?}"
        );
        let sent_next_hop = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp.next_hop),
            PathAttribute::NextHop(addr) => Some(IpAddr::V4(*addr)),
            _ => None,
        });
        assert_eq!(sent_next_hop, Some(configured));
    }
}

#[tokio::test]
async fn scoped_extended_nexthop_ipv4_withdrawal_stays_mp_unreach() {
    // Unnumbered receivers ignore IPv4 body NLRI, so the MP form stays.
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let msg = send_extended_nexthop_update(false, true, vec![], vec![(prefix, 0)]).await;
    assert!(msg.withdrawn_routes.is_empty());
    assert_eq!(attribute_type_codes(&msg.path_attributes), vec![15]);
}

#[tokio::test]
async fn specific_ipv4_next_hop_override_is_the_body_next_hop() {
    // Source route carries NEXT_HOP 10.0.0.2; export policy sets 192.0.2.99.
    let set = Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(
        Ipv4Addr::new(192, 0, 2, 99),
    )));
    for extended_nexthop in [true, false] {
        let msg = send_unicast_update(
            extended_nexthop,
            true,
            false,
            vec![make_route(100)],
            vec![set.clone()],
            vec![],
        )
        .await;
        assert_eq!(&msg.nlri[..], &[24, 10, 0, 0], "ENH={extended_nexthop}");
        let codes = attribute_type_codes(&msg.path_attributes);
        assert!(!codes.contains(&14), "ENH={extended_nexthop}: {codes:?}");
        assert_eq!(
            codes.iter().position(|&c| c == 3),
            codes.iter().rposition(|&c| c == 3)
        );
        assert!(
            msg.path_attributes
                .windows(7)
                .any(|w| w == [0x40, 3, 4, 192, 0, 2, 99]),
            "ENH={extended_nexthop}: NEXT_HOP must carry the policy address"
        );
    }
}

#[tokio::test]
async fn extended_nexthop_mixed_batch_splits_ipv4_body_and_mp_exactly_once() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, true);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));

    let v4_nh = make_route(100); // 10.0.0.0/24 via 10.0.0.2
    let mut v6_nh = make_route(100); // 10.1.0.0/24 via 2001:db8::2
    v6_nh.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24));
    v6_nh.next_hop = IpAddr::V6("2001:db8::2".parse().unwrap());
    AttrSet::edit(&mut v6_nh.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
    });
    let mut v6_route = v6_nh.clone(); // 2001:db8:5::/48 via 2001:db8::3
    v6_route.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:5::".parse().unwrap(), 48));
    v6_route.next_hop = IpAddr::V6("2001:db8::3".parse().unwrap());
    let withdrawn = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 9, 0, 0), 24));

    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.next_hop_override = vec![None; 3].into();
    update.announce = vec![v4_nh, v6_nh, v6_route].into();
    update.withdraw = vec![(withdrawn, 0)];
    session.send_route_update(update);

    // Exactly four UPDATEs, in send order: body withdrawal, IPv4 body
    // announcement, IPv4 MP_REACH (IPv6 next hop), IPv6 MP_REACH.
    let mut msgs = Vec::new();
    for _ in 0..4 {
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected UPDATE");
        };
        msgs.push(msg);
    }
    let mut header = [0_u8; 19];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), server.read_exact(&mut header))
            .await
            .is_err(),
        "no fifth message"
    );

    assert_eq!(&msgs[0].withdrawn_routes[..], &[24, 10, 9, 0]);
    assert!(msgs[0].path_attributes.is_empty() && msgs[0].nlri.is_empty());

    assert!(msgs[1].withdrawn_routes.is_empty());
    assert_eq!(&msgs[1].nlri[..], &[24, 10, 0, 0]);
    let codes = attribute_type_codes(&msgs[1].path_attributes);
    assert!(!codes.contains(&14) && !codes.contains(&15), "{codes:?}");
    assert!(
        msgs[1]
            .path_attributes
            .windows(7)
            .any(|w| w == [0x40, 3, 4, 10, 0, 0, 2])
    );

    // MP_REACH value: AFI(2) SAFI(1) NH-len(1) NH reserved(1) NLRI.
    let mp_reach = |msg: &UpdateMessage| -> Vec<u8> {
        assert!(msg.withdrawn_routes.is_empty() && msg.nlri.is_empty());
        let attrs = attribute_values(&msg.path_attributes);
        assert!(!attrs.iter().any(|(code, _)| *code == 15));
        let mut reach = attrs.iter().filter(|(code, _)| *code == 14);
        let value = reach.next().expect("MP_REACH_NLRI").1.to_vec();
        assert!(reach.next().is_none(), "one MP_REACH_NLRI");
        value
    };
    let mut v4_mp = vec![0, 1, 1, 16];
    v4_mp.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
    v4_mp.extend_from_slice(&[0, 24, 10, 1, 0]);
    assert_eq!(mp_reach(&msgs[2]), v4_mp);
    let mut v6_mp = vec![0, 2, 1, 16];
    v6_mp.extend_from_slice(&"2001:db8::3".parse::<Ipv6Addr>().unwrap().octets());
    v6_mp.extend_from_slice(&[0, 48, 0x20, 0x01, 0x0d, 0xb8, 0, 5]);
    assert_eq!(mp_reach(&msgs[3]), v6_mp);
}

#[tokio::test]
async fn negotiated_link_local_receives_unicast_and_normalizes_legacy_pairs() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for (primary, companion, expected) in [
            ("fe80::1", None, "fe80::1"),
            ("fe80::1", Some("fe80::2"), "fe80::2"),
            ("::", Some("fe80::2"), "fe80::2"),
        ] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            configure_scoped_link_local_peer(&mut session);
            let mut neg = negotiated_session(65002, true);
            neg.link_local_next_hop = true;
            neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
            session.negotiated = Some(Arc::new(neg));
            let prefix = if afi == Afi::Ipv4 {
                make_route(100).prefix
            } else {
                make_v6_unicast_route("2001:db8::1".parse().unwrap()).prefix
            };
            let mut mp = MpReachNlri {
                afi,
                safi: Safi::Unicast,
                next_hop: primary.parse().unwrap(),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            };
            mp.link_local_next_hop = companion.map(|s| s.parse().unwrap());
            mp.announced.push(NlriEntry { path_id: 0, prefix });
            let attrs = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
                PathAttribute::MpReachNlri(Box::new(mp)),
            ];
            session
                .process_update(UpdateMessage::build(
                    &[],
                    &[],
                    &attrs,
                    true,
                    false,
                    Ipv4UnicastMode::MpReach,
                ))
                .await;
            let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
                panic!("expected routes");
            };
            assert_eq!(announced.len(), 1, "{afi:?} {primary} {companion:?}");
            assert_eq!(announced[0].next_hop, expected.parse::<IpAddr>().unwrap());
            assert_eq!(announced[0].link_local_next_hop, None);
            assert_eq!(announced[0].next_hop_scope.as_ref().unwrap().ifindex, 7);
        }
    }
}

#[tokio::test]
async fn negotiated_link_local_sends_sixteen_bytes_for_both_unicast_families() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        configure_scoped_link_local_peer(&mut session);
        session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut neg = negotiated_session(65002, true);
        neg.link_local_next_hop = true;
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(neg));
        let route = if afi == Afi::Ipv4 {
            make_route(100)
        } else {
            make_v6_unicast_route("2001:db8::2".parse().unwrap())
        };
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(session.publish_export_profile());
        update.announce = vec![route].into();
        update.next_hop_override = vec![None].into();
        session.send_route_update(update);
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected UPDATE");
        };
        let parsed = msg.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .unwrap();
        assert_eq!(mp.afi, afi);
        assert_eq!(mp.next_hop, "fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(
            mp.link_local_next_hop, None,
            "16-byte next hop has no second slot"
        );
        let values = attribute_values(&msg.path_attributes);
        assert_eq!(
            values.iter().find(|(code, _)| *code == 14).unwrap().1[3],
            16
        );
        let expected = mp.announced.clone();
        let mut withdrawal = empty_outbound_update();
        withdrawal.exact_export_snapshot = Some(session.publish_export_profile());
        withdrawal.withdraw = expected
            .iter()
            .map(|nlri| (nlri.prefix, nlri.path_id))
            .collect();
        session.send_route_update(withdrawal);
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected withdrawal");
        };
        let parsed = msg.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpUnreachNlri(mp) => Some(mp),
                _ => None,
            })
            .unwrap();
        assert_eq!((mp.afi, mp.safi), (afi, Safi::Unicast));
        assert_eq!(mp.withdrawn, expected);
    }
}

#[tokio::test]
async fn legacy_ipv4_link_local_reflection_requires_source_scope() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    session.config.route_server_client = true;
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    let neg = negotiated_session(65002, true);
    assert!(!neg.link_local_next_hop);
    session.negotiated = Some(Arc::new(neg));
    let profile = super::super::export::SessionExportProfile::capture(&session);
    let mut route = make_route(100);
    route.next_hop = "fe80::2".parse().unwrap();
    route.link_local_next_hop = Some("fe80::2".parse().unwrap());
    route.next_hop_scope = session.link_local_next_hop_scope.clone().map(Box::new);
    assert!(profile.prepare_unicast_candidate(&route, None).is_ok());
    route.next_hop_scope.as_mut().unwrap().ifindex += 1;
    for missing_scope in [false, true] {
        if missing_scope {
            route.next_hop_scope = None;
        }
        assert!(matches!(
            profile.prepare_unicast_candidate(&route, None),
            Err(super::super::export::ExportProbeError::LinkLocalNextHopScope)
        ));
    }
}

#[tokio::test]
async fn reflected_link_local_requires_same_scope_or_explicit_self() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
    configure_scoped_link_local_peer(&mut session);
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    let mut neg = negotiated_session(65001, true);
    neg.link_local_next_hop = true;
    neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let profile = super::super::export::SessionExportProfile::capture(&session);
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let mut route = if afi == Afi::Ipv4 {
            make_route(100)
        } else {
            make_v6_unicast_route("fe80::2".parse().unwrap())
        };
        route.next_hop = "fe80::2".parse().unwrap();
        route.next_hop_scope = session.link_local_next_hop_scope.clone().map(Box::new);
        assert!(profile.prepare_unicast_candidate(&route, None).is_ok());
        route.next_hop_scope.as_mut().unwrap().ifindex += 1;
        assert!(profile.prepare_unicast_candidate(&route, None).is_err());
        for specific in ["fe80::2", "fe80::3"] {
            assert!(
                profile
                    .prepare_unicast_candidate(
                        &route,
                        Some(&rustbgpd_policy::NextHopAction::Specific(
                            specific.parse().unwrap()
                        ))
                    )
                    .is_err(),
                "an arbitrary specific link-local override does not establish scope"
            );
        }
        assert!(
            profile
                .prepare_unicast_candidate(
                    &route,
                    Some(&rustbgpd_policy::NextHopAction::Specific(
                        "fe80::1".parse().unwrap()
                    ))
                )
                .is_ok()
        );
        assert!(
            profile
                .prepare_unicast_candidate(&route, Some(&rustbgpd_policy::NextHopAction::Self_))
                .is_ok()
        );
        if afi == Afi::Ipv6 {
            session.config.local_ipv6_nexthop = None;
            let no_local = super::super::export::SessionExportProfile::capture(&session);
            assert!(
                no_local
                    .prepare_unicast_candidate(&route, Some(&rustbgpd_policy::NextHopAction::Self_))
                    .is_err(),
                "self without a usable local address must not bypass source scope"
            );
        }
        route.next_hop_scope = None;
        assert!(profile.prepare_unicast_candidate(&route, None).is_err());
    }
}

#[tokio::test]
async fn link_local_malformed_replacement_withdraws_negotiated_route() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        configure_scoped_link_local_peer(&mut session);
        let mut neg = negotiated_session(65002, true);
        neg.link_local_next_hop = true;
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(neg));
        let prefix = if afi == Afi::Ipv4 {
            make_route(100).prefix
        } else {
            make_v6_unicast_route("2001:db8::1".parse().unwrap()).prefix
        };
        for bad in [false, true] {
            let mp = MpReachNlri {
                afi,
                safi: Safi::Unicast,
                next_hop: "fe80::2".parse().unwrap(),
                link_local_next_hop: bad.then(|| "fe80::3".parse().unwrap()),
                announced: vec![NlriEntry { path_id: 0, prefix }],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            };
            let attrs = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
                PathAttribute::MpReachNlri(Box::new(mp)),
            ];
            let mut update =
                UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
            if bad {
                // Corrupt the wire value after the encoder's validity assertions.
                let mut raw = update.path_attributes.to_vec();
                let valid = "fe80::3".parse::<Ipv6Addr>().unwrap().octets();
                let offset = raw.windows(16).position(|w| w == valid).unwrap();
                raw[offset..offset + 16]
                    .copy_from_slice(&"2001:db8::bad".parse::<Ipv6Addr>().unwrap().octets());
                update.path_attributes = raw.into();
            }
            session.process_update(update).await;
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = rib_rx.try_recv().unwrap()
            else {
                panic!("expected routes");
            };
            if bad {
                assert!(announced.is_empty());
                assert_eq!(withdrawn, vec![(prefix, 0)]);
            } else {
                assert_eq!(announced.len(), 1);
            }
        }
    }
}

#[tokio::test]
async fn link_local_capability_advertisement_requires_opt_in_and_scoped_peer() {
    for (address, scoped, opt_in, expected) in [
        ("[fe80::2]:179", true, true, true),
        // The default leaves capability 77 off even for a scoped peer.
        ("[fe80::2]:179", true, false, false),
        ("[fe80::2]:179", false, true, false),
        ("[2001:db8::2]:179", true, true, false),
        ("192.0.2.2:179", true, true, false),
    ] {
        let mut peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
        if opt_in {
            peer.link_local_next_hop = true;
        }
        let mut config = TransportConfig::new(peer, address.parse().unwrap());
        if scoped {
            config.peer_interface = Some("eth1".into());
            config.peer_scope_id = Some(7);
        }
        let (_tx, rx) = mpsc::channel(8);
        let (rib_tx, _rib_rx) = mpsc::channel(64);
        let session = PeerSession::new(
            config,
            BgpMetrics::new(),
            rx,
            rib_tx,
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(
            session.config.peer.link_local_next_hop, expected,
            "{address} scoped={scoped} opt_in={opt_in}"
        );
    }
}

#[tokio::test]
async fn negotiated_link_local_omits_unscoped_companion_from_global_next_hop() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
    configure_scoped_link_local_peer(&mut session);
    let mut neg = negotiated_session(65001, true);
    neg.link_local_next_hop = true;
    session.negotiated = Some(Arc::new(neg));
    let profile = super::super::export::SessionExportProfile::capture(&session);
    let mut route = make_v6_unicast_route("2001:db8::2".parse().unwrap());
    route.link_local_next_hop = Some("fe80::2".parse().unwrap());
    for same_scope in [false, true] {
        if same_scope {
            route.next_hop_scope = session.link_local_next_hop_scope.clone().map(Box::new);
        }
        let super::super::export::PreparedUnicastCandidate::Mp {
            next_hop,
            link_local_next_hop,
            ..
        } = profile.prepare_unicast_candidate(&route, None).unwrap()
        else {
            panic!("expected MP_REACH");
        };
        assert_eq!(next_hop, route.next_hop);
        assert_eq!(
            link_local_next_hop,
            same_scope.then_some("fe80::2".parse().unwrap())
        );
    }
}

#[tokio::test]
async fn link_local_next_hop_peer_up_and_reconnect_update_sendable_families() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    for negotiated in [true, false] {
        let mut neg = negotiated_session(65002, true);
        neg.link_local_next_hop = negotiated;
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        session
            .execute_actions(vec![Action::SessionEstablished(Box::new(neg))])
            .await;
        let mut registered = None;
        while let Ok(message) = rib_rx.try_recv() {
            if let RibUpdate::PeerUp {
                sendable_families, ..
            } = message
            {
                registered = Some(sendable_families);
            }
        }
        let families = registered.expect("session must register with the RIB");
        assert!(families.contains(&(Afi::Ipv4, Safi::Unicast)));
        assert_eq!(families.contains(&(Afi::Ipv6, Safi::Unicast)), negotiated);
        assert_eq!(
            session.negotiated.as_ref().unwrap().link_local_next_hop,
            negotiated
        );
        session.execute_actions(vec![Action::SessionDown]).await;
        assert!(session.negotiated.is_none());
        while rib_rx.try_recv().is_ok() {}
    }
}

/// Counts WARN events whose message contains the given text.
pub(super) struct SuppressionWarnCapture(
    pub(super) Arc<std::sync::atomic::AtomicUsize>,
    pub(super) &'static str,
);

const V6_SUPPRESSION_WARN: &str = "IPv6 unicast negotiated but withheld from export";

impl tracing::Subscriber for SuppressionWarnCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        if message.0.contains(self.1) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

struct InfoLogCapture(Arc<std::sync::Mutex<Vec<std::collections::BTreeMap<String, String>>>>);

impl tracing::Subscriber for InfoLogCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::INFO
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Visitor(std::collections::BTreeMap<String, String>);
        impl tracing::field::Visit for Visitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0
                    .insert(field.name().to_string(), format!("{value:?}"));
            }

            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                self.0.insert(field.name().to_string(), value.to_string());
            }
        }
        let mut fields = Visitor(std::collections::BTreeMap::new());
        fields
            .0
            .insert("level".to_string(), event.metadata().level().to_string());
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Establish an eBGP session over IPv4 transport with `ipv6_unicast`
/// negotiated; return its `PeerUp` sendable families.
async fn establish_v6_over_v4(
    session: &mut PeerSession,
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
) -> Vec<(Afi, Safi)> {
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    establish_with(session, rib_rx, neg).await
}

/// Establish over IPv4 transport with `neg`; return the `PeerUp` sendable
/// families.
async fn establish_with(
    session: &mut PeerSession,
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    neg: rustbgpd_fsm::NegotiatedSession,
) -> Vec<(Afi, Safi)> {
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(neg))])
        .await;
    let mut registered = None;
    while let Ok(message) = rib_rx.try_recv() {
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = message
        {
            registered = Some(sendable_families);
        }
    }
    registered.expect("session must register with the RIB")
}

fn v6_suppressed_count(metrics: &BgpMetrics) -> f64 {
    counter_samples(metrics, "bgp_export_family_suppressed_total")
        .into_iter()
        .find_map(|(labels, value)| {
            (labels.get("peer").map(String::as_str) == Some("10.0.0.2")
                && labels.get("family").map(String::as_str) == Some("ipv6_unicast")
                && labels.get("reason").map(String::as_str) == Some("missing_ipv6_next_hop"))
            .then_some(value)
        })
        .unwrap_or(0.0)
}

/// eBGP IPv6 unicast over IPv4 transport with no IPv6 next hop is withheld
/// for the session: one WARN and one counter increment per session, never
/// silent. With `local_ipv6_nexthop` set the family is sendable and nothing
/// fires.
#[tokio::test]
async fn ebgp_ipv6_without_next_hop_is_suppressed_visibly_once_per_session() {
    let warns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _subscriber = tracing::subscriber::set_default(SuppressionWarnCapture(
        Arc::clone(&warns),
        V6_SUPPRESSION_WARN,
    ));
    // Warm the callsite on this thread, then rebuild interest so a sibling
    // test that reached it first without a subscriber cannot blind us.
    {
        let (mut warm, mut warm_rx) = make_test_session_with_rib(65001, 65002);
        establish_v6_over_v4(&mut warm, &mut warm_rx).await;
    }
    tracing::callsite::rebuild_interest_cache();
    warns.store(0, std::sync::atomic::Ordering::SeqCst);

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let families = establish_v6_over_v4(&mut session, &mut rib_rx).await;
    assert!(families.contains(&(Afi::Ipv4, Safi::Unicast)));
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(v6_suppressed_count(&session.metrics), 1.0);

    // A reconnect is a new session: one more of each.
    session.execute_actions(vec![Action::SessionDown]).await;
    while rib_rx.try_recv().is_ok() {}
    establish_v6_over_v4(&mut session, &mut rib_rx).await;
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(v6_suppressed_count(&session.metrics), 2.0);

    // Control: a configured IPv6 next hop makes the family sendable.
    warns.store(0, std::sync::atomic::Ordering::SeqCst);
    let (mut control, mut control_rx) = make_test_session_with_rib(65001, 65002);
    control.config.local_ipv6_nexthop = Some("2001:db8:0:1::1".parse().unwrap());
    let families = establish_v6_over_v4(&mut control, &mut control_rx).await;
    assert!(families.contains(&(Afi::Ipv6, Safi::Unicast)));
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(v6_suppressed_count(&control.metrics), 0.0);
}

/// A usable local IPv6 socket address or a scoped link-local next hop
/// negotiated with capability 77 satisfies the IPv6 next-hop check, so the
/// family is not withheld. The same IPv6 loopback socket (`::1`) and a scoped
/// link-local address without capability 77 are not usable and remain
/// suppressed.
#[tokio::test]
async fn usable_local_ipv6_socket_or_scoped_link_local_is_not_suppressed() {
    let warns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _subscriber = tracing::subscriber::set_default(SuppressionWarnCapture(
        Arc::clone(&warns),
        V6_SUPPRESSION_WARN,
    ));
    {
        let (mut warm, mut warm_rx) = make_test_session_with_rib(65001, 65002);
        establish_v6_over_v4(&mut warm, &mut warm_rx).await;
    }
    tracing::callsite::rebuild_interest_cache();
    warns.store(0, std::sync::atomic::Ordering::SeqCst);

    // An IPv4-mapped IPv6 loopback stream has a usable local IPv6 socket
    // address, so IPv6 unicast stays sendable without a configured next hop.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        addr.port(),
    );
    let (client, accepted) = tokio::join!(TcpStream::connect(mapped), listener.accept());
    let client = client.unwrap();
    assert!(matches!(client.local_addr().unwrap().ip(), IpAddr::V6(_)));
    let _server = accepted.unwrap().0;
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.test_install_stream(client);
    let families = establish_v6_over_v4(&mut session, &mut rib_rx).await;
    assert!(families.contains(&(Afi::Ipv6, Safi::Unicast)));
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(v6_suppressed_count(&session.metrics), 0.0);

    // Control: the IPv6 loopback socket address itself is not usable.
    let (client, _server) = connected_ipv6_stream_pair().await;
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.test_install_stream(client);
    let families = establish_v6_over_v4(&mut session, &mut rib_rx).await;
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(v6_suppressed_count(&session.metrics), 1.0);

    // A scoped link-local address is usable only when capability 77 was
    // negotiated.
    for (link_local_next_hop, sendable) in [(true, true), (false, false)] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        configure_scoped_link_local_peer(&mut session);
        session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
        let mut neg = negotiated_session(65002, true);
        neg.link_local_next_hop = link_local_next_hop;
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let families = establish_with(&mut session, &mut rib_rx, neg).await;
        assert_eq!(
            families.contains(&(Afi::Ipv6, Safi::Unicast)),
            sendable,
            "link_local_next_hop={link_local_next_hop}"
        );
        assert_eq!(
            v6_suppressed_count(&session.metrics),
            if sendable { 0.0 } else { 1.0 }
        );
    }
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// eBGP IPv4 unicast over IPv6 transport without Extended Next Hop refuses
/// each route that needs a local next hop. The RIB logs those refusals at
/// DEBUG, so the session warns once at establishment instead; Extended Next
/// Hop or a route-server client silences it.
#[tokio::test]
async fn ebgp_ipv4_over_ipv6_without_extended_next_hop_warns_once_per_session() {
    let warns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _subscriber = tracing::subscriber::set_default(SuppressionWarnCapture(
        Arc::clone(&warns),
        "IPv4 unicast routes that need a local next hop are refused",
    ));
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    for (warm, extended_next_hop, route_server_client, expected) in [
        (true, false, false, 0),
        (false, false, false, 1),
        (false, true, false, 0),
        (false, false, true, 0),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.route_server_client = route_server_client;
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let _server = server.unwrap().0;
        session.test_install_stream(client.unwrap());
        establish_with(
            &mut session,
            &mut rib_rx,
            negotiated_session(65002, extended_next_hop),
        )
        .await;
        if warm {
            // Warm the callsite on this thread, then rebuild interest so a
            // sibling test that reached it first cannot blind us.
            tracing::callsite::rebuild_interest_cache();
            warns.store(0, std::sync::atomic::Ordering::SeqCst);
            continue;
        }
        assert_eq!(
            warns.swap(0, std::sync::atomic::Ordering::SeqCst),
            expected,
            "extended_next_hop={extended_next_hop} route_server_client={route_server_client}"
        );
    }
}

/// A withheld family is staged for its empty `EoR` before `PeerUp`; a
/// session that withholds nothing stages nothing.
#[tokio::test]
async fn withheld_ipv6_unicast_is_staged_before_peer_up() {
    async fn staged(
        session: &mut PeerSession,
        rib_rx: &mut mpsc::Receiver<RibUpdate>,
    ) -> Vec<String> {
        let mut neg = negotiated_session(65002, false);
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        session
            .execute_actions(vec![Action::SessionEstablished(Box::new(neg))])
            .await;
        std::iter::from_fn(|| rib_rx.try_recv().ok())
            .filter_map(|message| match message {
                RibUpdate::SetPeerWithheldFamilies { families, .. } => {
                    Some(format!("withheld {families:?}"))
                }
                RibUpdate::PeerUp { .. } => Some("peer_up".to_string()),
                _ => None,
            })
            .collect()
    }

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    assert_eq!(
        staged(&mut session, &mut rib_rx).await,
        vec![
            "withheld [((Ipv6, Unicast), MissingIpv6NextHop)]".to_string(),
            "peer_up".to_string()
        ]
    );

    let (mut control, mut control_rx) = make_test_session_with_rib(65001, 65002);
    control.config.local_ipv6_nexthop = Some("2001:db8:0:1::1".parse().unwrap());
    assert_eq!(
        staged(&mut control, &mut control_rx).await,
        vec!["peer_up".to_string()]
    );
}

pub(super) fn local_ipv6_nexthop_update(
    session: &PeerSession,
    value: Option<Ipv6Addr>,
) -> crate::handle::PeerRuntimeConfigUpdate {
    let config = &session.config;
    crate::handle::PeerRuntimeConfigUpdate {
        max_prefixes: config.max_prefixes,
        max_prefixes_ipv4: config.max_prefixes_ipv4,
        max_prefixes_ipv6: config.max_prefixes_ipv6,
        max_prefixes_received_ipv4: config.max_prefixes_received_ipv4,
        max_prefixes_received_ipv6: config.max_prefixes_received_ipv6,
        max_prefixes_family: config.max_prefixes_family,
        max_prefix_action: config.max_prefix_action,
        max_prefix_warning_percent: config.max_prefix_warning_percent,
        gr_stale_routes_time: config.gr_stale_routes_time,
        gr_peer_restart_time_max: config.gr_peer_restart_time_max,
        local_ipv6_nexthop: value,
        remove_private_as: config.remove_private_as,
        retain_pre_policy: config.retain_pre_policy,
    }
}

/// Hot-apply `local_ipv6_nexthop`, keeping every other runtime knob as is.
async fn hot_apply_local_ipv6_nexthop(session: &mut PeerSession, value: Option<Ipv6Addr>) -> bool {
    let update = local_ipv6_nexthop_update(session, value);
    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(update),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap()
}

#[tokio::test]
async fn query_state_distinguishes_ipv6_negotiation_from_export_after_reload() {
    let mut config = PeerConfig::new(65001, 65002, Ipv4Addr::LOCALHOST);
    config.families = vec![(Afi::Ipv6, Safi::Unicast)];
    let mut session = make_test_session_with_peer_config(config);
    let (tx, _rx) = mpsc::channel(64);
    session.rib_tx = tx;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 7),
            capabilities: vec![Capability::MultiProtocol {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
            }],
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    for withheld in [true, false] {
        if !withheld {
            assert!(
                hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8::1".parse().unwrap()))
                    .await
            );
        }
        let (reply, state) = oneshot::channel();
        let _ = session
            .handle_command(PeerCommand::QueryState { reply })
            .await;
        let negotiated = state.await.unwrap().negotiated_session.unwrap();
        assert_eq!(negotiated.families, [(Afi::Ipv6, Safi::Unicast)]);
        assert_eq!(negotiated.ipv6_unicast_withheld, withheld);
    }
}

/// A full RIB mailbox must not fail or stall the unlock. The handler answers
/// at once, keeps `PeerFamilySendable` in the session's ordered backlog, and
/// delivers it once the mailbox has room.
#[tokio::test]
async fn ipv6_unlock_answers_at_once_and_holds_family_sendable_until_room() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let families = establish_v6_over_v4(&mut session, &mut rib_rx).await;
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));
    assert!(session.ipv6_unicast_withheld);
    assert!(session.rib_backlog.is_empty());
    let (rib_tx, mut blocked) = mpsc::channel(1);
    rib_tx.try_send(placeholder_routes_received()).unwrap();
    session.rib_tx = rib_tx;
    let next_hop = "2001:db8::1".parse().unwrap();
    let update = local_ipv6_nexthop_update(&session, Some(next_hop));
    let (reply, mut response) = oneshot::channel();
    let completion = {
        let mut command =
            std::pin::pin!(session.handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(update),
                ticket: crate::CommandTicket::default(),
                reply,
            }));
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(command.as_mut(), cx))
        })
        .await
    };
    assert!(
        matches!(
            completion,
            std::task::Poll::Ready(ControlFlow::Continue(()))
        ),
        "the handler must not wait on the mailbox"
    );
    assert_eq!(
        response.try_recv(),
        Ok(Ok(true)),
        "a full mailbox answers at once while holding the unlock"
    );
    assert!(!session.ipv6_unicast_withheld);
    assert_eq!(session.config.local_ipv6_nexthop, Some(next_hop));
    assert_eq!(session.rib_backlog.len(), 1);
    assert!(
        !session.holds_for_rib(),
        "a held unlock does not make the session look backed up"
    );

    // ReplayOutbound still refuses until the held unlock enters the RIB.
    let (replay_tx, mut replay_rx) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::ReplayOutbound { reply: replay_tx })
            .await,
        ControlFlow::Continue(())
    );
    assert!(matches!(
        replay_rx.try_recv(),
        Ok(Err(PeerCommandError::ReplayUnavailable(_)))
    ));

    assert!(matches!(
        blocked.recv().await.unwrap(),
        RibUpdate::RoutesReceived { .. }
    ));
    session.flush_rib_backlog().await;
    assert_eq!(
        drain_family_sendable(&mut blocked),
        vec![((Afi::Ipv6, Safi::Unicast), None)],
        "the held unlock is delivered once the mailbox drains"
    );
}

/// If the RIB channel is already closed when an IPv6 unlock arrives, the
/// session restores its prior export knobs and withheld state and fails the
/// command cleanly.
#[tokio::test]
async fn ipv6_unlock_fails_and_restores_state_when_rib_channel_is_closed() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let families = establish_v6_over_v4(&mut session, &mut rib_rx).await;
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));
    assert!(session.ipv6_unicast_withheld);
    let before_profile = session.export_encoder.snapshot();
    drop(rib_rx);

    let next_hop = "2001:db8::1".parse().unwrap();
    let mut update = local_ipv6_nexthop_update(&session, Some(next_hop));
    update.remove_private_as = crate::config::RemovePrivateAs::All;
    let (reply, mut response) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(update),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    assert!(matches!(
        response.try_recv(),
        Ok(Err(PeerCommandError::CommandFailed(_)))
    ));
    assert!(session.ipv6_unicast_withheld);
    assert_eq!(session.config.local_ipv6_nexthop, None);
    assert_eq!(
        session.config.remove_private_as,
        crate::config::RemovePrivateAs::Disabled
    );
    assert_eq!(*session.export_encoder.snapshot(), *before_profile);
    assert!(session.rib_backlog.is_empty());
}

/// The `PeerFamilySendable` `(family, add_path_send_limit)` pairs the
/// session sent the RIB since the last drain. The session must not have
/// re-registered or gone down.
fn drain_family_sendable(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
) -> Vec<((Afi, Safi), Option<u32>)> {
    std::iter::from_fn(|| rib_rx.try_recv().ok())
        .filter_map(|message| match message {
            RibUpdate::PeerFamilySendable {
                family,
                add_path_send_limit,
                ..
            } => Some((family, add_path_send_limit)),
            RibUpdate::PeerUp { .. } | RibUpdate::PeerDown { .. } => {
                panic!("hot apply must not reset the session")
            }
            _ => None,
        })
        .collect()
}

/// Reloading `local_ipv6_nexthop` onto an eBGP session that withheld IPv6
/// unicast asks the RIB to export the family on the live session: no reset,
/// no second WARN or counter increment. A reload that leaves the session
/// without a next hop, or repeats an applied value, sends nothing.
#[tokio::test]
async fn hot_applied_ipv6_next_hop_unlocks_withheld_family_without_reset() {
    let warns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _subscriber = tracing::subscriber::set_default(SuppressionWarnCapture(
        Arc::clone(&warns),
        V6_SUPPRESSION_WARN,
    ));
    {
        let (mut warm, mut warm_rx) = make_test_session_with_rib(65001, 65002);
        establish_v6_over_v4(&mut warm, &mut warm_rx).await;
    }
    tracing::callsite::rebuild_interest_cache();
    warns.store(0, std::sync::atomic::Ordering::SeqCst);

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let families = establish_v6_over_v4(&mut session, &mut rib_rx).await;
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 1);
    let session_id = session.session_identity.id;

    // Control: a reload that still leaves no IPv6 next hop changes nothing.
    assert!(!hot_apply_local_ipv6_nexthop(&mut session, None).await);
    assert_eq!(drain_family_sendable(&mut rib_rx), vec![]);

    assert!(
        hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8:0:1::1".parse().unwrap())).await
    );
    assert_eq!(
        drain_family_sendable(&mut rib_rx),
        vec![((Afi::Ipv6, Safi::Unicast), None)]
    );
    assert_eq!(session.session_identity.id, session_id, "no session reset");
    assert_eq!(warns.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(v6_suppressed_count(&session.metrics), 1.0);

    // Once unlocked, neither the same value nor removing and re-setting it
    // is a new unlock.
    assert!(
        !hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8:0:1::1".parse().unwrap())).await
    );
    assert!(!hot_apply_local_ipv6_nexthop(&mut session, None).await);
    assert!(
        !hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8:0:2::1".parse().unwrap())).await
    );
    assert_eq!(drain_family_sendable(&mut rib_rx), vec![]);
}

#[tokio::test]
async fn hot_applied_ipv6_next_hop_unlock_logs_exporting_ipv6_unicast() {
    let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _subscriber = tracing::subscriber::set_default(InfoLogCapture(Arc::clone(&logs)));
    tracing::callsite::rebuild_interest_cache();
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    establish_v6_over_v4(&mut session, &mut rib_rx).await;
    logs.lock().unwrap().clear();
    assert!(hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8::1".parse().unwrap())).await);
    let events = std::mem::take(&mut *logs.lock().unwrap());
    let unlocks: Vec<_> = events
        .iter()
        .filter(|event| {
            event.get("message").map(String::as_str)
                == Some("local_ipv6_nexthop now provides an IPv6 next hop: exporting IPv6 unicast")
        })
        .collect();
    assert_eq!(unlocks.len(), 1, "{events:?}");
    let event = unlocks[0];
    assert_eq!(event.get("level").map(String::as_str), Some("INFO"));
    assert_eq!(event.get("peer").map(String::as_str), Some("10.0.0.2"));
    assert_eq!(
        event.get("family").map(String::as_str),
        Some("ipv6_unicast")
    );
}

#[tokio::test]
async fn ipv6_unlock_keeps_refresh_for_sendable_scoped_ipv4_extended_next_hop() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let mut neg = negotiated_session(65002, true);
    neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let families = establish_with(&mut session, &mut rib_rx, neg).await;
    assert!(families.contains(&(Afi::Ipv4, Safi::Unicast)));
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));

    // IPv4's existing MP_REACH next hop also changes to the configured
    // global IPv6 address, so the manager must still force a refresh.
    assert!(
        !hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8::1".parse().unwrap())).await
    );
    assert_eq!(
        drain_family_sendable(&mut rib_rx),
        vec![((Afi::Ipv6, Safi::Unicast), None)]
    );
}

/// Adding a global IPv6 next hop unlocks IPv6 but leaves IPv4 unchanged.
#[tokio::test]
async fn ipv6_unlock_needs_no_ipv4_refresh_on_ipv4_transport() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.test_set_export_local_addr(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    let mut neg = negotiated_session(65002, true);
    neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let families = establish_with(&mut session, &mut rib_rx, neg).await;
    assert!(families.contains(&(Afi::Ipv4, Safi::Unicast)));
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));

    assert!(hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8::1".parse().unwrap())).await);
    assert_eq!(
        drain_family_sendable(&mut rib_rx),
        vec![((Afi::Ipv6, Safi::Unicast), None)]
    );
}

/// Only a session that withheld IPv6 unicast at establishment unlocks it.
/// A session that established with a next hop, then lost and regained one,
/// never withheld the family; nor did sessions without IPv6 unicast
/// negotiated, iBGP sessions, or route-server clients. A reload that sets
/// `local_ipv6_nexthop` on any of them sends the RIB nothing.
#[tokio::test]
async fn hot_applied_ipv6_next_hop_unlocks_only_a_withheld_family() {
    let next_hop: Ipv6Addr = "2001:db8:0:1::1".parse().unwrap();
    let dual_stack = |remote_asn| {
        let mut neg = negotiated_session(remote_asn, false);
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        neg
    };

    // Established with a next hop: removing then re-setting it unlocks nothing.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.local_ipv6_nexthop = Some(next_hop);
    let families = establish_with(&mut session, &mut rib_rx, dual_stack(65002)).await;
    assert!(families.contains(&(Afi::Ipv6, Safi::Unicast)));
    hot_apply_local_ipv6_nexthop(&mut session, None).await;
    hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8:0:2::1".parse().unwrap())).await;
    assert_eq!(drain_family_sendable(&mut rib_rx), vec![], "never withheld");

    // IPv6 unicast not negotiated in OPEN.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let families =
        establish_with(&mut session, &mut rib_rx, negotiated_session(65002, false)).await;
    assert!(!families.contains(&(Afi::Ipv6, Safi::Unicast)));
    hot_apply_local_ipv6_nexthop(&mut session, Some(next_hop)).await;
    assert_eq!(drain_family_sendable(&mut rib_rx), vec![], "not negotiated");

    // iBGP keeps the family and refuses routes one at a time.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    let families = establish_with(&mut session, &mut rib_rx, dual_stack(65001)).await;
    assert!(families.contains(&(Afi::Ipv6, Safi::Unicast)));
    hot_apply_local_ipv6_nexthop(&mut session, Some(next_hop)).await;
    assert_eq!(drain_family_sendable(&mut rib_rx), vec![], "iBGP");

    // Route-server clients keep the family too.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    let families = establish_with(&mut session, &mut rib_rx, dual_stack(65002)).await;
    assert!(families.contains(&(Afi::Ipv6, Safi::Unicast)));
    hot_apply_local_ipv6_nexthop(&mut session, Some(next_hop)).await;
    assert_eq!(
        drain_family_sendable(&mut rib_rx),
        vec![],
        "route-server client"
    );
}

/// A withheld family that negotiated Add-Path send carries its effective
/// send limit, as `PeerUp` would have at establishment.
#[tokio::test]
async fn hot_applied_ipv6_next_hop_carries_the_add_path_send_limit() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.add_path_send = true;
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), ipv6];
    neg.add_path_families.insert(ipv6, AddPathMode::Both);
    neg.effective_add_path_send_limits.insert(ipv6, 4);
    let families = establish_with(&mut session, &mut rib_rx, neg).await;
    assert!(!families.contains(&ipv6));

    hot_apply_local_ipv6_nexthop(&mut session, Some("2001:db8:0:1::1".parse().unwrap())).await;
    assert_eq!(drain_family_sendable(&mut rib_rx), vec![(ipv6, Some(4))]);
}

/// A permit statement rewriting the next hop, optionally for one prefix and
/// with a `LOCAL_PREF` (a distinct modification set).
fn next_hop_statement(
    action: rustbgpd_policy::NextHopAction,
    prefix: Option<Ipv4Prefix>,
    local_pref: Option<u32>,
) -> PolicyStatement {
    PolicyStatement {
        prefix: prefix.map(Prefix::V4),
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
            set_next_hop: Some(action),
            set_local_pref: local_pref,
            ..Default::default()
        },
    }
}

fn import_prefix(third_octet: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, third_octet, 0), 24)
}

/// Import one body IPv4 UPDATE carrying `prefixes` through `process_update`
/// under `statements`, returning the routes as the RIB stores them.
async fn import_body_update(
    statements: Vec<PolicyStatement>,
    prefixes: &[Ipv4Prefix],
) -> Vec<Route> {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: statements,
        default_action: PolicyAction::Deny,
    }])));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let announced: Vec<_> = prefixes
        .iter()
        .map(|&prefix| Ipv4NlriEntry { path_id: 0, prefix })
        .collect();
    let update = UpdateMessage::build(&announced, &[], &attrs, true, false, Ipv4UnicastMode::Body);
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), prefixes.len());
    announced
}

/// Import a body IPv4 route under a policy that rewrites every next hop.
async fn imported_with_next_hop_action(action: rustbgpd_policy::NextHopAction) -> Route {
    let routes = import_body_update(
        vec![next_hop_statement(action, None, None)],
        &[import_prefix(100), import_prefix(101)],
    )
    .await;
    // Both NLRI of one UPDATE keep sharing one stored attribute set.
    assert!(Arc::ptr_eq(&routes[0].attributes, &routes[1].attributes));
    routes.into_iter().next().unwrap()
}

/// Prefix-dependent import outcomes interleaved A/B/A in one UPDATE still
/// share one aligned attribute set per outcome.
#[tokio::test]
async fn interleaved_import_outcomes_share_aligned_next_hop_sets() {
    use rustbgpd_policy::NextHopAction;

    let (a, b) = (import_prefix(100), import_prefix(101));
    let routes = import_body_update(
        vec![
            next_hop_statement(NextHopAction::Self_, Some(a), None),
            next_hop_statement(NextHopAction::Self_, Some(b), Some(200)),
            next_hop_statement(NextHopAction::Self_, Some(import_prefix(102)), None),
        ],
        &[a, b, import_prefix(102)],
    )
    .await;
    for route in &routes {
        assert!(
            route
                .attributes
                .contains(&PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }
    assert!(!Arc::ptr_eq(&routes[0].attributes, &routes[1].attributes));
    assert!(Arc::ptr_eq(&routes[0].attributes, &routes[2].attributes));
}

/// Peers that pass the next hop through (iBGP, route-server clients) must
/// receive the import-resolved next hop, not the received address the
/// stored `NEXT_HOP` attribute held before import `next-hop self`.
#[tokio::test]
async fn import_next_hop_self_is_what_passthrough_exports_advertise() {
    let route = imported_with_next_hop_action(rustbgpd_policy::NextHopAction::Self_).await;
    let resolved = Ipv4Addr::new(10, 0, 0, 1);
    assert_eq!(route.next_hop, IpAddr::V4(resolved));
    for (remote_asn, route_server_client, extended_nexthop) in [
        (65001, false, false),
        (65001, false, true),
        (65003, true, false),
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
        session.config.route_server_client = route_server_client;
        session.negotiated = Some(Arc::new(negotiated_session(remote_asn, extended_nexthop)));
        let profile = session.publish_export_profile();
        let candidate = profile.prepare_unicast_candidate(&route, None).unwrap();
        let export::PreparedUnicastCandidate::Ipv4Body { attrs, .. } = candidate else {
            panic!(
                "IPv4 next hop must keep body NLRI (remote AS {remote_asn}, extended next hop {extended_nexthop})"
            );
        };
        let next_hops: Vec<_> = attrs
            .iter()
            .filter(|attr| matches!(attr, PathAttribute::NextHop(_)))
            .collect();
        assert_eq!(
            next_hops,
            [&PathAttribute::NextHop(resolved)],
            "remote AS {remote_asn}, route-server client {route_server_client}, \
             extended next hop {extended_nexthop}"
        );
    }
}

/// An import IPv6 next hop on a body IPv4 route leaves no IPv4 `NEXT_HOP` to
/// pass through: without Extended Next Hop the route is not exportable to a
/// passthrough peer, and with it the IPv6 next hop is sent.
#[tokio::test]
async fn import_ipv6_next_hop_is_not_exported_as_the_received_ipv4_next_hop() {
    let ipv6: IpAddr = "2001:db8::9".parse().unwrap();
    let route = imported_with_next_hop_action(rustbgpd_policy::NextHopAction::Specific(ipv6)).await;
    assert_eq!(route.next_hop, ipv6);
    for extended_nexthop in [false, true] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
        session.negotiated = Some(Arc::new(negotiated_session(65001, extended_nexthop)));
        let profile = session.publish_export_profile();
        let candidate = profile.prepare_unicast_candidate(&route, None);
        if extended_nexthop {
            let Ok(export::PreparedUnicastCandidate::Mp { next_hop, .. }) = candidate else {
                panic!("IPv6 next hop must use MP_REACH");
            };
            assert_eq!(next_hop, ipv6);
        } else {
            let Err(error) = candidate else {
                panic!("an IPv6 next hop needs Extended Next Hop for IPv4 NLRI");
            };
            assert_eq!(error, ExportProbeError::Ipv4RequiresExtendedNextHop);
        }
    }
}

const RECEIVED_IPV6_NEXT_HOP: &str = "2001:db8::2";

fn set_next_hop_import(action: rustbgpd_policy::NextHopAction) -> PolicyChain {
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
                set_next_hop: Some(action),
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Deny,
    }])
}

/// Receive one IPv6 unicast route over IPv4 transport (127.0.0.1) under an
/// import next-hop `action`, and return it as stored.
async fn import_ipv6_over_ipv4_transport(
    action: rustbgpd_policy::NextHopAction,
    local_ipv6_nexthop: Option<Ipv6Addr>,
) -> Route {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.local_ipv6_nexthop = local_ipv6_nexthop;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    session.install_import_policy(Some(set_next_hop_import(action)));
    session
        .process_update(ipv6_announce(
            Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48),
            0,
        ))
        .await;
    let RibUpdate::RoutesReceived { mut announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    announced.remove(0)
}

/// Export `route` over IPv4 transport to an IPv6-unicast peer and return the
/// raw UPDATE as written.
async fn export_ipv6_raw(
    route: Route,
    remote_asn: u32,
    next_hop_override: Option<rustbgpd_policy::NextHopAction>,
) -> Vec<u8> {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
    session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(remote_asn, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.next_hop_override = vec![next_hop_override].into();
    update.announce = vec![route].into();
    session.send_route_update(update);
    read_single_raw_bgp_message(&mut server).await
}

/// The `MP_REACH_NLRI` value of a raw UPDATE: (AFI, next-hop length,
/// next-hop bytes).
fn raw_mp_reach_next_hop(raw: &[u8]) -> (u16, u8, Vec<u8>) {
    let body = &raw[19..];
    let withdrawn_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let attrs_start = 2 + withdrawn_len + 2;
    let attrs_len = usize::from(u16::from_be_bytes([
        body[2 + withdrawn_len],
        body[3 + withdrawn_len],
    ]));
    let (_, value) = attribute_values(&body[attrs_start..attrs_start + attrs_len])
        .into_iter()
        .find(|(code, _)| *code == 14)
        .unwrap_or_else(|| panic!("no MP_REACH_NLRI in {raw:02x?}"));
    let nh_len = value[3];
    (
        u16::from_be_bytes([value[0], value[1]]),
        nh_len,
        value[4..4 + usize::from(nh_len)].to_vec(),
    )
}

fn ipv6_bytes(addr: &str) -> Vec<u8> {
    addr.parse::<Ipv6Addr>().unwrap().octets().to_vec()
}

/// Import `next-hop self` on IPv4 transport has no IPv6 self address unless
/// `local_ipv6_nexthop` is configured; the route keeps its received next hop
/// rather than taking the IPv4 socket address.
#[tokio::test]
async fn import_next_hop_self_on_ipv4_transport_keeps_an_ipv6_next_hop() {
    use rustbgpd_policy::NextHopAction;
    let route = import_ipv6_over_ipv4_transport(NextHopAction::Self_, None).await;
    let raw = export_ipv6_raw(route.clone(), 65001, None).await;
    assert_eq!(
        raw_mp_reach_next_hop(&raw),
        (2, 16, ipv6_bytes(RECEIVED_IPV6_NEXT_HOP)),
        "iBGP passthrough UPDATE {raw:02x?}"
    );
    assert_eq!(
        route.next_hop,
        RECEIVED_IPV6_NEXT_HOP.parse::<IpAddr>().unwrap()
    );

    let route =
        import_ipv6_over_ipv4_transport(NextHopAction::Self_, Some("2001:db8::7".parse().unwrap()))
            .await;
    assert_eq!(route.next_hop, "2001:db8::7".parse::<IpAddr>().unwrap());
    let raw = export_ipv6_raw(route, 65001, None).await;
    assert_eq!(
        raw_mp_reach_next_hop(&raw),
        (2, 16, ipv6_bytes("2001:db8::7")),
        "iBGP passthrough UPDATE {raw:02x?}"
    );
}

/// An IPv4 `set next-hop` does not apply to an IPv6 route (as FRR's
/// `set ip next-hop`): the route keeps its received next hop.
#[tokio::test]
async fn import_ipv4_set_next_hop_does_not_apply_to_an_ipv6_route() {
    let route = import_ipv6_over_ipv4_transport(
        rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))),
        None,
    )
    .await;
    let raw = export_ipv6_raw(route.clone(), 65001, None).await;
    assert_eq!(
        raw_mp_reach_next_hop(&raw),
        (2, 16, ipv6_bytes(RECEIVED_IPV6_NEXT_HOP)),
        "iBGP passthrough UPDATE {raw:02x?}"
    );
    assert_eq!(
        route.next_hop,
        RECEIVED_IPV6_NEXT_HOP.parse::<IpAddr>().unwrap()
    );
}

/// The next hop an export preparation selected, or its refusal.
fn prepared_next_hop(
    result: Result<super::super::export::PreparedUnicastCandidate, ExportProbeError>,
) -> Result<IpAddr, ExportProbeError> {
    result.map(|candidate| match candidate {
        super::super::export::PreparedUnicastCandidate::Mp { next_hop, .. } => next_hop,
        super::super::export::PreparedUnicastCandidate::Ipv4Body { .. } => {
            panic!("IPv6 prepares as MP_REACH")
        }
    })
}

/// Final guard: an IPv6 route whose next hop is IPv4 is refused at export
/// preparation, never encoded with a 4-octet IPv6 `MP_REACH_NLRI` next hop.
#[tokio::test]
async fn ipv6_route_with_an_ipv4_next_hop_is_refused_at_export() {
    let mut route = make_v6_unicast_route(RECEIVED_IPV6_NEXT_HOP.parse().unwrap());
    route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let local_ipv6: IpAddr = "2001:db8::1".parse().unwrap();
    let set_ipv4 =
        rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    for (remote_asn, next_hop_override, expected) in [
        (65001, None, Err(ExportProbeError::RouteWithoutIpv6NextHop)),
        // eBGP rewrites the next hop to the local IPv6 address.
        (65002, None, Ok(local_ipv6)),
        // Policy evaluation drops this override; the guard still holds.
        (
            65001,
            Some(&set_ipv4),
            Err(ExportProbeError::RouteWithoutIpv6NextHop),
        ),
        (
            65002,
            Some(&set_ipv4),
            Err(ExportProbeError::RouteWithoutIpv6NextHop),
        ),
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
        session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
        let mut negotiated = negotiated_session(remote_asn, false);
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(negotiated));
        let profile = session.publish_export_profile();
        let refused = expected.is_err();
        assert_eq!(
            prepared_next_hop(profile.prepare_unicast_candidate(&route, next_hop_override)),
            expected,
            "AS{remote_asn} override {next_hop_override:?}"
        );
        // The RIB's exact-export preflight refuses it the same way.
        let probe = profile.probe_announcement(ExportCandidate::Unicast {
            route: &route,
            next_hop_override,
        });
        assert_eq!(probe.is_err(), refused, "AS{remote_asn} preflight");
    }
}

/// The raw `MP_REACH_NLRI` Next Hop field (after AFI, SAFI, NH-Len) of one
/// encoded UPDATE.
fn mp_reach_next_hop_field(raw: &[u8]) -> Vec<u8> {
    let body = &raw[19..];
    let withdrawn = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let attrs_at = 2 + withdrawn;
    let attrs_len = usize::from(u16::from_be_bytes([body[attrs_at], body[attrs_at + 1]]));
    let mut attrs = &body[attrs_at + 2..attrs_at + 2 + attrs_len];
    while !attrs.is_empty() {
        let (flags, code) = (attrs[0], attrs[1]);
        let (len, header) = if flags & 0x10 == 0 {
            (usize::from(attrs[2]), 3)
        } else {
            (usize::from(u16::from_be_bytes([attrs[2], attrs[3]])), 4)
        };
        let value = &attrs[header..header + len];
        if code == 14 {
            return value[4..4 + usize::from(value[3])].to_vec();
        }
        attrs = &attrs[header + len..];
    }
    panic!("no MP_REACH_NLRI");
}

/// Send one labeled-IPv6 or `VPNv6` route carrying a received link-local
/// companion through the real export path; return the encoded Next Hop field.
async fn exported_mpls_v6_next_hop_field(
    safi: Safi,
    remote_asn: u32,
    route_reflector_client: bool,
    route_server_client: bool,
    scoped_outbound: bool,
    source_ifindex: Option<u32>,
) -> Vec<u8> {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
    session.config.route_reflector_client = route_reflector_client;
    session.config.route_server_client = route_server_client;
    if route_reflector_client {
        session.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    }
    if scoped_outbound {
        configure_scoped_link_local_peer(&mut session);
    }
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(remote_asn, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, safi)];
    session.negotiated = Some(Arc::new(negotiated));
    let next_hop: IpAddr = "2001:db8::2".parse().unwrap();
    let link_local_next_hop = Some("fe80::a8c1:1".parse().unwrap());
    let next_hop_scope = source_ifindex.map(|ifindex| {
        Box::new(rustbgpd_rib::NextHopScope {
            interface: Arc::from("eth1"),
            ifindex,
        })
    });
    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    let attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65003])],
        }),
    ]);
    let label = vec![MplsLabelEntry::try_new(4093, 0, true).unwrap()];
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    if safi == Safi::MplsVpn {
        update.vpn_announce = vec![rustbgpd_rib::VpnRibRoute {
            nlri: VpnNlri {
                labels: label,
                route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
                prefix: VpnPrefix::v6("2001:db8:100::".parse().unwrap(), 48).unwrap(),
            },
            next_hop,
            link_local_next_hop,
            next_hop_scope,
            peer,
            attributes,
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
        }]
        .into();
    } else {
        update.labeled_announce = vec![rustbgpd_rib::LabeledRibRoute {
            nlri: rustbgpd_wire::LabeledNlri {
                labels: label,
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48)),
            },
            next_hop,
            link_local_next_hop,
            next_hop_scope,
            peer,
            attributes,
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }];
    }
    session.send_route_update(update);
    mp_reach_next_hop_field(&read_single_raw_bgp_message(&mut server).await)
}

/// RFC 2545 §3, RFC 4659 §3.2.1.1: labeled-IPv6 and `VPNv6` forward a
/// received link-local companion only to a peer on the link it came from.
/// Everyone else gets the global-only form (16 or 24 octets).
#[tokio::test]
async fn mpls_v6_families_forward_link_local_companion_only_on_its_link() {
    let global = "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets();
    let companion = "fe80::a8c1:1".parse::<Ipv6Addr>().unwrap().octets();
    // (case, remote ASN, RR client, RS client, scoped outbound, source ifindex, kept)
    let cases = [
        (
            "rr client over global transport",
            65001,
            true,
            false,
            false,
            Some(7),
            false,
        ),
        (
            "ibgp over global transport",
            65001,
            false,
            false,
            false,
            Some(7),
            false,
        ),
        ("rs client", 65002, false, true, false, Some(7), false),
        (
            "rs client, unscoped source",
            65002,
            false,
            true,
            false,
            None,
            false,
        ),
        (
            "same interface, ibgp",
            65001,
            false,
            false,
            true,
            Some(7),
            true,
        ),
        (
            "same interface, rr client",
            65001,
            true,
            false,
            true,
            Some(7),
            true,
        ),
        (
            "same interface, rs client",
            65002,
            false,
            true,
            true,
            Some(7),
            true,
        ),
        ("other interface", 65001, false, false, true, Some(8), false),
        (
            "scoped outbound, unscoped source",
            65001,
            false,
            false,
            true,
            None,
            false,
        ),
    ];
    for (case, remote_asn, rr, rs, scoped, source_ifindex, kept) in cases {
        for safi in [Safi::LabeledUnicast, Safi::MplsVpn] {
            let vpn = safi == Safi::MplsVpn;
            let mut expected = Vec::new();
            for (address, present) in [(global, true), (companion, kept)] {
                if present {
                    if vpn {
                        expected.extend_from_slice(&[0; 8]);
                    }
                    expected.extend_from_slice(&address);
                }
            }
            assert_eq!(
                exported_mpls_v6_next_hop_field(safi, remote_asn, rr, rs, scoped, source_ifindex)
                    .await,
                expected,
                "{case} vpn={vpn}"
            );
        }
    }
}

/// Inbound labeled-IPv6 and `VPNv6` routes record the receiving interface of
/// a link-local companion when the source session is interface-bound.
#[tokio::test]
async fn received_mpls_v6_link_local_companion_records_the_receiving_interface() {
    let companion: Ipv6Addr = "fe80::a8c1:1".parse().unwrap();
    for vpn in [false, true] {
        for scoped in [false, true] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            if scoped {
                configure_scoped_link_local_peer(&mut session);
            }
            let safi = if vpn {
                Safi::MplsVpn
            } else {
                Safi::LabeledUnicast
            };
            let mut negotiated = negotiated_session(65002, false);
            negotiated.negotiated_families = vec![(Afi::Ipv6, safi)];
            session.negotiated = Some(Arc::new(negotiated));
            let labels = vec![MplsLabelEntry::try_new(4093, 0, true).unwrap()];
            let mut mp = MpReachNlri {
                afi: Afi::Ipv6,
                safi,
                next_hop: "2001:db8::2".parse().unwrap(),
                link_local_next_hop: Some(companion),
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            };
            if vpn {
                mp.vpn_announced = vec![rustbgpd_wire::VpnNlriEntry {
                    path_id: 0,
                    nlri: VpnNlri {
                        labels,
                        route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
                        prefix: VpnPrefix::v6("2001:db8:100::".parse().unwrap(), 48).unwrap(),
                    },
                }];
            } else {
                mp.labeled_announced = vec![rustbgpd_wire::LabeledNlriEntry {
                    path_id: 0,
                    nlri: rustbgpd_wire::LabeledNlri {
                        labels,
                        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48)),
                    },
                }];
            }
            let attrs = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
                PathAttribute::MpReachNlri(Box::new(mp)),
            ];
            let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
            session.process_update(update).await;
            let (link_local, scope) = match rib_rx.try_recv().unwrap() {
                RibUpdate::VpnRoutesReceived { announced, .. } if vpn => (
                    announced[0].link_local_next_hop,
                    announced[0].next_hop_scope.clone(),
                ),
                RibUpdate::LabeledRoutesReceived { announced, .. } if !vpn => (
                    announced[0].link_local_next_hop,
                    announced[0].next_hop_scope.clone(),
                ),
                _ => panic!("unexpected RIB update"),
            };
            assert_eq!(link_local, Some(companion));
            assert_eq!(
                scope.map(|scope| (scope.interface.to_string(), scope.ifindex)),
                scoped.then(|| ("eth1".to_string(), 7)),
                "vpn={vpn} scoped={scoped}"
            );
        }
    }
}

/// The `MP_REACH_NLRI` family and next hop of a raw UPDATE: (AFI, SAFI,
/// next-hop length, next-hop bytes); `None` for an UPDATE without one, such
/// as an End-of-RIB marker.
fn raw_mp_reach_family_next_hop(raw: &[u8]) -> Option<(u16, u8, u8, Vec<u8>)> {
    let body = &raw[19..];
    let withdrawn_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let attrs_start = 2 + withdrawn_len + 2;
    let (_, value) = attribute_values(&body[attrs_start..])
        .into_iter()
        .find(|(code, _)| *code == 14)?;
    let nh_len = value[3];
    Some((
        u16::from_be_bytes([value[0], value[1]]),
        value[2],
        nh_len,
        value[4..4 + usize::from(nh_len)].to_vec(),
    ))
}

fn labeled_route_with(prefix: Prefix, next_hop: IpAddr) -> rustbgpd_rib::LabeledRibRoute {
    let mut route = make_labeled_rib_route(100);
    route.nlri.prefix = prefix;
    route.next_hop = next_hop;
    route.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    route
}

fn vpn_route_with(prefix: VpnPrefix, next_hop: IpAddr) -> rustbgpd_rib::VpnRibRoute {
    let mut route = make_vpn_rib_route(100);
    route.nlri.prefix = prefix;
    route.next_hop = next_hop;
    route.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    route
}

fn link_local_only_vpnv6() -> rustbgpd_rib::VpnRibRoute {
    let mut route = vpn_route_with(
        VpnPrefix::v6("2001:db8:100::".parse().unwrap(), 48).unwrap(),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    );
    route.link_local_next_hop = Some("fe80::3".parse().unwrap());
    route
}

#[tokio::test]
async fn vpnv6_unspecified_pair_received_on_scoped_session_keeps_both_slots() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::MplsVpn)];
    install_test_negotiated_session(&mut session, negotiated);
    let route = link_local_only_vpnv6();
    let update = session
        .publish_export_profile()
        .build_mp_reach(
            Afi::Ipv6,
            Safi::MplsVpn,
            route.next_hop,
            route.link_local_next_hop,
            &route.attributes,
            super::super::export::ReachNlri::Vpn(&[rustbgpd_wire::VpnNlriEntry {
                path_id: 0,
                nlri: route.nlri,
            }]),
            Ipv4UnicastMode::Body,
        )
        .unwrap();
    session.process_update(update).await;
    let RibUpdate::VpnRoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected a VPNv6 update");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].next_hop, route.next_hop);
    assert_eq!(announced[0].link_local_next_hop, route.link_local_next_hop);
    assert_eq!(announced[0].next_hop_scope.as_deref().unwrap().ifindex, 7);
}

#[tokio::test]
async fn vpnv6_unspecified_pair_is_reflected_only_on_its_own_link() {
    for (scoped, source_index) in [(true, 7), (true, 8), (false, 7)] {
        let (mut session, _rx) = make_test_session_with_rib(65001, 65001);
        if scoped {
            configure_scoped_link_local_peer(&mut session);
        }
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut negotiated = negotiated_session(65001, false);
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::MplsVpn)];
        session.negotiated = Some(Arc::new(negotiated));
        let mut route = link_local_only_vpnv6();
        route.next_hop_scope = Some(Box::new(rustbgpd_rib::NextHopScope {
            interface: Arc::from("eth1"),
            ifindex: source_index,
        }));
        let profile = session.publish_export_profile();
        let probe = profile.probe_announcement(ExportCandidate::Vpn(&route));
        if !scoped || source_index != 7 {
            assert_eq!(probe.err(), Some(ExportProbeError::LinkLocalNextHopScope));
            assert_eq!(
                profile.prepare_vpn_candidate(&route).err(),
                Some(ExportProbeError::LinkLocalNextHopScope)
            );
            continue;
        }
        probe.unwrap();
        let mut expected = vec![0; 32]; // RD + :: + RD
        expected.extend(route.link_local_next_hop.unwrap().octets());
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(profile);
        update.vpn_announce = vec![route].into();
        session.send_route_update(update);
        assert_eq!(
            mp_reach_next_hop_field(&read_single_raw_bgp_message(&mut server).await),
            expected
        );
    }
}

const MPLS_FAMILIES: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::LabeledUnicast),
    (Afi::Ipv6, Safi::LabeledUnicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
];

/// A global receiver whose export policy attempts to replace the next hop.
async fn mpls_export_with_policy() -> (
    PeerSession,
    TcpStream,
    mpsc::Receiver<OutboundRouteUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (mut session, rib_rx) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(7));
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = MPLS_FAMILIES.to_vec();
    install_test_negotiated_session(&mut session, negotiated);
    session.publish_export_profile();
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let manager_task = tokio::spawn(manager.run());

    let set_ipv4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let policy = set_next_hop_import(rustbgpd_policy::NextHopAction::Specific(set_ipv4));
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    session
        .rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer: PeerId::from_addr(session.peer_ip),
            session_id: 7,
            encoder: session.export_encoder.clone(),
        })
        .await
        .unwrap();
    session
        .rib_tx
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer: PeerId::from_addr(session.peer_ip),
            session_id: 7,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            outbound_tx,
            export_policy: Some(policy),
            sendable_families: MPLS_FAMILIES.to_vec(),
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

    (session, server, outbound_rx, manager_task)
}

#[tokio::test]
async fn vpnv6_unspecified_pair_withdraws_off_link_and_global_replacement_recovers() {
    use rustbgpd_rib::update::ExplainDecision;

    let (session, _server, mut outbound, manager) = mpls_export_with_policy().await;
    let mut local = link_local_only_vpnv6();
    local.next_hop_scope = Some(Box::new(rustbgpd_rib::NextHopScope {
        interface: Arc::from("eth1"),
        ifindex: 7,
    }));
    let mut global = vpn_route_with(local.nlri.prefix, RECEIVED_IPV6_NEXT_HOP.parse().unwrap());
    global.nlri = local.nlri.clone();
    register_test_source(&session.rib_tx, local.peer, 0).await;
    let key = local.key();
    for route in [Some(&global), Some(&local), Some(&global), None] {
        session
            .rib_tx
            .send(RibUpdate::VpnRoutesReceived {
                peer: local.peer,
                session_id: 0,
                announced: route.cloned().into_iter().collect(),
                withdrawn: if route.is_none() {
                    vec![key.clone()]
                } else {
                    vec![]
                },
            })
            .await
            .unwrap();
        let update = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let update = outbound.recv().await.unwrap();
                if !update.vpn_announce.is_empty() || !update.vpn_withdraw.is_empty() {
                    break update;
                }
            }
        })
        .await
        .expect("VPN replacement or withdrawal");
        let advertise = route.is_some_and(|r| r.next_hop == global.next_hop);
        if advertise {
            assert_eq!(update.vpn_announce[0].next_hop, global.next_hop);
            assert_eq!(update.vpn_withdraw.len(), 0);
        } else {
            assert_eq!(update.vpn_announce.len(), 0);
            assert_eq!(update.vpn_withdraw.as_slice(), std::slice::from_ref(&key));
        }
        let (reply, answer) = oneshot::channel();
        session
            .rib_tx
            .send(RibUpdate::ExplainAdvertisedRoute {
                peer: PeerId::from_addr(session.peer_ip),
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48)),
                rd: Some(local.nlri.route_distinguisher),
                labeled: false,
                source: None,
                reply,
            })
            .await
            .unwrap();
        let explain = answer.await.unwrap().unwrap();
        assert_eq!(explain.already_advertised, advertise);
        if advertise {
            assert_eq!(explain.decision, ExplainDecision::Advertise);
            assert_eq!(explain.next_hop, Some(global.next_hop));
        } else if route.is_some() {
            assert_eq!(explain.decision, ExplainDecision::Deny);
            assert_eq!(explain.reasons[0].code, "exact_export_rejected");
        }
    }
    manager.abort();
}

/// An export policy that bypassed config validation sets an IPv4 next hop
/// on every MPLS family. Through the real RIB staging, exact-export preflight
/// and transport encoder, every labeled-unicast and VPN route keeps its
/// received next hop, where its labels are bound (RFC 8277 §3.2.2): 4, 16,
/// 12 and 24 octets. A `VPNv6` route stored with an IPv4 next hop (defensive
/// guard for synthetic or non-wire routes; wire decode rejects 12-octet `VPNv6`
/// next hops) is withheld rather than encoded.
/// Explain reports the next hop that reaches the wire and no next-hop
/// modification.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered RIB-to-wire scenario across four MPLS families"
)]
async fn export_set_next_hop_keeps_labeled_and_vpn_next_hops_on_the_wire() {
    let (mut session, mut server, mut outbound_rx, manager_task) = mpls_export_with_policy().await;
    let source = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    register_test_source(&session.rib_tx, source, 0).await;
    let v6_next_hop: IpAddr = RECEIVED_IPV6_NEXT_HOP.parse().unwrap();
    let labeled_v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
    let labeled_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48));
    let vpn_v4 = VpnPrefix::v4(Ipv4Addr::new(10, 0, 2, 0), 24).unwrap();
    let vpn_v6 = VpnPrefix::v6("2001:db8:2::".parse().unwrap(), 48).unwrap();
    let vpn_v6_stored_ipv4 = VpnPrefix::v6("2001:db8:3::".parse().unwrap(), 48).unwrap();
    session
        .rib_tx
        .send(RibUpdate::LabeledRoutesReceived {
            peer: source,
            session_id: 0,
            announced: vec![
                labeled_route_with(labeled_v4, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
                labeled_route_with(labeled_v6, v6_next_hop),
            ],
            withdrawn: vec![],
        })
        .await
        .unwrap();
    session
        .rib_tx
        .send(RibUpdate::VpnRoutesReceived {
            peer: source,
            session_id: 0,
            announced: vec![
                vpn_route_with(vpn_v4, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
                vpn_route_with(vpn_v6, v6_next_hop),
                vpn_route_with(vpn_v6_stored_ipv4, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8))),
            ],
            withdrawn: vec![],
        })
        .await
        .unwrap();

    // Forward every RIB export (End-of-RIB included) to the transport until
    // all four sendable routes have been staged.
    let (mut labeled_seen, mut vpn_seen) = (Vec::new(), Vec::new());
    while !(labeled_seen.contains(&labeled_v4)
        && labeled_seen.contains(&labeled_v6)
        && vpn_seen.contains(&vpn_v4)
        && vpn_seen.contains(&vpn_v6))
    {
        let update = tokio::time::timeout(Duration::from_secs(3), outbound_rx.recv())
            .await
            .unwrap_or_else(|_| {
                panic!("RIB export; staged labeled {labeled_seen:?}, VPN {vpn_seen:?}")
            })
            .expect("outbound channel open");
        labeled_seen.extend(update.labeled_announce.iter().map(|r| r.nlri.prefix));
        vpn_seen.extend(update.vpn_announce.iter().map(|r| r.nlri.prefix));
        session.send_route_update(update);
    }
    assert!(
        !vpn_seen.contains(&vpn_v6_stored_ipv4),
        "VPNv6 route with an IPv4 next hop staged for the wire: {vpn_seen:?}"
    );

    let rd_zero = [0_u8; 8];
    let with_rd = |ip: Vec<u8>| [rd_zero.to_vec(), ip].concat();
    let mut expected = vec![
        (1, 4, 4, vec![192, 0, 2, 7]),
        (2, 4, 16, ipv6_bytes(RECEIVED_IPV6_NEXT_HOP)),
        (1, 128, 12, with_rd(vec![192, 0, 2, 7])),
        (2, 128, 24, with_rd(ipv6_bytes(RECEIVED_IPV6_NEXT_HOP))),
    ];
    let mut wire = Vec::new();
    while wire.len() < expected.len() {
        let raw = tokio::time::timeout(
            Duration::from_secs(3),
            read_single_raw_bgp_message(&mut server),
        )
        .await
        .unwrap_or_else(|_| panic!("UPDATE on the wire; read so far {wire:?}"));
        wire.extend(raw_mp_reach_family_next_hop(&raw));
    }
    wire.sort();
    expected.sort();
    assert_eq!(wire, expected, "MP_REACH (AFI, SAFI, NH-Len, next hop)");

    // Explain reports the next hop that reached the wire, and no
    // inapplicable next-hop modification.
    let received_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    for (prefix, rd, labeled, next_hop) in [
        (labeled_v4, None, true, received_v4),
        (labeled_v6, None, true, v6_next_hop),
        (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24)),
            Some(()),
            false,
            received_v4,
        ),
        (
            Prefix::V6(Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 48)),
            Some(()),
            false,
            v6_next_hop,
        ),
    ] {
        let (reply, explained) = oneshot::channel();
        session
            .rib_tx
            .send(RibUpdate::ExplainAdvertisedRoute {
                peer: PeerId::from_addr(session.peer_ip),
                prefix,
                rd: rd.map(|()| RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1])),
                labeled,
                source: None,
                reply,
            })
            .await
            .unwrap();
        let explain = explained.await.unwrap().unwrap();
        assert_eq!(explain.next_hop, Some(next_hop), "explain {prefix}");
        assert_eq!(
            explain.modifications.set_next_hop, None,
            "explain modifications {prefix}"
        );
    }

    drop(session);
    manager_task.abort();
}

/// Final guard: a labeled-IPv6 or `VPNv6` route whose next hop is IPv4 is
/// refused at export preparation (live send and exact-export preflight),
/// never encoded as a 4-octet labeled or 12-octet VPN next hop under AFI 2.
/// The IPv4 families keep their existing next-hop rules.
#[tokio::test]
async fn ipv6_labeled_and_vpn_routes_with_an_ipv4_next_hop_are_refused_at_export() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
    let mut negotiated = negotiated_session(65001, false);
    negotiated.negotiated_families = MPLS_FAMILIES.to_vec();
    session.negotiated = Some(Arc::new(negotiated));
    let profile = session.publish_export_profile();
    let ipv4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let ipv6: IpAddr = RECEIVED_IPV6_NEXT_HOP.parse().unwrap();
    let ipv4_mapped: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48));
    let vpn4 = VpnPrefix::v4(Ipv4Addr::new(10, 0, 2, 0), 24).unwrap();
    let vpn6 = VpnPrefix::v6("2001:db8:2::".parse().unwrap(), 48).unwrap();
    let refused = || Some(ExportProbeError::RouteWithoutIpv6NextHop);
    for (route, expected) in [
        (labeled_route_with(v6, ipv4), refused()),
        (labeled_route_with(v6, ipv6), None),
        // An IPv4-mapped IPv6 next hop (RFC 4798 form) is an IPv6 address.
        (labeled_route_with(v6, ipv4_mapped), None),
        (labeled_route_with(v4, ipv4), None),
        // Labeled IPv4 with an IPv6 next hop still needs Extended Next Hop.
        (
            labeled_route_with(v4, ipv6),
            Some(ExportProbeError::Ipv4RequiresExtendedNextHop),
        ),
    ] {
        let live = profile.prepare_labeled_candidate(&route).err();
        assert_eq!(
            live, expected,
            "labeled {} via {}",
            route.nlri.prefix, route.next_hop
        );
        let probe = profile
            .probe_announcement(ExportCandidate::Labeled(&route))
            .err();
        assert_eq!(probe, expected, "labeled preflight {}", route.nlri.prefix);
    }
    for (route, expected) in [
        (vpn_route_with(vpn6, ipv4), refused()),
        (vpn_route_with(vpn6, ipv6), None),
        (vpn_route_with(vpn6, ipv4_mapped), None),
        (vpn_route_with(vpn4, ipv4), None),
        // VPNv4 with an IPv6 next hop still needs Extended Next Hop.
        (
            vpn_route_with(vpn4, ipv6),
            Some(ExportProbeError::Vpnv4RequiresExtendedNextHop),
        ),
    ] {
        let live = profile.prepare_vpn_candidate(&route).err();
        assert_eq!(
            live, expected,
            "VPN {:?} via {}",
            route.nlri.prefix, route.next_hop
        );
        let probe = profile
            .probe_announcement(ExportCandidate::Vpn(&route))
            .err();
        assert_eq!(probe, expected, "VPN preflight {:?}", route.nlri.prefix);
    }
}

/// Which Extended Next Hop tuple a labeled-IPv4 test session negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LabeledEnhe {
    None,
    /// `<1,1,2>` only: IPv4 unicast, not labeled IPv4.
    UnicastOnly,
    /// `<1,4,2>`.
    Labeled,
}

fn labeled_ipv4_negotiated(remote_asn: u32, enhe: LabeledEnhe) -> NegotiatedSession {
    let mut negotiated = negotiated_session(remote_asn, enhe == LabeledEnhe::UnicastOnly);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::LabeledUnicast)];
    if enhe == LabeledEnhe::Labeled {
        negotiated
            .extended_nexthop_families
            .insert((Afi::Ipv4, Safi::LabeledUnicast), Afi::Ipv6);
    }
    negotiated
}

/// RFC 8950 §5: a labeled-IPv4 (AFI 1 / SAFI 4) route with an IPv6 next hop
/// goes only to a peer that negotiated `<1,4,2>`. Without it, both live
/// preparation and the exact-export preflight refuse the route under the
/// Extended Next Hop reason; `<1,1,2>` for IPv4 unicast does not stand in for
/// it. An IPv4 next hop needs no capability.
#[tokio::test]
async fn labeled_ipv4_route_with_ipv6_next_hop_requires_labeled_extended_nexthop() {
    let ipv4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    let ipv6: IpAddr = RECEIVED_IPV6_NEXT_HOP.parse().unwrap();
    for enhe in [
        LabeledEnhe::None,
        LabeledEnhe::UnicastOnly,
        LabeledEnhe::Labeled,
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
        session.negotiated = Some(Arc::new(labeled_ipv4_negotiated(65001, enhe)));
        let profile = session.publish_export_profile();
        for next_hop in [ipv4, ipv6] {
            let route = labeled_route_with(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24)),
                next_hop,
            );
            let expected = (next_hop.is_ipv6() && enhe != LabeledEnhe::Labeled)
                .then_some(ExportProbeError::Ipv4RequiresExtendedNextHop);
            let live = profile.prepare_labeled_candidate(&route);
            assert_eq!(
                live.as_ref().err(),
                expected.as_ref(),
                "{enhe:?} via {next_hop}"
            );
            if let Ok(prepared) = live {
                assert_eq!(prepared.next_hop, next_hop, "{enhe:?}: next hop unchanged");
            }
            let probe = profile
                .probe_announcement(ExportCandidate::Labeled(&route))
                .err();
            assert_eq!(probe, expected, "{enhe:?} preflight via {next_hop}");
        }
    }
}

/// Labeled-IPv4 export through the real RIB staging, exact-export preflight,
/// transport encoder and a socket read, for a route received with an IPv6
/// next hop (from an Extended Next Hop peer). An export policy
/// `set next-hop <IPv6>` does not apply to a labeled route, so its target
/// keeps its IPv4 next hop, like the control route.
///
/// With `<1,4,2>` negotiated the received IPv6 next hop reaches the wire as
/// 16 octets. Without it that route is not staged or encoded, and is counted
/// as `bgp_exact_export_rejections_total{reason="ipv4_requires_extended_next_hop"}`.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered RIB-to-wire scenario per Extended Next Hop state"
)]
async fn labeled_ipv4_ipv6_next_hop_export_requires_extended_nexthop_on_the_wire() {
    let received_v6: IpAddr = RECEIVED_IPV6_NEXT_HOP.parse().unwrap();
    let set_v6: IpAddr = "2001:db8::9".parse().unwrap();
    let ipv4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    let received_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24));
    let set_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24));
    let control_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 3, 0), 24));

    for enhe in [LabeledEnhe::None, LabeledEnhe::Labeled] {
        let rib_metrics = BgpMetrics::new();
        let (mut session, rib_rx) = make_test_session_with_metrics_and_identity(
            BgpMetrics::new(),
            SessionIdentity::primary(7),
        );
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        install_test_negotiated_session(&mut session, labeled_ipv4_negotiated(65002, enhe));
        session.publish_export_profile();
        let (_query_tx, query_rx) = mpsc::channel(8);
        let manager =
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, rib_metrics.clone());
        let manager_task = tokio::spawn(manager.run());

        // Rewrite only `set_prefix` to an IPv6 next hop; permit the rest.
        let mut set_statement =
            set_next_hop_import(rustbgpd_policy::NextHopAction::Specific(set_v6)).policies[0]
                .policy
                .entries[0]
                .clone();
        set_statement.prefix = Some(set_prefix);
        let mut permit = set_statement.clone();
        permit.prefix = None;
        permit.modifications = RouteModifications::default();
        let policy = PolicyChain::new(vec![Policy {
            entries: vec![set_statement, permit],
            default_action: PolicyAction::Deny,
        }]);

        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        session
            .rib_tx
            .send(RibUpdate::SetPeerExportEncoder {
                peer: PeerId::from_addr(session.peer_ip),
                session_id: 7,
                encoder: session.export_encoder.clone(),
            })
            .await
            .unwrap();
        session
            .rib_tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer: PeerId::from_addr(session.peer_ip),
                session_id: 7,
                peer_asn: 65002,
                peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
                outbound_tx,
                export_policy: Some(policy),
                sendable_families: vec![(Afi::Ipv4, Safi::LabeledUnicast)],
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
        let source = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
        register_test_source(&session.rib_tx, source, 0).await;
        session
            .rib_tx
            .send(RibUpdate::LabeledRoutesReceived {
                peer: source,
                session_id: 0,
                announced: vec![
                    labeled_route_with(received_prefix, received_v6),
                    labeled_route_with(set_prefix, ipv4),
                    labeled_route_with(control_prefix, ipv4),
                ],
                withdrawn: vec![],
            })
            .await
            .unwrap();

        let mut expected = vec![(control_prefix, 4, ipv4), (set_prefix, 4, ipv4)];
        if enhe == LabeledEnhe::Labeled {
            expected.push((received_prefix, 16, received_v6));
        }
        let rejections = || {
            counter_samples(&rib_metrics, "bgp_exact_export_rejections_total")
                .into_iter()
                .filter(|(labels, _)| {
                    labels["family"] == "ipv4_labeled_unicast"
                        && labels["reason"] == "ipv4_requires_extended_next_hop"
                })
                .map(|(_, value)| value)
                .sum::<f64>()
        };
        let expected_rejections = if enhe == LabeledEnhe::Labeled {
            0.0
        } else {
            1.0
        };

        // Forward every RIB export (End-of-RIB included) to the transport
        // until each expected route is staged and every refusal is counted.
        let mut staged = Vec::new();
        while !(expected.iter().all(|(prefix, ..)| staged.contains(prefix))
            && rejections() >= expected_rejections)
        {
            let update = tokio::time::timeout(Duration::from_secs(3), outbound_rx.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{enhe:?}: RIB export; staged {staged:?}, rejections {}",
                        rejections()
                    )
                })
                .expect("outbound channel open");
            staged.extend(update.labeled_announce.iter().map(|r| r.nlri.prefix));
            session.send_route_update(update);
        }
        assert_eq!(staged.len(), expected.len(), "{enhe:?}: staged {staged:?}");
        assert!(
            (rejections() - expected_rejections).abs() < f64::EPSILON,
            "{enhe:?}: rejections {}",
            rejections()
        );

        let mut wire = Vec::new();
        while wire.len() < expected.len() {
            let raw = tokio::time::timeout(
                Duration::from_secs(3),
                read_single_raw_bgp_message(&mut server),
            )
            .await
            .unwrap_or_else(|_| panic!("{enhe:?}: UPDATE on the wire; read so far {wire:?}"));
            let body = &raw[19..];
            let withdrawn_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
            let Some((_, value)) = attribute_values(&body[2 + withdrawn_len + 2..])
                .into_iter()
                .find(|(code, _)| *code == 14)
            else {
                continue; // End-of-RIB
            };
            assert_eq!(&value[..3], &[0, 1, 4], "{enhe:?}: AFI 1 / SAFI 4");
            let nh_len = value[3];
            let Message::Update(update) = rustbgpd_wire::decode_message(
                &mut Bytes::from(raw.clone()),
                rustbgpd_wire::MAX_MESSAGE_LEN,
            )
            .unwrap() else {
                panic!("expected UPDATE");
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            for attr in &parsed.attributes {
                if let PathAttribute::MpReachNlri(mp) = attr {
                    for entry in &mp.labeled_announced {
                        wire.push((entry.nlri.prefix, nh_len, mp.next_hop));
                    }
                }
            }
        }
        wire.sort();
        expected.sort();
        assert_eq!(wire, expected, "{enhe:?}: (prefix, NH-Len, next hop)");

        drop(session);
        manager_task.abort();
    }
}

/// Exercise policy staging, exact-export preflight and wire encoding together.
/// An export `set next-hop` never applies to a labeled-IPv6 or `VPNv6` route
/// (RFC 8277 §3.2.2), so the received primary keeps its same-interface
/// link-local companion and source scope whatever the policy names.
#[expect(
    clippy::too_many_lines,
    reason = "one RIB-to-wire scenario with unchanged and rewritten next-hop controls"
)]
async fn check_mpls_set_next_hop_keeps_link_local(safi: Safi, add_path: bool) {
    let primary: IpAddr = RECEIVED_IPV6_NEXT_HOP.parse().unwrap();
    let rewritten: IpAddr = "2001:db8::9".parse().unwrap();
    let companion = "fe80::a8c1:1".parse().unwrap();
    let scope = Box::new(rustbgpd_rib::NextHopScope {
        interface: Arc::from("eth1"),
        ifindex: 7,
    });
    let family = (Afi::Ipv6, safi);
    let add_path_families = if add_path { vec![family] } else { vec![] };
    for override_addr in [None, Some(primary), Some(rewritten)] {
        let (mut session, rib_rx) = make_test_session_with_metrics_and_identity(
            BgpMetrics::new(),
            SessionIdentity::primary(7),
        );
        configure_scoped_link_local_peer(&mut session);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        if add_path {
            negotiated
                .add_path_families
                .insert(family, AddPathMode::Send);
        }
        install_test_negotiated_session(&mut session, negotiated);
        session.publish_export_profile();
        let (_query_tx, query_rx) = mpsc::channel(8);
        let manager =
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
        let manager_task = tokio::spawn(manager.run());
        let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
        session
            .rib_tx
            .send(RibUpdate::SetPeerExportEncoder {
                peer: PeerId::from_addr(session.peer_ip),
                session_id: 7,
                encoder: session.export_encoder.clone(),
            })
            .await
            .unwrap();
        session
            .rib_tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer: PeerId::from_addr(session.peer_ip),
                session_id: 7,
                peer_asn: 65002,
                peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
                outbound_tx,
                export_policy: override_addr.map(|addr| {
                    set_next_hop_import(rustbgpd_policy::NextHopAction::Specific(addr))
                }),
                sendable_families: vec![family],
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: add_path_families.iter().map(|&f| (f, 1)).collect(),
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            })
            .await
            .unwrap();
        let source = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
        register_test_source(&session.rib_tx, source, 0).await;
        let prefix = "2001:db8:100::".parse().unwrap();
        let received = if safi == Safi::LabeledUnicast {
            let mut route = labeled_route_with(Prefix::V6(Ipv6Prefix::new(prefix, 48)), primary);
            route.link_local_next_hop = Some(companion);
            route.next_hop_scope = Some(scope.clone());
            RibUpdate::LabeledRoutesReceived {
                peer: source,
                session_id: 0,
                announced: vec![route],
                withdrawn: vec![],
            }
        } else {
            let mut route = vpn_route_with(VpnPrefix::v6(prefix, 48).unwrap(), primary);
            route.link_local_next_hop = Some(companion);
            route.next_hop_scope = Some(scope.clone());
            RibUpdate::VpnRoutesReceived {
                peer: source,
                session_id: 0,
                announced: vec![route],
                withdrawn: vec![],
            }
        };
        session.rib_tx.send(received).await.unwrap();
        let staged = loop {
            let update = tokio::time::timeout(Duration::from_secs(3), outbound_rx.recv())
                .await
                .expect("RIB export within deadline")
                .expect("outbound channel open");
            let route = update
                .labeled_announce
                .first()
                .map(|r| {
                    (
                        r.next_hop,
                        r.link_local_next_hop,
                        r.next_hop_scope.clone(),
                        r.path_id,
                    )
                })
                .or_else(|| {
                    update.vpn_announce.first().map(|r| {
                        (
                            r.next_hop,
                            r.link_local_next_hop,
                            r.next_hop_scope.clone(),
                            r.path_id,
                        )
                    })
                });
            session.send_route_update(update);
            if let Some(route) = route {
                break route;
            }
        };
        let (wire, raw) = loop {
            let raw = tokio::time::timeout(
                Duration::from_secs(3),
                read_single_raw_bgp_message(&mut server),
            )
            .await
            .expect("wire UPDATE within deadline");
            if let Some(wire) = raw_mp_reach_family_next_hop(&raw) {
                break (wire, raw);
            }
        };
        let mut expected = Vec::new();
        for addr in [primary, IpAddr::V6(companion)] {
            if safi == Safi::MplsVpn {
                expected.extend([0_u8; 8]);
            }
            let IpAddr::V6(addr) = addr else {
                unreachable!()
            };
            expected.extend(addr.octets());
        }
        assert_eq!(wire.0, 2);
        assert_eq!(wire.1, if safi == Safi::LabeledUnicast { 4 } else { 128 });
        assert_eq!(
            usize::from(wire.2),
            expected.len(),
            "{safi:?}, Add-Path {add_path}, override {override_addr:?}: NH-Len"
        );
        assert_eq!(wire.3, expected, "MP_REACH next-hop bytes");
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut Bytes::from(raw), rustbgpd_wire::MAX_MESSAGE_LEN)
                .unwrap()
        else {
            panic!("expected UPDATE")
        };
        let parsed = message.parse(true, false, &add_path_families).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("MP_REACH attribute");
        assert_eq!(mp.next_hop, primary);
        assert_eq!(mp.link_local_next_hop, Some(companion));
        if safi == Safi::LabeledUnicast {
            assert_eq!(mp.labeled_announced.len(), 1);
            assert_eq!(
                mp.labeled_announced[0].nlri.prefix,
                Prefix::V6(Ipv6Prefix::new(prefix, 48))
            );
            assert_eq!(mp.labeled_announced[0].path_id, staged.3);
        } else {
            assert_eq!(mp.vpn_announced.len(), 1);
            assert_eq!(
                mp.vpn_announced[0].nlri.prefix,
                VpnPrefix::v6(prefix, 48).unwrap()
            );
            assert_eq!(mp.vpn_announced[0].path_id, staged.3);
        }
        assert_eq!(staged.0, primary);
        assert_eq!(staged.1, Some(companion));
        assert_eq!(staged.2, Some(scope.clone()));
        assert_eq!(staged.3 != 0, add_path, "outbound Add-Path identity");
        drop(session);
        manager_task.abort();
        let _ = manager_task.await;
    }
}

#[tokio::test]
async fn labeled_ipv6_set_next_hop_keeps_link_local_on_the_wire() {
    check_mpls_set_next_hop_keeps_link_local(Safi::LabeledUnicast, false).await;
}

#[tokio::test]
async fn labeled_ipv6_add_path_set_next_hop_keeps_link_local_on_the_wire() {
    check_mpls_set_next_hop_keeps_link_local(Safi::LabeledUnicast, true).await;
}

#[tokio::test]
async fn vpnv6_set_next_hop_keeps_link_local_on_the_wire() {
    check_mpls_set_next_hop_keeps_link_local(Safi::MplsVpn, false).await;
}

#[tokio::test]
async fn vpnv6_add_path_set_next_hop_keeps_link_local_on_the_wire() {
    check_mpls_set_next_hop_keeps_link_local(Safi::MplsVpn, true).await;
}

/// Compare immutable preparation with the actual UPDATE bytes for a retained
/// Route whose export action flips. Includes body IPv4, ENHE and IPv6, ordinary
/// eBGP, iBGP and route-server clients, and already-self negative controls.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered final-wire and EoR control per peer profile, family and action direction"
)]
async fn action_only_profile_equivalence_matches_final_wire_bytes() {
    use rustbgpd_policy::NextHopAction;
    use rustbgpd_rib::ExactExportSnapshot;
    let explicit_v6: IpAddr = "2001:db8::99".parse().unwrap();
    for (remote_asn, rs_client) in [(65001, false), (65002, true), (65002, false)] {
        for (afi, enhe, original) in [
            (Afi::Ipv4, false, None),
            (Afi::Ipv4, true, None),
            (Afi::Ipv4, true, Some(NextHopAction::Specific(explicit_v6))),
            (Afi::Ipv6, false, None),
        ] {
            for already_self in [false, true] {
                let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
                session.config.route_server_client = rs_client;
                session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
                let (client, mut server) = connected_stream_pair().await;
                session.test_install_stream(client);
                session.test_set_export_local_addr(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
                let mut negotiated = negotiated_session(remote_asn, enhe);
                negotiated.negotiated_families = vec![(afi, Safi::Unicast)];
                session.negotiated = Some(Arc::new(negotiated));
                let profile = session.publish_export_profile();
                let mut route = if afi == Afi::Ipv4 {
                    make_route(100)
                } else {
                    make_v6_unicast_route("2001:db8::9".parse().unwrap())
                };
                if already_self {
                    let address = if afi == Afi::Ipv4 {
                        IpAddr::V4(profile.local_ipv4().unwrap())
                    } else {
                        "2001:db8::1".parse().unwrap()
                    };
                    route.next_hop = address;
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
                        if let IpAddr::V4(address) = address {
                            attrs.push(PathAttribute::NextHop(address));
                        }
                    });
                }
                let equal = profile.unicast_next_hop_actions_equal(
                    &route,
                    original.as_ref(),
                    Some(&NextHopAction::Self_),
                );
                assert_eq!(
                    equal,
                    profile.unicast_next_hop_actions_equal(
                        &route,
                        Some(&NextHopAction::Self_),
                        original.as_ref()
                    )
                );
                // Both directions traverse the real transport writer. The final
                // EoR must follow all three route events, never split their order.
                let mut wire = Vec::new();
                let actions = [
                    original.clone(),
                    Some(NextHopAction::Self_),
                    original.clone(),
                ];
                for (index, action) in actions.into_iter().enumerate() {
                    session.send_route_update(OutboundRouteUpdate {
                        exact_export_snapshot: Some(profile.clone()),
                        announce: vec![route.clone()].into(),
                        next_hop_override: vec![action].into(),
                        end_of_rib: if index == 2 {
                            vec![(afi, Safi::Unicast)]
                        } else {
                            vec![]
                        },
                        ..OutboundRouteUpdate::default()
                    });
                    let raw = read_single_raw_bgp_message(&mut server).await;
                    let Message::Update(update) = rustbgpd_wire::decode_message(
                        &mut Bytes::from(raw.clone()),
                        rustbgpd_wire::MAX_MESSAGE_LEN,
                    )
                    .unwrap() else {
                        panic!("expected UPDATE");
                    };
                    let parsed = update.parse(true, false, &[]).unwrap();
                    assert_eq!(parsed.withdrawn, [] as [rustbgpd_wire::Ipv4NlriEntry; 0]);
                    assert!(
                        !parsed
                            .attributes
                            .iter()
                            .any(|attr| matches!(attr, PathAttribute::MpUnreachNlri(_)))
                    );
                    if original.is_some() {
                        let mp = parsed.attributes.iter().find_map(|attr| match attr {
                            PathAttribute::MpReachNlri(mp) => Some(mp),
                            _ => None,
                        });
                        if index == 1 {
                            assert!(mp.is_none());
                            assert_eq!(parsed.announced.len(), 1);
                            assert!(
                                parsed.attributes.contains(&PathAttribute::NextHop(
                                    profile.local_ipv4().unwrap()
                                ))
                            );
                        } else {
                            assert_eq!(
                                parsed.announced,
                                Vec::<rustbgpd_wire::Ipv4NlriEntry>::new()
                            );
                            let mp = mp.expect("explicit IPv6 next hop requires MP_REACH");
                            assert_eq!((mp.afi, mp.safi), (Afi::Ipv4, Safi::Unicast));
                            assert_eq!(mp.next_hop, explicit_v6);
                            assert_eq!(mp.announced.len(), 1);
                        }
                    }
                    wire.push(raw);
                }
                assert_eq!(
                    wire[0] == wire[1],
                    equal,
                    "AS {remote_asn}, RS {rs_client}, {afi:?}, ENHE {enhe}, already self {already_self}"
                );
                assert_eq!(
                    wire[0], wire[2],
                    "restoring the original action restores exact original bytes"
                );
                if !enhe && afi == Afi::Ipv4 && (remote_asn == 65001 || rs_client) {
                    assert_eq!(
                        equal, already_self,
                        "passthrough peers need the action-only replacement unless already self"
                    );
                }
                if !enhe && remote_asn != 65001 && !rs_client {
                    assert!(equal, "ordinary eBGP already rewrites to self");
                }
                let eor = read_single_raw_bgp_message(&mut server).await;
                let body = &eor[19..];
                assert_eq!(
                    body,
                    if afi == Afi::Ipv4 {
                        &[0, 0, 0, 0][..]
                    } else {
                        &[0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1][..]
                    }
                );
            }
        }
    }
}

#[tokio::test]
async fn action_only_failed_preparation_cannot_prove_equivalence() {
    use rustbgpd_policy::NextHopAction;
    use rustbgpd_rib::ExactExportSnapshot;
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
    session.negotiated = Some(Arc::new(negotiated_session(65001, false)));
    let profile = session.publish_export_profile();
    let route = make_v6_unicast_route("2001:db8::9".parse().unwrap());
    // A specific link-local hop lacks this global peer's interface scope.
    let refused = NextHopAction::Specific("fe80::9".parse().unwrap());
    assert!(profile.prepare_unicast_candidate(&route, None).is_ok());
    assert!(matches!(
        profile.prepare_unicast_candidate(&route, Some(&refused)),
        Err(export::ExportProbeError::LinkLocalNextHopScope)
    ));
    assert!(!profile.unicast_next_hop_actions_equal(&route, None, Some(&refused)));
    assert!(!profile.unicast_next_hop_actions_equal(&route, Some(&refused), None));
    assert!(!profile.unicast_next_hop_actions_equal(&route, Some(&refused), Some(&refused)));
}

#[tokio::test]
async fn action_only_equal_prepared_form_must_still_pass_exact_encoding() {
    use rustbgpd_policy::NextHopAction;
    use rustbgpd_rib::ExactExportSnapshot;
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let profile = session.publish_export_profile();
    let mut route = make_route(100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(
            (0..1200).map(|n| 0xFDE8_0000 + n).collect(),
        ));
    });
    assert!(profile.prepare_unicast_candidate(&route, None).is_ok());
    assert!(
        profile
            .prepare_unicast_candidate(&route, Some(&NextHopAction::Self_))
            .is_ok()
    );
    assert!(
        <export::SessionExportProfile as ExactExportSnapshot>::probe_announcement(
            profile.as_ref(),
            rustbgpd_rib::ExactExportCandidate::Unicast {
                route: &route,
                next_hop_override: None
            }
        )
        .is_err()
    );
    assert!(!profile.unicast_next_hop_actions_equal(&route, None, Some(&NextHopAction::Self_)));
    assert!(!profile.unicast_next_hop_actions_equal(&route, Some(&NextHopAction::Self_), None));
}

/// Use real immutable profiles with identical policy inputs. Slow-peer isolation
/// selects the existing private path without changing policy or wire attributes.
#[expect(
    clippy::too_many_lines,
    reason = "one ordered real-RIB source or policy transition, authoritative fallback, and forced replay control"
)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the fixture independently varies peer encoding, initial action, isolation, and regroup history"
)]
async fn action_only_replacement_frames(
    rs_client: bool,
    initially_self: bool,
    private: bool,
    clean: bool,
    action_community: Option<u32>,
) -> Vec<Vec<u8>> {
    use rustbgpd_policy::{CommunityMatch, NextHopAction};
    use rustbgpd_rib::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};
    let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = rs_client;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.publish_export_profile();
    let (mut second, _unused_rx) = make_test_session_with_rib(65001, 65002);
    second.peer_ip = "10.0.0.3".parse().unwrap();
    second.config.route_server_client = rs_client;
    second.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    second.publish_export_profile();
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let task = tokio::spawn(manager.run());
    let peers = [session.peer_ip, second.peer_ip];
    let policy = |use_self: bool| {
        let mut statement = next_hop_statement(NextHopAction::Self_, None, None);
        if let Some(tag) = action_community {
            statement.match_community = vec![CommunityMatch::Standard { value: tag }];
            statement.modifications.communities_remove = vec![tag];
            let mut fallback = statement.clone();
            fallback.match_community.clear();
            fallback.modifications.set_next_hop = None;
            return PolicyChain::new(vec![Policy {
                entries: vec![statement, fallback],
                default_action: PolicyAction::Deny,
            }]);
        }
        statement.modifications.set_next_hop = use_self.then_some(NextHopAction::Self_);
        PolicyChain::new(vec![Policy {
            entries: vec![statement],
            default_action: PolicyAction::Deny,
        }])
    };
    let mut receivers = Vec::new();
    for (peer, encoder) in [
        (session.peer_ip, session.export_encoder.clone()),
        (second.peer_ip, second.export_encoder.clone()),
    ] {
        session
            .rib_tx
            .send(RibUpdate::SetPeerExportEncoder {
                peer: PeerId::from_addr(peer),
                session_id: 0,
                encoder,
            })
            .await
            .unwrap();
        let (outbound_tx, receiver) = mpsc::channel(16);
        session
            .rib_tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer: PeerId::from_addr(peer),
                session_id: 0,
                peer_asn: 65002,
                peer_router_id: match peer {
                    IpAddr::V4(ip) => ip,
                    IpAddr::V6(_) => unreachable!(),
                },
                outbound_tx,
                export_policy: Some(policy(initially_self)),
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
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
        if private {
            session
                .rib_tx
                .send(RibUpdate::PeerSlowState {
                    peer: PeerId::from_addr(peer),
                    session_id: 0,
                    slow: true,
                })
                .await
                .unwrap();
        }
        receivers.push(receiver);
    }
    for peer in peers {
        let (reply, response) = tokio::sync::oneshot::channel();
        session
            .rib_tx
            .send(RibUpdate::QueryPeerUpdateGroup {
                peer: PeerId::from_addr(peer),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(response.await.unwrap().starts_with("group:"), !private);
    }
    for receiver in &mut receivers {
        while let Ok(update) = receiver.try_recv() {
            assert!(
                update.announce.is_empty(),
                "registration only has its initial EoR"
            );
        }
    }
    let mut route = make_route(100);
    route.peer = PeerId::from_addr("192.0.2.9".parse().unwrap());
    register_test_source(&session.rib_tx, route.peer, 0).await;
    route.next_hop = route.peer.addr();
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65003])],
        }),
        PathAttribute::NextHop("192.0.2.9".parse().unwrap()),
    ]);
    if let Some(tag) = action_community
        && initially_self
    {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![tag]));
        });
    }
    session
        .rib_tx
        .send(RibUpdate::RoutesReceived {
            peer: route.peer,
            session_id: 0,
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
    let initial = tokio::time::timeout(Duration::from_secs(3), receivers[0].recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(initial.announce.len(), 1);
    session.send_route_update(initial);
    let mut frames = vec![read_single_raw_bgp_message(&mut server).await];
    let other_initial = receivers[1].recv().await.unwrap();
    assert_eq!(other_initial.announce.len(), 1);
    let replacements = || {
        peers
            .into_iter()
            .map(|peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_addr(peer),
                export_policy: Some(policy(!initially_self)),
            })
            .collect()
    };
    if let Some(tag) = action_community {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.retain(|attr| !matches!(attr, PathAttribute::Communities(_)));
            if !initially_self {
                attrs.push(PathAttribute::Communities(vec![tag]));
            }
        });
        session
            .rib_tx
            .send(RibUpdate::RoutesReceived {
                peer: route.peer,
                session_id: 0,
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
        // The primary-channel snapshot waits for the source mutation's
        // selection and fanout, including a byte-equivalent silent result.
        let (reply, response) = tokio::sync::oneshot::channel();
        session
            .rib_tx
            .send(RibUpdate::QueryBestRoutes {
                deadline: tokio::time::Instant::now() + Duration::from_secs(3),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(response.await.unwrap().len(), 1);
    } else if clean && !private {
        let (reply, response) = tokio::sync::oneshot::channel();
        session
            .rib_tx
            .send(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: replacements(),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(
            response.await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        );
        if !rs_client {
            assert!(receivers.iter().all(mpsc::Receiver::is_empty));
        }
    } else {
        let (reply, response) = tokio::sync::oneshot::channel();
        session
            .rib_tx
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replacements(),
                reply,
            })
            .await
            .unwrap();
        // The peer manager's walk: the batch hands residual members back,
        // and paced commands apply them until none remain.
        let (mut pending, mut cost) = (response.await.unwrap().unwrap(), None);
        while !pending.is_empty() {
            let (reply, response) = tokio::sync::oneshot::channel();
            let sent: Vec<PeerExportPolicyReplacement> = replacements()
                .into_iter()
                .filter(|replacement: &PeerExportPolicyReplacement| {
                    pending.contains(&replacement.peer)
                })
                .collect();
            session
                .rib_tx
                .send(RibUpdate::ApplyPacedExportPolicies {
                    replacements: sent,
                    cost,
                    reply,
                })
                .await
                .unwrap();
            let outcome = response.await.unwrap().unwrap();
            assert!(outcome.applied >= 1, "every paced command makes progress");
            (pending, cost) = (outcome.pending, outcome.cost);
        }
    }
    let mut replacements_seen = 0;
    while let Ok(update) = receivers[0].try_recv() {
        assert_eq!(update.withdraw, [] as [(rustbgpd_wire::Prefix, u32); 0]);
        replacements_seen += update.announce.len();
        assert_eq!(
            update.announce.len(),
            1,
            "no empty or duplicate replacement envelope"
        );
        session.send_route_update(update);
        frames.push(read_single_raw_bgp_message(&mut server).await);
    }
    assert_eq!(
        replacements_seen,
        usize::from(rs_client),
        "only the passthrough profile has changed next-hop bytes"
    );
    let (reply, response) = tokio::sync::oneshot::channel();
    session
        .rib_tx
        .send(RibUpdate::RefreshPeerOutbound {
            peer: PeerId::from_addr(peers[0]),
            reply,
            done: None,
        })
        .await
        .unwrap();
    response.await.unwrap().unwrap();
    let forced = receivers[0]
        .try_recv()
        .expect("explicit forced restage always reannounces");
    assert_eq!(forced.announce.len(), 1);
    assert_eq!(forced.withdraw, [] as [(rustbgpd_wire::Prefix, u32); 0]);
    session.send_route_update(forced);
    frames.push(read_single_raw_bgp_message(&mut server).await);
    assert!(receivers[0].try_recv().is_err());
    for raw in &frames {
        let Message::Update(update) = rustbgpd_wire::decode_message(
            &mut Bytes::from(raw.clone()),
            rustbgpd_wire::MAX_MESSAGE_LEN,
        )
        .unwrap() else {
            panic!("expected UPDATE");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.withdrawn, [] as [rustbgpd_wire::Ipv4NlriEntry; 0]);
        assert_eq!(parsed.announced.len(), 1);
    }
    if rs_client {
        assert_ne!(frames[0], frames[1]);
        assert_eq!(frames[1], frames[2]);
    } else {
        assert_eq!(frames[0], frames[1]);
    }
    drop(session);
    task.abort();
    let _ = task.await;
    frames
}

#[tokio::test]
async fn action_only_policy_replacement_receiver_bytes_match_private() {
    for rs_client in [false, true] {
        for initially_self in [false, true] {
            for clean in [false, true] {
                let grouped =
                    action_only_replacement_frames(rs_client, initially_self, false, clean, None)
                        .await;
                let private =
                    action_only_replacement_frames(rs_client, initially_self, true, clean, None)
                        .await;
                assert_eq!(
                    grouped, private,
                    "RS {rs_client}, initially Self {initially_self}, clean transition {clean}"
                );
            }
        }
    }
}

#[tokio::test]
async fn action_only_source_update_receiver_bytes_match_private() {
    for rs_client in [false, true] {
        for initially_self in [false, true] {
            let grouped = action_only_replacement_frames(
                rs_client,
                initially_self,
                false,
                false,
                Some(0xFDE8_0064),
            )
            .await;
            let private = action_only_replacement_frames(
                rs_client,
                initially_self,
                true,
                false,
                Some(0xFDE8_0064),
            )
            .await;
            assert_eq!(
                grouped, private,
                "RS {rs_client}, initially Self {initially_self}"
            );
        }
    }
}

/// An injected route's unspecified next hop (`0.0.0.0` / `::`) is next-hop
/// self on every session type, route-server clients included, and an explicit
/// export-policy next hop still wins. An IPv6 route on a session with no
/// local IPv6 address is refused instead of encoding `::`.
#[tokio::test]
async fn injected_unspecified_next_hop_resolves_to_self_per_session() {
    use rustbgpd_policy::NextHopAction;

    let mut v4 = make_route(100);
    v4.origin_type = rustbgpd_rib::RouteOrigin::Local;
    v4.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    v4.next_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    AttrSet::edit(&mut v4.attributes, |attrs| {
        for attr in attrs.iter_mut() {
            if let PathAttribute::NextHop(next_hop) = attr {
                *next_hop = Ipv4Addr::UNSPECIFIED;
            }
        }
    });
    let mut v6 = make_v6_unicast_route(Ipv6Addr::UNSPECIFIED);
    v6.origin_type = rustbgpd_rib::RouteOrigin::Local;
    v6.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let specific = Ipv4Addr::new(192, 0, 2, 99);
    let local_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();

    for (remote_asn, route_server_client) in [(65002, false), (65001, false), (65002, true)] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
        session.config.route_server_client = route_server_client;
        let mut negotiated = negotiated_session(remote_asn, false);
        negotiated
            .negotiated_families
            .push((Afi::Ipv6, Safi::Unicast));
        session.negotiated = Some(Arc::new(negotiated));
        let case = format!("remote AS {remote_asn}, route server client {route_server_client}");

        let profile = session.publish_export_profile();
        let local_ipv4 = profile.local_ipv4().unwrap();
        assert!(!local_ipv4.is_unspecified());
        for (nh_override, expected) in [
            (None, local_ipv4),
            (
                Some(NextHopAction::Specific(IpAddr::V4(specific))),
                specific,
            ),
        ] {
            profile
                .probe_announcement(ExportCandidate::Unicast {
                    route: &v4,
                    next_hop_override: nh_override.as_ref(),
                })
                .unwrap_or_else(|error| panic!("{case}: {error:?}"));
            let export::PreparedUnicastCandidate::Ipv4Body { attrs, .. } = profile
                .prepare_unicast_candidate(&v4, nh_override.as_ref())
                .unwrap()
            else {
                panic!("{case}: IPv4 without Extended Next Hop must use body NLRI");
            };
            let next_hops: Vec<_> = attrs
                .iter()
                .filter_map(|attr| match attr {
                    PathAttribute::NextHop(next_hop) => Some(*next_hop),
                    _ => None,
                })
                .collect();
            assert_eq!(next_hops, vec![expected], "{case}");
        }

        // No local IPv6 address and none configured: refuse, never send `::`.
        assert!(
            matches!(
                profile.prepare_unicast_candidate(&v6, None),
                Err(export::ExportProbeError::MissingIpv6NextHop)
            ),
            "{case}"
        );
        assert!(
            profile
                .probe_announcement(ExportCandidate::Unicast {
                    route: &v6,
                    next_hop_override: None,
                })
                .is_err(),
            "{case}"
        );

        session.config.local_ipv6_nexthop = Some(local_v6);
        let profile = session.publish_export_profile();
        profile
            .probe_announcement(ExportCandidate::Unicast {
                route: &v6,
                next_hop_override: None,
            })
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        let export::PreparedUnicastCandidate::Mp {
            next_hop, attrs, ..
        } = profile.prepare_unicast_candidate(&v6, None).unwrap()
        else {
            panic!("{case}: IPv6 must prepare as MP_REACH");
        };
        assert_eq!(next_hop, IpAddr::V6(local_v6), "{case}");
        assert!(
            !attrs
                .iter()
                .any(|attr| matches!(attr, PathAttribute::NextHop(_))),
            "{case}"
        );
    }
}

/// An export-policy IPv6 next hop on an injected next-hop-self IPv4 route
/// cannot apply without Extended Next Hop. It falls back to the default next
/// hop, as for any route, and the default here is self: the stored `0.0.0.0`
/// `NEXT_HOP` (or its absence) must never reach the wire. With Extended Next
/// Hop the IPv6 override applies in `MP_REACH_NLRI`.
#[tokio::test]
async fn injected_self_route_never_exports_the_unspecified_sentinel() {
    use rustbgpd_policy::NextHopAction;

    let mut stored = make_route(100);
    stored.origin_type = rustbgpd_rib::RouteOrigin::Local;
    stored.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    stored.next_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    AttrSet::edit(&mut stored.attributes, |attrs| {
        for attr in attrs.iter_mut() {
            if let PathAttribute::NextHop(next_hop) = attr {
                *next_hop = Ipv4Addr::UNSPECIFIED;
            }
        }
    });
    let mut bare = stored.clone();
    AttrSet::edit(&mut bare.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
    });
    let v6: Ipv6Addr = "2001:db8::99".parse().unwrap();
    let v6_override = Some(NextHopAction::Specific(IpAddr::V6(v6)));
    // The RIB's export memo writes the override into `next_hop` but leaves
    // the stored `NEXT_HOP 0.0.0.0`.
    let mut policy_applied = stored.clone();
    policy_applied.next_hop = IpAddr::V6(v6);

    for (remote_asn, route_server_client) in [(65002, false), (65001, false), (65002, true)] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
        session.config.route_server_client = route_server_client;
        session.negotiated = Some(Arc::new(negotiated_session(remote_asn, false)));
        let case = format!("remote AS {remote_asn}, route server client {route_server_client}");
        let profile = session.publish_export_profile();
        let local_ipv4 = profile.local_ipv4().unwrap();
        for route in [&stored, &bare, &policy_applied] {
            profile
                .probe_announcement(ExportCandidate::Unicast {
                    route,
                    next_hop_override: v6_override.as_ref(),
                })
                .unwrap_or_else(|error| panic!("{case}: {error:?}"));
            let export::PreparedUnicastCandidate::Ipv4Body { attrs, .. } = profile
                .prepare_unicast_candidate(route, v6_override.as_ref())
                .unwrap()
            else {
                panic!("{case}: IPv4 without Extended Next Hop must use body NLRI");
            };
            let next_hops: Vec<_> = attrs
                .iter()
                .filter_map(|attr| match attr {
                    PathAttribute::NextHop(next_hop) => Some(*next_hop),
                    _ => None,
                })
                .collect();
            assert_eq!(next_hops, vec![local_ipv4], "{case}");
        }

        session.negotiated = Some(Arc::new(negotiated_session(remote_asn, true)));
        let profile = session.publish_export_profile();
        for route in [&stored, &bare, &policy_applied] {
            let export::PreparedUnicastCandidate::Mp { next_hop, .. } = profile
                .prepare_unicast_candidate(route, v6_override.as_ref())
                .unwrap()
            else {
                panic!("{case}: an IPv6 next hop with Extended Next Hop uses MP_REACH_NLRI");
            };
            assert_eq!(next_hop, IpAddr::V6(v6), "{case}");
        }
    }
}

/// A dual-stack export policy's IPv6 next hop cannot apply to classic IPv4
/// NLRI without Extended Next Hop, so a learned route falls back to the
/// default next hop: its stored `NEXT_HOP` toward this iBGP peer. The drop is reported once per export pass, not once
/// per route; exact-export probes and an applied override report nothing.
#[tokio::test]
async fn dropped_ipv6_next_hop_override_warns_once_per_export_pass() {
    use rustbgpd_policy::NextHopAction;

    let v6_override = Some(NextHopAction::Specific(IpAddr::V6(
        "2001:db8::1".parse().unwrap(),
    )));
    let routes: Vec<Route> = (1..=3u8)
        .map(|octet| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24)),
            ..make_route(100)
        })
        .collect();
    for extended_nexthop in [false, true] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.negotiated = Some(Arc::new(negotiated_session(65001, extended_nexthop)));
        let profile = session.publish_export_profile();
        export::IPV6_NEXT_HOP_FALLBACKS.with(|count| count.set(0));
        for route in &routes {
            profile
                .probe_announcement(ExportCandidate::Unicast {
                    route,
                    next_hop_override: v6_override.as_ref(),
                })
                .unwrap();
        }
        assert_eq!(
            export::IPV6_NEXT_HOP_FALLBACKS.with(std::cell::Cell::get),
            0,
            "Extended Next Hop {extended_nexthop}: probes never warn"
        );

        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(profile);
        update.announce = routes.clone().into();
        update.next_hop_override = vec![v6_override.clone(); routes.len()].into();
        session.send_route_update(update);
        assert_eq!(
            export::IPV6_NEXT_HOP_FALLBACKS.with(std::cell::Cell::get),
            usize::from(!extended_nexthop),
            "Extended Next Hop {extended_nexthop}: one warning per pass, only when dropped"
        );
        if extended_nexthop {
            continue;
        }
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected UPDATE");
        };
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), routes.len());
        assert!(
            parsed
                .attributes
                .contains(&PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2))),
            "the stored NEXT_HOP is the fallback"
        );
    }
}

/// Without Extended Next Hop, an export-policy IPv6 next hop on a learned
/// IPv4 route takes the default next hop on the wire, as if no policy set
/// one: self toward an ordinary eBGP peer, the stored `NEXT_HOP` toward iBGP
/// and route-server clients. It must never send the received next hop to an
/// eBGP peer. With Extended Next Hop the IPv6 value goes in `MP_REACH_NLRI`.
#[tokio::test]
async fn ipv6_next_hop_override_without_extended_nexthop_uses_the_default_next_hop() {
    use rustbgpd_policy::NextHopAction;

    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    let v6_override = Some(NextHopAction::Specific(v6));
    let stored = Ipv4Addr::new(10, 0, 0, 2);
    for (remote_asn, route_server_client) in [(65002, false), (65001, false), (65002, true)] {
        for extended_nexthop in [false, true] {
            let case = format!(
                "remote AS {remote_asn}, route server client {route_server_client}, \
                 Extended Next Hop {extended_nexthop}"
            );
            let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
            session.config.route_server_client = route_server_client;
            let (client, mut server) = connected_stream_pair().await;
            session.test_install_stream(client);
            session.negotiated = Some(Arc::new(negotiated_session(remote_asn, extended_nexthop)));
            let profile = session.publish_export_profile();
            let local_ipv4 = profile.local_ipv4().unwrap();
            assert_ne!(local_ipv4, stored, "{case}");
            export::IPV6_NEXT_HOP_FALLBACKS.with(|count| count.set(0));

            let mut update = empty_outbound_update();
            update.exact_export_snapshot = Some(profile);
            update.announce = vec![make_route(100)].into();
            update.next_hop_override = vec![v6_override.clone()].into();
            session.send_route_update(update);
            let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
                panic!("{case}: expected UPDATE");
            };
            let parsed = msg.parse(true, false, &[]).unwrap();
            let next_hops: Vec<_> = parsed
                .attributes
                .iter()
                .filter_map(|attr| match attr {
                    PathAttribute::NextHop(next_hop) => Some(*next_hop),
                    _ => None,
                })
                .collect();
            let mp_next_hop = parsed.attributes.iter().find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some((mp.afi, mp.next_hop)),
                _ => None,
            });
            if extended_nexthop {
                assert_eq!(mp_next_hop, Some((Afi::Ipv4, v6)), "{case}");
                assert!(next_hops.is_empty(), "{case}");
            } else {
                let expected = if remote_asn != 65001 && !route_server_client {
                    local_ipv4
                } else {
                    stored
                };
                assert_eq!(parsed.announced.len(), 1, "{case}");
                assert_eq!(mp_next_hop, None, "{case}");
                assert_eq!(next_hops, vec![expected], "{case}");
            }
            assert_eq!(
                export::IPV6_NEXT_HOP_FALLBACKS.with(std::cell::Cell::get),
                usize::from(!extended_nexthop),
                "{case}"
            );
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HopExport {
    Shared,
    PerClient,
    AddPath,
}

async fn advertised_hop_case(
    remote_asn: u32,
    rs: bool,
    extended: bool,
    mode: HopExport,
    hop: IpAddr,
    mut route: Route,
) {
    let (mut session, rib_rx) = make_test_session_with_rib(65001, remote_asn);
    session.config.route_server_client = rs;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(remote_asn, extended);
    let add_path = mode == HopExport::AddPath;
    if add_path {
        session.config.peer.add_path_send = true;
        negotiated
            .add_path_families
            .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Send);
    }
    install_test_negotiated_session(&mut session, negotiated);
    let local = session.publish_export_profile().local_ipv4().unwrap();
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let task = tokio::spawn(manager.run());
    let peer = PeerId::from_addr(session.peer_ip);
    let tx = &session.rib_tx;
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: session.export_encoder.clone(),
    })
    .await
    .unwrap();
    let (outbound_tx, mut outbound) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: remote_asn,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx,
        export_policy: Some(set_next_hop_import(
            rustbgpd_policy::NextHopAction::Specific(hop),
        )),
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: remote_asn != 65001,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: mode == HopExport::PerClient,
        interpret_rfc1997: true,
        add_path_send_families: if add_path {
            vec![((Afi::Ipv4, Safi::Unicast), 2)]
        } else {
            vec![]
        },
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();

    assert_eq!(
        outbound.recv().await.unwrap().end_of_rib,
        [(Afi::Ipv4, Safi::Unicast)]
    );
    route.peer = PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, 9));
    let prefix = route.prefix;
    let source = add_path.then_some(rustbgpd_rib::update::RouteSourceIdentity {
        peer: route.peer,
        path_id: route.path_id,
    });
    let fallback = hop.is_ipv6() && !extended;
    let expected = if !fallback {
        hop
    } else if remote_asn == 65001 || rs {
        route.next_hop
    } else {
        IpAddr::V4(local)
    };
    register_test_source(tx, route.peer, 0).await;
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

    export::WIRE_HOP_READS.take();
    let advertised_id =
        check_advertised_hop(tx, peer, prefix, expected, fallback, source, mode).await;
    task.abort();
    assert_eq!(
        export::WIRE_HOP_READS.take(),
        if hop.is_ipv6() { 2 } else { 0 }
    );
    let update = outbound.try_recv().expect("admitted announcement");
    check_hop_wire(&mut session, &mut server, update, expected, advertised_id).await;
}

async fn check_hop_wire(
    session: &mut PeerSession,
    server: &mut TcpStream,
    update: OutboundRouteUpdate,
    expected: IpAddr,
    advertised_id: u32,
) {
    let add_path = advertised_id != 0;
    session.test_drain_outbound(update).await;
    let Message::Update(frame) =
        tokio::time::timeout(Duration::from_secs(3), read_single_bgp_message(server))
            .await
            .unwrap()
    else {
        panic!("expected UPDATE")
    };
    let parsed = frame.parse(true, add_path, &[]).unwrap();
    let wire_hops: Vec<_> = parsed
        .attributes
        .iter()
        .filter_map(|attr| match attr {
            PathAttribute::NextHop(ip) => Some(IpAddr::V4(*ip)),
            PathAttribute::MpReachNlri(mp) => Some(mp.next_hop),
            _ => None,
        })
        .collect();
    assert_eq!(wire_hops, [expected]);
    if add_path {
        assert_eq!(parsed.announced[0].path_id, advertised_id);
    }
}

async fn check_advertised_hop(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    prefix: Prefix,
    expected: IpAddr,
    fallback: bool,
    source: Option<rustbgpd_rib::update::RouteSourceIdentity>,
    mode: HopExport,
) -> u32 {
    let (reply, explained) = oneshot::channel();
    tx.send(RibUpdate::ExplainAdvertisedRoute {
        peer,
        prefix,
        rd: None,
        labeled: false,
        source,
        reply,
    })
    .await
    .unwrap();
    let explain = explained.await.unwrap().unwrap();
    if mode == HopExport::Shared {
        assert!(explain.update_group_id.is_some());
    }
    let (reply, page) = oneshot::channel();
    tx.send(RibUpdate::QueryRoutesPage {
        scope: rustbgpd_rib::RouteQueryScope::Advertised { peer },
        accept_releasing: false,
        live: false,
        filter: None,
        after: None,
        expected_version: None,
        page_size: 8,
        reply,
    })
    .await
    .unwrap();
    let page = page.await.unwrap().unwrap();
    assert!(explain.already_advertised, "{:?}", explain.gates);
    assert_eq!(page.routes.len(), 1);
    assert_eq!(
        (explain.next_hop, page.routes[0].next_hop),
        (Some(expected), expected)
    );
    assert_eq!(
        explain
            .gates
            .iter()
            .any(|s| s.detail.contains("requires Extended Next Hop (RFC 8950)")),
        fallback
    );
    if source.is_some() {
        assert_ne!(explain.path_id, 0);
        assert_eq!(explain.path_id, page.routes[0].path_id);
    }
    page.routes[0].path_id
}

#[tokio::test]
async fn ipv4_mp_hop_survives_an_inapplicable_ipv6_export_rewrite() {
    let (mut input, mut rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    input.test_install_stream(client);
    establish_test_session(&mut input, 65002).await;
    install_test_negotiated_session(&mut input, negotiated_session(65002, false));
    rfc7606_drain(&mut rx);
    // AFI 1, SAFI 1 with a four-byte hop, no body NLRI or classic NEXT_HOP.
    input
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[
                0x40, 1, 1, 0, // ORIGIN
                0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xea, // AS_PATH [65002]
                0x80, 14, 13, 0, 1, 1, 4, 10, 0, 0, 2, 0, 24, 203, 0, 113,
            ]),
            nlri: Bytes::new(),
        })
        .await;
    let RibUpdate::RoutesReceived { mut announced, .. } = rx.try_recv().unwrap() else {
        panic!("missing MP announcement")
    };
    let route = announced.pop().unwrap();
    assert_eq!(route.next_hop, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let rewrite = "2001:db8::1".parse().unwrap();
    for (asn, rs, extended, mode) in [
        (65003, true, false, HopExport::Shared),
        (65001, false, false, HopExport::Shared),
        (65003, true, false, HopExport::PerClient),
        (65003, true, false, HopExport::AddPath),
        (65003, true, true, HopExport::Shared),
        (65003, false, false, HopExport::Shared),
    ] {
        advertised_hop_case(asn, rs, extended, mode, rewrite, route.clone()).await;
    }
}

#[tokio::test]
async fn advertised_ipv4_hop_follows_the_wire_profile() {
    for mode in [HopExport::Shared, HopExport::PerClient] {
        advertised_hop_case(
            65003,
            false,
            false,
            mode,
            "192.0.2.22".parse().unwrap(),
            make_route(100),
        )
        .await;
        for (remote_asn, rs) in [(65003, false), (65001, false), (65003, true)] {
            for extended in [false, true] {
                advertised_hop_case(
                    remote_asn,
                    rs,
                    extended,
                    mode,
                    "2001:db8::1".parse().unwrap(),
                    make_route(100),
                )
                .await;
            }
        }
    }
}

/// Only an injected route (`RouteOrigin::Local`) turns an unspecified next
/// hop into next-hop self. A learned route whose import policy set `0.0.0.0`
/// or `::` keeps that next hop toward iBGP and route-server-client sessions:
/// IPv4 sends it as stored, and IPv6 is refused rather than rewritten to the
/// local address.
#[tokio::test]
async fn learned_unspecified_next_hop_is_never_rewritten_to_self() {
    let local_v6: Ipv6Addr = "2001:db8::fe".parse().unwrap();
    for origin_type in [
        rustbgpd_rib::RouteOrigin::Ebgp,
        rustbgpd_rib::RouteOrigin::Ibgp,
    ] {
        let mut v4 = make_route(100);
        v4.origin_type = origin_type;
        v4.next_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        AttrSet::edit(&mut v4.attributes, |attrs| {
            for attr in attrs.iter_mut() {
                if let PathAttribute::NextHop(next_hop) = attr {
                    *next_hop = Ipv4Addr::UNSPECIFIED;
                }
            }
        });
        let mut v6 = make_v6_unicast_route(Ipv6Addr::UNSPECIFIED);
        v6.origin_type = origin_type;
        assert_ne!(v4.peer.addr(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_ne!(v6.peer.addr(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        for (remote_asn, route_server_client) in [(65001, false), (65002, true)] {
            let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
            session.config.route_server_client = route_server_client;
            session.config.local_ipv6_nexthop = Some(local_v6);
            session.negotiated = Some(Arc::new(negotiated_session(remote_asn, false)));
            let case = format!(
                "{origin_type:?} route, remote AS {remote_asn}, \
                 route server client {route_server_client}"
            );
            let profile = session.publish_export_profile();
            assert_ne!(profile.local_ipv4(), Some(Ipv4Addr::UNSPECIFIED), "{case}");

            let export::PreparedUnicastCandidate::Ipv4Body { attrs, .. } =
                profile.prepare_unicast_candidate(&v4, None).unwrap()
            else {
                panic!("{case}: IPv4 without Extended Next Hop must use body NLRI");
            };
            let next_hops: Vec<_> = attrs
                .iter()
                .filter_map(|attr| match attr {
                    PathAttribute::NextHop(next_hop) => Some(*next_hop),
                    _ => None,
                })
                .collect();
            assert_eq!(next_hops, vec![Ipv4Addr::UNSPECIFIED], "{case}");

            assert!(
                matches!(
                    profile.prepare_unicast_candidate(&v6, None),
                    Err(export::ExportProbeError::RouteWithoutIpv6NextHop)
                ),
                "{case}: a learned `::` is refused, never rewritten to {local_v6}"
            );
        }
    }
}

/// The run loop sends an envelope in slices: at most 2,048 routes, and one
/// route per free writer slot when the writer is nearly full. Dropped IPv6
/// next hops accumulate across the slices and are reported once, when the
/// announce phase completes.
#[tokio::test]
async fn dropped_ipv6_next_hop_warns_once_across_outbound_slices() {
    use rustbgpd_policy::NextHopAction;

    let v6_override = Some(NextHopAction::Specific(IpAddr::V6(
        "2001:db8::1".parse().unwrap(),
    )));
    let base = make_route(100);
    let routes: Vec<Route> = (0..2_100u32)
        .map(|index| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | index), 32)),
            ..base.clone()
        })
        .collect();
    for writer_slots in [1, 8_192] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
        session.negotiated = Some(Arc::new(negotiated_session(65001, false)));
        let (bulk, mut wire) = mpsc::channel(writer_slots);
        session.writer_bulk_tx = Some(bulk);
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(session.publish_export_profile());
        update.announce = routes.clone().into();
        update.next_hop_override = vec![v6_override.clone(); routes.len()].into();

        export::IPV6_NEXT_HOP_FALLBACKS.with(|count| count.set(0));
        session.handle_outbound_route_update(update).await;
        let mut advances = 1;
        while session.pending_outbound.is_some() {
            while wire.try_recv().is_ok() {}
            session.advance_pending_outbound();
            advances += 1;
        }
        assert!(
            advances > 1,
            "{writer_slots} writer slots: the envelope must span several slices"
        );
        assert_eq!(
            export::IPV6_NEXT_HOP_FALLBACKS.with(std::cell::Cell::get),
            1,
            "{writer_slots} writer slots: one warning for the envelope, not per slice"
        );
    }
}

#[tokio::test]
async fn address_membership_reads_the_resolved_mp_next_hop_not_the_companion() {
    use rustbgpd_policy::{NamedPolicy, rpol::RpolFile, sets::SetStore};
    let file = RpolFile::parse("prefix-set local { fe80::/10 le 128 }
        prefix-set global { 2001:db8::/32 le 128 }
        policy ingress {
            term g { if route.next-hop == 2001:db8::2 && route.next-hop in global && !(route.next-hop in local) { accept } }
            term l { if route.next-hop == fe80::2 && route.next-hop in local { accept } }
            term other { reject }
        }").unwrap();
    let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol(
        "ingress".into(),
        Arc::new(
            file.compile_policy("ingress", &[], &mut SetStore::new())
                .unwrap(),
        ),
    )]);
    let global = "2001:db8::2".parse().unwrap();
    let local = "fe80::2".parse().unwrap();
    for (primary, expected) in [(global, global), (Ipv6Addr::UNSPECIFIED, local)] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        configure_scoped_link_local_peer(&mut session);
        let mut neg = negotiated_session(65002, true);
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(neg));
        session.install_import_policy(Some(chain.clone()));
        session
            .process_update(raw_unicast_mp_reach_update(Afi::Ipv6, &[primary, local], 0))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected routes")
        };
        assert_eq!(announced[0].next_hop, IpAddr::V6(expected));
    }
}

/// BIRD's default next hop on a link-local session is the 32-octet
/// `[::, fe80::x]` form, and BIRD never negotiates capability 77. A scoped
/// session imports it with the link-local next hop on its interface, and
/// `::` never reaches selection or export.
#[tokio::test]
async fn scoped_session_without_capability_77_accepts_unspecified_global_link_local_pair() {
    let unspecified = Ipv6Addr::UNSPECIFIED;
    let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        configure_scoped_link_local_peer(&mut session);
        let mut neg = negotiated_session(65002, true);
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        assert!(!neg.link_local_next_hop);
        session.negotiated = Some(Arc::new(neg));
        session
            .process_update(raw_unicast_mp_reach_update(
                afi,
                &[unspecified, link_local],
                0,
            ))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected routes");
        };
        assert_eq!(announced.len(), 1, "{afi:?}");
        let route = &announced[0];
        assert_eq!(route.prefix, unicast_prefix(afi));
        assert_eq!(route.next_hop, IpAddr::V6(link_local));
        assert_eq!(route.link_local_next_hop, None);
        let scope = route.next_hop_scope.as_ref().expect("interface scope");
        assert_eq!((scope.interface.as_ref(), scope.ifindex), ("eth1", 7));
        assert_single_malformed_disposition(&session, "none");

        // Export from the stored route: never `::`, never the link-local
        // off its link.
        for remote_asn in [65003, 65001] {
            let (mut global, _rx) = make_test_session_with_rib(65001, remote_asn);
            global.config.local_ipv6_nexthop = Some("2001:db8::ffff".parse().unwrap());
            let mut neg = negotiated_session(remote_asn, true);
            neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
            global.negotiated = Some(Arc::new(neg));
            let profile = export::SessionExportProfile::capture(&global);
            let result = profile.prepare_unicast_candidate(route, None);
            if remote_asn == 65001 {
                // iBGP keeps the next hop, which is usable only on its link.
                assert!(matches!(
                    result,
                    Err(ExportProbeError::LinkLocalNextHopScope)
                ));
            } else {
                // eBGP rewrites to the local global address, for IPv4
                // over Extended Next Hop too.
                let Ok(export::PreparedUnicastCandidate::Mp {
                    afi: exported_afi,
                    next_hop,
                    link_local_next_hop,
                    ..
                }) = result
                else {
                    panic!("expected an MP_REACH to the eBGP peer");
                };
                assert_eq!(exported_afi, afi);
                assert_eq!(next_hop, "2001:db8::ffff".parse::<IpAddr>().unwrap());
                assert_eq!(link_local_next_hop, None);
            }
        }
    }
}

/// The relaxation is only for a link-local second half on a scoped
/// session; every other unspecified or link-local-only form stays
/// treat-as-withdraw, and a malformed length is still rejected.
#[tokio::test]
async fn unspecified_or_link_local_only_next_hop_stays_invalid_outside_scoped_pair() {
    let unspecified = Ipv6Addr::UNSPECIFIED;
    let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
    let global: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let cases: [(Afi, bool, &[Ipv6Addr], usize, &str); 7] = [
        (
            Afi::Ipv6,
            false,
            &[unspecified, link_local],
            0,
            "treat_as_withdraw",
        ),
        (
            Afi::Ipv4,
            false,
            &[unspecified, link_local],
            0,
            "treat_as_withdraw",
        ),
        (Afi::Ipv6, true, &[unspecified], 0, "treat_as_withdraw"),
        (
            Afi::Ipv6,
            true,
            &[unspecified, global],
            0,
            "treat_as_withdraw",
        ),
        (Afi::Ipv6, true, &[link_local], 0, "treat_as_withdraw"),
        (
            Afi::Ipv6,
            true,
            &[unspecified, link_local],
            8,
            "session_reset",
        ),
        (
            Afi::Ipv6,
            true,
            &[unspecified, link_local, unspecified],
            0,
            "session_reset",
        ),
    ];
    for (afi, scoped, next_hop, pad, disposition) in cases {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        if scoped {
            configure_scoped_link_local_peer(&mut session);
        }
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let mut neg = negotiated_session(65002, true);
        neg.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        install_test_negotiated_session(&mut session, neg);
        rfc7606_drain(&mut rib_rx);
        session
            .process_update(raw_unicast_mp_reach_update(afi, next_hop, pad))
            .await;
        while let Ok(message) = rib_rx.try_recv() {
            if let RibUpdate::RoutesReceived { announced, .. } = message {
                assert!(
                    announced.is_empty(),
                    "{afi:?} scoped={scoped} {next_hop:?} pad={pad} must not install"
                );
            }
        }
        assert_single_malformed_disposition(&session, disposition);
    }
}

pub(super) async fn connected_ipv6_stream_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}

#[tokio::test]
async fn import_without_next_hop_self_skips_local_addr_lookup_and_keeps_original() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));

    let v4_nh = Ipv4Addr::new(192, 0, 2, 10);
    let v4_prefixes: Vec<Ipv4NlriEntry> = (0u8..8)
        .map(|octet| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32),
        })
        .collect();
    let v4_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(v4_nh),
    ];
    let v4_update = UpdateMessage::build(
        &v4_prefixes,
        &[],
        &v4_attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );

    let v6_nh: Ipv6Addr = "2001:db8::20".parse().unwrap();
    let v6_prefixes: Vec<NlriEntry> = (0u16..4)
        .map(|idx| NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0x0db8, 0x100 + idx, 0, 0, 0, 0, 0),
                48,
            )),
        })
        .collect();
    let v6_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            IpAddr::V6(v6_nh),
            v6_prefixes,
        ))),
    ];
    let v6_update = UpdateMessage::build(&[], &[], &v6_attrs, true, false, Ipv4UnicastMode::Body);

    reset_import_nexthop_local_addr_lookups();
    session.process_update(v4_update).await;
    session.process_update(v6_update).await;
    assert_eq!(
        import_nexthop_local_addr_lookups(),
        0,
        "routes without next-hop self must not call local_addr()"
    );

    let RibUpdate::RoutesReceived { announced: v4, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected IPv4 RoutesReceived");
    };
    assert_eq!(v4.len(), 8);
    assert!(v4.iter().all(|route| route.next_hop == IpAddr::V4(v4_nh)));

    let RibUpdate::RoutesReceived { announced: v6, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected IPv6 RoutesReceived");
    };
    assert_eq!(v6.len(), 4);
    assert!(v6.iter().all(|route| route.next_hop == IpAddr::V6(v6_nh)));
}

#[tokio::test]
async fn import_specific_next_hop_skips_local_addr_lookup() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let specific = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
    session.install_import_policy(Some(set_next_hop_import(
        rustbgpd_policy::NextHopAction::Specific(specific),
    )));

    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 10)),
    ];
    let nlri = [
        Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
        },
        Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
        },
    ];
    let update = UpdateMessage::build(&nlri, &[], &attrs, true, false, Ipv4UnicastMode::Body);

    reset_import_nexthop_local_addr_lookups();
    session.process_update(update).await;
    assert_eq!(
        import_nexthop_local_addr_lookups(),
        0,
        "NextHopAction::Specific must not call local_addr()"
    );
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert!(announced.iter().all(|route| route.next_hop == specific));
}

#[tokio::test]
async fn import_next_hop_self_resolves_once_per_update_for_ipv4_and_ipv6() {
    // IPv4 prefixes over IPv4 TCP transport: local socket address, looked up once per UPDATE.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    let expected_v4 = client.local_addr().unwrap().ip();
    session.test_install_stream(client);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.install_import_policy(Some(set_next_hop_import(
        rustbgpd_policy::NextHopAction::Self_,
    )));

    let v4_prefixes: Vec<Ipv4NlriEntry> = (0u8..6)
        .map(|octet| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32),
        })
        .collect();
    let v4_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 10)),
    ];
    let v4_update = UpdateMessage::build(
        &v4_prefixes,
        &[],
        &v4_attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );

    reset_import_nexthop_local_addr_lookups();
    session.process_update(v4_update).await;
    assert_eq!(
        import_nexthop_local_addr_lookups(),
        1,
        "a multi-prefix next-hop-self UPDATE must call local_addr() at most once"
    );
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected IPv4 RoutesReceived");
    };
    assert_eq!(announced.len(), 6);
    assert!(announced.iter().all(|route| route.next_hop == expected_v4));

    // IPv6 prefixes over IPv6 TCP transport: local IPv6 socket address, looked up once per UPDATE.
    let (mut v6_session, mut v6_rib_rx) = make_test_session_with_rib(65001, 65002);
    let (v6_client, _v6_server) = connected_ipv6_stream_pair().await;
    let expected_v6 = v6_client.local_addr().unwrap().ip();
    assert!(expected_v6.is_ipv6());
    v6_session.test_install_stream(v6_client);
    let mut v6_neg = negotiated_session(65002, false);
    v6_neg.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    v6_session.negotiated = Some(Arc::new(v6_neg));
    v6_session.install_import_policy(Some(set_next_hop_import(
        rustbgpd_policy::NextHopAction::Self_,
    )));

    let v6_prefixes: Vec<NlriEntry> = (0u16..5)
        .map(|idx| NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0x0db8, 0x200 + idx, 0, 0, 0, 0, 0),
                48,
            )),
        })
        .collect();
    let v6_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            "2001:db8::2".parse().unwrap(),
            v6_prefixes,
        ))),
    ];
    let v6_update = UpdateMessage::build(&[], &[], &v6_attrs, true, false, Ipv4UnicastMode::Body);

    reset_import_nexthop_local_addr_lookups();
    v6_session.process_update(v6_update).await;
    assert_eq!(
        import_nexthop_local_addr_lookups(),
        1,
        "a multi-prefix IPv6 next-hop-self UPDATE must call local_addr() at most once"
    );
    let RibUpdate::RoutesReceived { announced, .. } = v6_rib_rx.try_recv().unwrap() else {
        panic!("expected IPv6 RoutesReceived");
    };
    assert_eq!(announced.len(), 5);
    assert!(announced.iter().all(|route| route.next_hop == expected_v6));
}

#[tokio::test]
async fn import_next_hop_self_ipv6_over_ipv4_preserves_rfc2545_and_resolves_once() {
    let received_v6_nh: IpAddr = "2001:db8::2".parse().unwrap();
    let configured_v6_nh: Ipv6Addr = "2001:db8::99".parse().unwrap();
    let v6_prefixes: Vec<NlriEntry> = (0u16..5)
        .map(|idx| NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0x0db8, 0x200 + idx, 0, 0, 0, 0, 0),
                48,
            )),
        })
        .collect();
    let v6_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
            Afi::Ipv6,
            received_v6_nh,
            v6_prefixes,
        ))),
    ];

    for (local_ipv6_nexthop, expected_nh) in [
        (Some(configured_v6_nh), IpAddr::V6(configured_v6_nh)),
        (None, received_v6_nh),
    ] {
        let (mut mixed_session, mut mixed_rib_rx) = make_test_session_with_rib(65001, 65002);
        mixed_session.config.local_ipv6_nexthop = local_ipv6_nexthop;
        let (v4_client, _v4_server) = connected_stream_pair().await;
        mixed_session.test_install_stream(v4_client);
        let mut mixed_neg = negotiated_session(65002, false);
        mixed_neg.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        mixed_session.negotiated = Some(Arc::new(mixed_neg));
        mixed_session.install_import_policy(Some(set_next_hop_import(
            rustbgpd_policy::NextHopAction::Self_,
        )));

        let mixed_update =
            UpdateMessage::build(&[], &[], &v6_attrs, true, false, Ipv4UnicastMode::Body);
        reset_import_nexthop_local_addr_lookups();
        mixed_session.process_update(mixed_update).await;
        assert_eq!(
            import_nexthop_local_addr_lookups(),
            1,
            "IPv6-over-IPv4 next-hop-self UPDATE must call local_addr() at most once"
        );
        let RibUpdate::RoutesReceived { announced, .. } = mixed_rib_rx.try_recv().unwrap() else {
            panic!("expected IPv6 RoutesReceived");
        };
        assert_eq!(announced.len(), 5);
        assert!(announced.iter().all(|route| route.next_hop == expected_nh));
    }
}

/// Import `next-hop self` on an IPv4 route over IPv6 transport takes the local
/// IPv6 address only with Extended Next Hop. Without it the route keeps its
/// received next hop and stays exportable to peers without RFC 8950.
#[tokio::test]
async fn import_next_hop_self_on_ipv6_transport_keeps_an_ipv4_next_hop() {
    let received = Ipv4Addr::new(192, 0, 2, 10);
    for extended_nexthop in [false, true] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_ipv6_stream_pair().await;
        let local = client.local_addr().unwrap().ip();
        session.test_install_stream(client);
        session.negotiated = Some(Arc::new(negotiated_session(65002, extended_nexthop)));
        session.install_import_policy(Some(set_next_hop_import(
            rustbgpd_policy::NextHopAction::Self_,
        )));
        let entry = Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        };
        let attrs = [
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(received),
        ];
        session
            .process_update(UpdateMessage::build(
                &[entry],
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::Body,
            ))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected RoutesReceived");
        };
        let own = extended_nexthop.then_some(local);
        assert_eq!(
            announced[0].next_hop,
            own.unwrap_or(IpAddr::V4(received)),
            "extended next hop {extended_nexthop}"
        );
        // Dry runs read the same rule.
        assert_eq!(session.pre_policy_next_hop_self().ipv4, own);

        let (mut passthrough, _rib_rx) = make_test_session_with_rib(65001, 65001);
        passthrough.negotiated = Some(Arc::new(negotiated_session(65001, false)));
        let exported = passthrough
            .publish_export_profile()
            .prepare_unicast_candidate(&announced[0], None);
        assert_eq!(exported.is_ok(), !extended_nexthop);
    }
}

/// The MP form of an IPv4 route follows the same rule, and Extended Next Hop
/// for another IPv4 family does not count.
#[tokio::test]
async fn import_next_hop_self_on_mp_encoded_ipv4_needs_extended_next_hop() {
    let received = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    for family in [None, Some(Safi::LabeledUnicast), Some(Safi::Unicast)] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_ipv6_stream_pair().await;
        let local = client.local_addr().unwrap().ip();
        session.test_install_stream(client);
        let mut negotiated = negotiated_session(65002, false);
        if let Some(safi) = family {
            negotiated
                .extended_nexthop_families
                .insert((Afi::Ipv4, safi), Afi::Ipv6);
        }
        session.negotiated = Some(Arc::new(negotiated));
        session.install_import_policy(Some(set_next_hop_import(
            rustbgpd_policy::NextHopAction::Self_,
        )));
        let attrs = [
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                Afi::Ipv4,
                received,
                vec![NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                }],
            ))),
        ];
        session
            .process_update(UpdateMessage::build(
                &[],
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::Body,
            ))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected RoutesReceived");
        };
        let own = (family == Some(Safi::Unicast)).then_some(local);
        assert_eq!(announced[0].next_hop, own.unwrap_or(received), "{family:?}");
        assert_eq!(session.pre_policy_next_hop_self().ipv4, own, "{family:?}");
    }
}

/// Export `next-hop self` on a session without an IPv6 address of its own must
/// refuse an IPv6 route, as the IPv4 rule and injected self routes do, and not
/// send the received next hop as if the policy set none.
#[tokio::test]
async fn export_next_hop_self_without_local_ipv6_refuses_a_learned_ipv6_route() {
    let received = "2001:db8:ffff::2".parse().unwrap();
    let mut sent = Vec::new();
    for (remote_asn, route_server_client) in [(65001, false), (65002, true)] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, remote_asn);
        session.config.route_server_client = route_server_client;
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut negotiated = negotiated_session(remote_asn, false);
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(negotiated));
        let profile = session.publish_export_profile();
        sent.push(prepared_next_hop(profile.prepare_unicast_candidate(
            &make_v6_unicast_route(received),
            Some(&rustbgpd_policy::NextHopAction::Self_),
        )));
    }
    assert_eq!(
        sent,
        [
            Err(ExportProbeError::MissingIpv6NextHop),
            Err(ExportProbeError::MissingIpv6NextHop)
        ]
    );
}

/// Export `next-hop self` on an IPv6 route uses the local IPv6 address on every
/// eBGP session, route-server clients included, and clears any link-local
/// companion from the learned route.
#[tokio::test]
async fn route_server_client_ipv6_next_hop_self_uses_local_address() {
    let local: Ipv6Addr = "2001:db8::1".parse().unwrap();
    for route_server_client in [false, true] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.route_server_client = route_server_client;
        session.config.local_ipv6_nexthop = Some(local);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        session.negotiated = Some(Arc::new(negotiated));
        let mut route = make_v6_unicast_route("2001:db8::2".parse().unwrap());
        route.link_local_next_hop = Some("fe80::2".parse().unwrap());
        let export::PreparedUnicastCandidate::Mp {
            next_hop,
            link_local_next_hop,
            ..
        } = session
            .publish_export_profile()
            .prepare_unicast_candidate(&route, Some(&rustbgpd_policy::NextHopAction::Self_))
            .unwrap()
        else {
            panic!("IPv6 route must prepare as MP_REACH");
        };
        assert_eq!(
            next_hop,
            IpAddr::V6(local),
            "route_server_client={route_server_client}"
        );
        assert_eq!(
            link_local_next_hop, None,
            "route_server_client={route_server_client}"
        );
    }
}
