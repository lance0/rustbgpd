use super::*;

const RELEASED_PARTIAL_MED: [u8; 7] = [0xa0, 0x04, 0x04, 0x00, 0x00, 0x00, 0x64];
const RELEASED_PARTIAL_ORIGINATOR_ID: [u8; 7] = [0xa0, 0x09, 0x04, 0xc0, 0x00, 0x02, 0x09];
const RELEASED_PARTIAL_CLUSTER_LIST: [u8; 7] = [0xa0, 0x0a, 0x04, 0xc0, 0x00, 0x02, 0x0a];
const EMPTY_CLUSTER_LIST: [u8; 3] = [0x80, 0x0a, 0x00];
const RELEASED_PARTIAL_MP_REACH: [u8; 16] = [
    0xa0, 0x0e, 0x0d, 0x00, 0x01, 0x01, 0x04, 0x0a, 0x69, 0x00, 0x0a, 0x00, 0x18, 0xc6, 0x33, 0x64,
];
const RELEASED_PARTIAL_MP_UNREACH: [u8; 10] =
    [0xa0, 0x0f, 0x07, 0x00, 0x01, 0x01, 0x18, 0xc6, 0x33, 0x64];

// RFC 7606 §5.1 restricts senders, but receivers must accept legacy
// combinations, including both MP attributes after the ordinary attributes.
#[tokio::test]
async fn rfc7606_receives_all_four_nlri_fields_with_mp_attributes_last() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_dual_stack_session(&mut session, false);
    let mut extra = vec![0x80, 15, 10, 0, 2, 1, 48, 0x20, 1, 0x0d, 0xb8, 0, 2];
    extra.extend(rfc7606_mp_reach(&[48, 0x20, 1, 0x0d, 0xb8, 0, 1]));
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut update = rfc7606_update(rfc7606_attr_bytes(&extra), &[v4]);
    update.withdrawn_routes = Bytes::from_static(&[24, 192, 0, 2]);
    session.process_update(update).await;

    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected both families at the RIB boundary");
    };
    assert_eq!(announced.len(), 2);
    for (prefix, hop) in [
        (Prefix::V4(v4), "10.0.0.2"),
        (
            Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48)),
            "2001:db8::1",
        ),
    ] {
        let route = announced.iter().find(|r| r.prefix == prefix).unwrap();
        assert_eq!(route.next_hop, hop.parse::<IpAddr>().unwrap());
    }
    assert_eq!(withdrawn.len(), 2);
    let old_v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    let old_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 48));
    assert!(withdrawn.contains(&(old_v4, 0)));
    assert!(withdrawn.contains(&(old_v6, 0)));
}

#[tokio::test]
async fn smet_invalid_flags_withdraw_all_update_siblings_and_recover() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);
    let good = make_smet_route(0xf2).route;
    let sibling = EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
        rd: "65000:100".parse().unwrap(),
        ethernet_tag: rustbgpd_wire::EthernetTagId(100),
        originator_ip: "192.0.2.10".parse().unwrap(),
    });
    let mut unrelated = good.clone();
    let EvpnRoute::Smet(route) = &mut unrelated else {
        unreachable!()
    };
    route.originator_ip = "192.0.2.11".parse().unwrap();
    session
        .process_update(smet_update(vec![
            good.clone(),
            sibling.clone(),
            unrelated.clone(),
        ]))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("initial announcements")
    };
    assert_eq!(evpn_announced.len(), 3);
    let mut accepted: HashMap<_, _> = evpn_announced
        .into_iter()
        .map(|route| (route.key(), route))
        .collect();

    // IPv6 (S,G) accepts only low-nibble 2/A. The valid IMET sibling
    // shares the UPDATE and must also withdraw its previously accepted key.
    session
        .process_update(smet_update(vec![
            make_smet_route(0xf1).route,
            sibling.clone(),
        ]))
        .await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("UPDATE-wide withdrawal")
    };
    assert_eq!(evpn_announced.len(), 0);
    assert_eq!(evpn_withdrawn.len(), 2);
    assert!(evpn_withdrawn.contains(&good.key()));
    assert!(evpn_withdrawn.contains(&sibling.key()));
    for key in evpn_withdrawn {
        accepted.remove(&key);
    }
    assert_eq!(accepted.len(), 1);
    assert!(accepted.contains_key(&unrelated.key()));
    assert_eq!(session.known_evpn.len(), 1);
    assert!(session.known_evpn.contains(&unrelated.key()));
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");

    session
        .process_update(smet_update(vec![good.clone(), sibling]))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("later valid update")
    };
    assert_eq!(evpn_announced.len(), 2);
    assert_eq!(session.known_evpn.len(), 3);
    assert_eq!(session.fsm.state(), SessionState::Established);

    let withdrawal = session
        .publish_export_profile()
        .probe_withdrawal(ExportWithdrawal::Evpn(&good.key()))
        .unwrap()
        .message;
    let parsed = withdrawal.parse_revised(true, false, false, &[]).unwrap();
    assert_eq!(parsed.malformed.len(), 0);
    session.process_update(withdrawal).await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("canonical zero-flag withdrawal")
    };
    assert_eq!(evpn_announced.len(), 0);
    assert_eq!(evpn_withdrawn, vec![good.key()]);
    assert!(!session.known_evpn.contains(&good.key()));
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 8214 §4: a single-homed VPWS per-EVI Ethernet A-D route carries
/// ESI 0 and is accepted. A zero-ESI Type 4 (RFC 7432 §8.1.1) withdraws its
/// whole UPDATE per RFC 7606. Neither resets the session, and the Type 1 is
/// later withdrawn through `MP_UNREACH_NLRI`.
#[tokio::test]
async fn zero_esi_evpn_routes_never_reset_the_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);
    let rd: rustbgpd_wire::RouteDistinguisher = "65000:100".parse().unwrap();
    let vpws = EvpnRoute::EadPerEvi(rustbgpd_wire::EvpnEadPerEvi {
        rd,
        esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
        ethernet_tag: rustbgpd_wire::EthernetTagId(100),
        label: rustbgpd_wire::MplsLabel::new(100),
    });
    let es = EvpnRoute::Es(rustbgpd_wire::EvpnEs {
        rd,
        esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
        originator_ip: "192.0.2.10".parse().unwrap(),
    });

    session
        .process_update(smet_update(vec![vpws.clone()]))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("zero-ESI per-EVI A-D announcement")
    };
    assert_eq!(evpn_announced.len(), 1);
    assert_eq!(evpn_announced[0].route, vpws);
    assert!(session.known_evpn.contains(&vpws.key()));
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "none");

    session
        .process_update(smet_update(vec![es.clone(), vpws.clone()]))
        .await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("UPDATE-wide withdrawal")
    };
    // The zero-ESI Type 4 was never accepted, so only its sibling withdraws.
    assert!(evpn_announced.is_empty());
    assert_eq!(evpn_withdrawn, vec![vpws.key()]);
    assert!(session.known_evpn.is_empty());
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");

    session
        .process_update(smet_update(vec![vpws.clone()]))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("re-announcement")
    };
    assert_eq!(evpn_announced.len(), 1);
    let withdrawal = session
        .publish_export_profile()
        .probe_withdrawal(ExportWithdrawal::Evpn(&vpws.key()))
        .unwrap()
        .message;
    session.process_update(withdrawal).await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("zero-ESI per-EVI A-D withdrawal")
    };
    assert!(evpn_announced.is_empty());
    assert_eq!(evpn_withdrawn, vec![vpws.key()]);
    assert!(session.known_evpn.is_empty());
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// `update` with the Type 2 NLRI for `route`'s MAC rewritten to MAC Address
/// Length 0; every other byte is unchanged.
fn with_zero_mac_length(update: UpdateMessage, route: &EvpnRoute) -> UpdateMessage {
    let EvpnRoute::MacIp(route) = route else {
        panic!("Type 2 route")
    };
    let mut needle = vec![48];
    needle.extend(route.mac.0);
    let mut attrs = update.path_attributes.to_vec();
    let at = attrs
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("Type 2 NLRI present");
    attrs[at] = 0;
    UpdateMessage {
        path_attributes: Bytes::from(attrs),
        ..update
    }
}

fn evpn_test_macip(mac: [u8; 6]) -> EvpnRoute {
    EvpnRoute::MacIp(rustbgpd_wire::EvpnMacIp {
        rd: "65000:100".parse().unwrap(),
        esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
        ethernet_tag: rustbgpd_wire::EthernetTagId(100),
        mac: rustbgpd_wire::MacAddress::new(mac),
        ip: None,
        label1: rustbgpd_wire::MplsLabel::new(100),
        label2: None,
    })
}

/// RFC 9135 §9.1.1: a Type 2 with MAC Address Length 0 is treat-as-withdraw.
/// RFC 7432 §7.2 keys the route by MAC Address Length too, so it must never
/// remove the peer's 48-bit route for the same MAC, whether it arrives in
/// `MP_REACH_NLRI` (only its UPDATE siblings withdraw) or `MP_UNREACH_NLRI`
/// (nothing withdraws, and it is not an End-of-RIB). The session stays up
/// and the 48-bit route is still withdrawable afterwards.
#[tokio::test]
async fn zero_length_mac_type2_keeps_48_bit_route_and_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);
    let mac = evpn_test_macip([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let sibling = evpn_test_macip([0x00, 0x11, 0x22, 0x33, 0x44, 0x66]);

    session
        .process_update(smet_update(vec![mac.clone(), sibling.clone()]))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("48-bit announcements")
    };
    assert_eq!(evpn_announced.len(), 2);

    let zero_announce = with_zero_mac_length(smet_update(vec![mac.clone(), sibling.clone()]), &mac);
    session.process_update(zero_announce).await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("UPDATE-wide withdrawal")
    };
    assert!(evpn_announced.is_empty());
    assert_eq!(evpn_withdrawn, vec![sibling.key()]);
    assert_eq!(session.known_evpn.len(), 1);
    assert!(session.known_evpn.contains(&mac.key()));
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");

    let withdrawal = session
        .publish_export_profile()
        .probe_withdrawal(ExportWithdrawal::Evpn(&mac.key()))
        .unwrap()
        .message;
    session
        .process_update(with_zero_mac_length(withdrawal.clone(), &mac))
        .await;
    // The withdrawal removes nothing, and its MP_UNREACH encoded an NLRI,
    // so it is not an End-of-RIB either.
    assert!(
        !session
            .received_eor_families
            .contains(&(Afi::L2Vpn, Safi::Evpn))
    );
    assert!(rib_rx.try_recv().is_err());
    assert!(session.known_evpn.contains(&mac.key()));
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");

    session.process_update(withdrawal).await;
    let RibUpdate::RoutesReceived { evpn_withdrawn, .. } = rib_rx.try_recv().unwrap() else {
        panic!("48-bit withdrawal")
    };
    assert_eq!(evpn_withdrawn, vec![mac.key()]);
    assert!(session.known_evpn.is_empty());
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// An `MP_REACH_NLRI` whose only NLRI is a zero-length-MAC Type 2 carries
/// NLRI on the wire, so the RFC 9135 §9.1.1 treat-as-withdraw stands: the
/// RFC 7606 §5.2 missing-NLRI escalation must not reset the session even
/// though the decoder dropped the route. Nothing is announced or withdrawn.
#[tokio::test]
async fn lone_zero_length_mac_type2_is_treat_as_withdraw_not_reset() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);
    let mac = evpn_test_macip([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

    session
        .process_update(with_zero_mac_length(smet_update(vec![mac.clone()]), &mac))
        .await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
    assert!(rib_rx.try_recv().is_err(), "nothing announced or withdrawn");
    assert!(session.known_evpn.is_empty());
}

/// RFC 7606 §5.4: an `MP_REACH_NLRI` whose only NLRI is an unsupported EVPN
/// route type still encoded NLRI, so a treat-as-withdraw error elsewhere in
/// the UPDATE (here an invalid ORIGIN) stays treat-as-withdraw rather than
/// escalating to a §5.2 session reset.
#[tokio::test]
async fn unsupported_only_evpn_mp_reach_keeps_treat_as_withdraw() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);

    let mut attributes = vec![0x40, 1, 1, 5]; // invalid ORIGIN
    attributes.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]);
    attributes.extend([
        0x80, 14, 13, 0, 25, 70, 4, 10, 0, 0, 2, 0, 99, 2, 0xaa, 0xbb,
    ]);
    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attributes),
            nlri: Bytes::new(),
        })
        .await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
    assert!(rib_rx.try_recv().is_err(), "nothing announced or withdrawn");
    assert_discard_count(&session, EVPN_DISCARDS);
}

const EVPN_DISCARDS: &[&str] = &[
    "bgp_evpn_nlri_discarded_total",
    "bgp_evpn_nlri_discarded_by_type_total",
];

fn assert_discard_count(session: &PeerSession, counters: &[&str]) {
    for name in counters {
        let rows = counter_samples(&session.metrics, name);
        assert_eq!(rows.len(), 1, "{name}");
        assert!((rows[0].1 - 1.0).abs() < f64::EPSILON, "{name}: {rows:?}");
    }
}

#[tokio::test]
async fn nlri_discard_counters_exclude_evpn_reset() {
    check_discard_before_reset(
        (Afi::L2Vpn, Safi::Evpn),
        &[0x80, 15, 5, 0, 25, 70, 99, 0],
        EVPN_DISCARDS,
    )
    .await;
}

#[tokio::test]
async fn nlri_discard_counters_exclude_bgpls_reset() {
    check_discard_before_reset(
        (Afi::BgpLs, Safi::BgpLs),
        // Node NLRI with descriptor TLVs out of order (515 before 256).
        &[
            0x80, 15, 26, 0x40, 4, 71, 0, 1, 0, 19, 3, 0, 0, 0, 0, 0, 0, 0, 7, 2, 3, 0, 1, 1, 1, 0,
            0, 1, 1,
        ],
        &["bgp_bgpls_nlri_discarded_total"],
    )
    .await;
}

async fn check_discard_before_reset(family: (Afi, Safi), withdrawal: &[u8], counters: &[&str]) {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated.negotiated_families.push(family);
    session.negotiated = Some(Arc::new(negotiated));

    session
        .process_update(rfc7606_update(withdrawal.to_vec(), &[]))
        .await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_discard_count(&session, counters);

    // Invalid ORIGIN without reachable NLRI escalates to reset (§5.2).
    let mut mixed = vec![0x40, 1, 1, 5];
    mixed.extend_from_slice(withdrawal);
    session.process_update(rfc7606_update(mixed, &[])).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_single_malformed_disposition(&session, "session_reset");
    assert_discard_count(&session, counters);
}

/// RFC 9136 §3.2: a Type 5 with both a non-zero ESI and a non-zero GW IP
/// "SHOULD be treat as withdraw". The UPDATE withdraws the previously
/// accepted route for the same prefix and its sibling; the session stays up.
#[tokio::test]
async fn type5_esi_and_gateway_is_treat_as_withdraw() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);
    let gateway_only = rustbgpd_wire::EvpnIpPrefixRoute {
        rd: "65000:100".parse().unwrap(),
        esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
        ethernet_tag: rustbgpd_wire::EthernetTagId(0),
        prefix: rustbgpd_wire::EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            Ipv4Addr::new(10, 0, 0, 0),
            24,
        )),
        gateway: "192.0.2.1".parse().unwrap(),
        label: rustbgpd_wire::MplsLabel::new(100),
    };
    let both = EvpnRoute::IpPrefix(rustbgpd_wire::EvpnIpPrefixRoute {
        esi: rustbgpd_wire::EthernetSegmentIdentifier([1, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ..gateway_only
    });
    let gateway_only = EvpnRoute::IpPrefix(gateway_only);
    let sibling = evpn_test_macip([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

    session
        .process_update(smet_update(vec![gateway_only.clone(), sibling.clone()]))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("valid announcements")
    };
    assert_eq!(evpn_announced.len(), 2);

    session
        .process_update(smet_update(vec![both.clone(), sibling.clone()]))
        .await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        mut evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("UPDATE-wide withdrawal")
    };
    assert!(evpn_announced.is_empty());
    evpn_withdrawn.sort();
    let mut expected = vec![both.key(), sibling.key()];
    expected.sort();
    assert_eq!(evpn_withdrawn, expected);
    assert!(session.known_evpn.is_empty());
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// RFC 9136 §3.2: a Type 5 whose ESI, GW IP, Router's MAC Extended Community
/// and label are all zero "SHOULD be treat as withdraw". The same route with
/// a Router's MAC, or with a non-zero label, is accepted. Without either,
/// the UPDATE withdraws the previously accepted route for the same prefix
/// and its sibling; the session stays up.
#[tokio::test]
async fn type5_all_zero_overlay_and_label_is_treat_as_withdraw() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);
    let all_zero = rustbgpd_wire::EvpnIpPrefixRoute {
        rd: "65000:100".parse().unwrap(),
        esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
        ethernet_tag: rustbgpd_wire::EthernetTagId(0),
        prefix: rustbgpd_wire::EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            Ipv4Addr::new(10, 0, 0, 0),
            24,
        )),
        gateway: "0.0.0.0".parse().unwrap(),
        label: rustbgpd_wire::MplsLabel::new(0),
    };
    let labelled = EvpnRoute::IpPrefix(rustbgpd_wire::EvpnIpPrefixRoute {
        prefix: rustbgpd_wire::EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            Ipv4Addr::new(10, 0, 1, 0),
            24,
        )),
        label: rustbgpd_wire::MplsLabel::new(100),
        ..all_zero
    });
    let all_zero = EvpnRoute::IpPrefix(all_zero);
    let sibling = evpn_test_macip([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    // EXTENDED_COMMUNITIES carrying the Router's MAC 02:00:00:00:00:01.
    let router_mac = |update: UpdateMessage| {
        let mut attrs = update.path_attributes.to_vec();
        attrs.extend([0xc0, 16, 8, 0x06, 0x03, 0x02, 0, 0, 0, 0, 1]);
        UpdateMessage {
            path_attributes: Bytes::from(attrs),
            ..update
        }
    };

    session
        .process_update(router_mac(smet_update(vec![
            all_zero.clone(),
            sibling.clone(),
        ])))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("Router's MAC announcement")
    };
    assert_eq!(evpn_announced.len(), 2);
    session
        .process_update(smet_update(vec![labelled.clone()]))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("labelled announcement")
    };
    assert_eq!(evpn_announced.len(), 1);
    assert_eq!(update_malformed_count(&session, "treat_as_withdraw"), 0);

    session
        .process_update(smet_update(vec![all_zero.clone(), sibling.clone()]))
        .await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        mut evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("UPDATE-wide withdrawal")
    };
    assert!(evpn_announced.is_empty());
    evpn_withdrawn.sort();
    let mut expected = vec![all_zero.key(), sibling.key()];
    expected.sort();
    assert_eq!(evpn_withdrawn, expected);
    assert_eq!(session.known_evpn.len(), 1);
    assert!(session.known_evpn.contains(&labelled.key()));
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// RFC 9136 Table 1 note: a Router's MAC that is not a valid MAC, such as
/// broadcast or multicast, "MUST be treat as withdraw", whatever the Type 5's
/// ESI, GW IP or label. A unicast Router's MAC, globally or locally
/// administered, is accepted, and the note does not reach a Type 2. The
/// invalid UPDATE withdraws the previously accepted Type 5 and its sibling;
/// the session stays up.
#[tokio::test]
async fn type5_invalid_router_mac_is_treat_as_withdraw() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);
    let type5 = EvpnRoute::IpPrefix(rustbgpd_wire::EvpnIpPrefixRoute {
        rd: "65000:100".parse().unwrap(),
        esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
        ethernet_tag: rustbgpd_wire::EthernetTagId(0),
        prefix: rustbgpd_wire::EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            Ipv4Addr::new(10, 0, 0, 0),
            24,
        )),
        gateway: "0.0.0.0".parse().unwrap(),
        label: rustbgpd_wire::MplsLabel::new(100),
    });
    let sibling = evpn_test_macip([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    // EXTENDED_COMMUNITIES carrying the given Router's MAC.
    let router_mac = |update: UpdateMessage, mac: [u8; 6]| {
        let mut attrs = update.path_attributes.to_vec();
        attrs.extend([0xc0, 16, 8, 0x06, 0x03]);
        attrs.extend(mac);
        UpdateMessage {
            path_attributes: Bytes::from(attrs),
            ..update
        }
    };

    for mac in [[0x02, 0, 0, 0, 0, 1], [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]] {
        let update = smet_update(vec![type5.clone(), sibling.clone()]);
        session.process_update(router_mac(update, mac)).await;
        let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("unicast Router's MAC announcement")
        };
        assert_eq!(evpn_announced.len(), 2);
    }
    let update = smet_update(vec![sibling.clone()]);
    session.process_update(router_mac(update, [0xff; 6])).await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("Type 2 announcement")
    };
    assert_eq!(evpn_announced.len(), 1);
    assert_eq!(update_malformed_count(&session, "treat_as_withdraw"), 0);

    let update = smet_update(vec![type5.clone(), sibling.clone()]);
    session
        .process_update(router_mac(update, [0x01, 0x00, 0x5e, 0, 0, 1]))
        .await;
    let RibUpdate::RoutesReceived {
        evpn_announced,
        mut evpn_withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("UPDATE-wide withdrawal")
    };
    assert!(evpn_announced.is_empty());
    evpn_withdrawn.sort();
    let mut expected = vec![type5.key(), sibling.key()];
    expected.sort();
    assert_eq!(evpn_withdrawn, expected);
    assert!(session.known_evpn.is_empty());
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn smet_noncanonical_payload_resets_session_in_both_directions() {
    for withdrawn in [false, true] {
        for change in [-1_i8, 1, 0] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let (client, _server) = connected_stream_pair().await;
            session.test_install_stream(client);
            establish_test_session(&mut session, 65002).await;
            let mut negotiated = session.negotiated.as_deref().unwrap().clone();
            negotiated
                .negotiated_families
                .push((Afi::L2Vpn, Safi::Evpn));
            session.negotiated = Some(Arc::new(negotiated));
            rfc7606_drain(&mut rib_rx);
            let mut nlri = Vec::new();
            rustbgpd_wire::encode_evpn_nlri(&[make_smet_route(2).route], &mut nlri).unwrap();
            match change {
                -1 => {
                    nlri.pop();
                    nlri[1] -= 1;
                }
                1 => {
                    nlri.push(0);
                    nlri[1] += 1;
                }
                _ => {
                    // A complete but mixed-family S,G key is not extractable.
                    // Replace the 128-bit source with a canonical 32-bit source.
                    nlri[14] = 32;
                    nlri.drain(19..31);
                    nlri[1] -= 12;
                }
            }
            let mut value = if withdrawn {
                vec![0, 25, 70]
            } else {
                vec![0, 25, 70, 4, 192, 0, 2, 7, 0]
            };
            value.extend(nlri);
            let mut attrs = rfc7606_attr_bytes(&[]);
            attrs.extend([
                0x80,
                if withdrawn { 15 } else { 14 },
                u8::try_from(value.len()).unwrap(),
            ]);
            attrs.extend(value);
            session.process_update(rfc7606_update(attrs, &[])).await;
            assert_ne!(session.fsm.state(), SessionState::Established);
            assert_single_malformed_disposition(&session, "session_reset");
        }
    }
}

/// RFC 7606 §7.10: an empty `CLUSTER_LIST` on iBGP withdraws the previously
/// accepted route while leaving the session Established.
#[tokio::test]
async fn empty_cluster_list_from_internal_neighbor_withdraws_without_reset() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65001).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial route");
    };
    assert_eq!(announced.len(), 1);

    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&EMPTY_CLUSTER_LIST),
            &[prefix],
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("empty CLUSTER_LIST must reach the RIB")
    else {
        panic!("expected treat-as-withdraw RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn rfc_rule_confed_sequence_and_short_originator_withdraw_replacements() {
    let mut confed = rfc7606_attr_bytes(&[]);
    confed[7] = 3; // AS_CONFED_SEQUENCE, count one, four-octet ASN 65002
    let short_originator = rfc7606_attr_bytes(&[0x80, 9, 3, 192, 0, 2]);
    for (remote_as, replacement) in [(65002, confed), (65001, short_originator)] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, remote_as);
        let (socket, _peer) = connected_stream_pair().await;
        session.test_install_stream(socket);
        establish_test_session(&mut session, remote_as).await;
        rfc7606_drain(&mut rib_rx);
        let prefix = v4_prefix(1);
        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected initial route");
        };
        assert_eq!(announced[0].prefix, Prefix::V4(prefix));

        session
            .process_update(rfc7606_update(replacement, &[prefix]))
            .await;
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("expected replacement withdrawal");
        };
        assert!(announced.is_empty());
        assert_eq!(withdrawn, [(Prefix::V4(prefix), 0)]);
        assert_eq!(session.known_prefix_count(), 0);
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert_single_malformed_disposition(&session, "treat_as_withdraw");
    }
}

#[tokio::test]
async fn rfc4271_reannouncement_wins_over_a_withdrawal_in_the_same_update() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let replaced = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let removed = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let original = rfc7606_update(rfc7606_attr_bytes(&[]), &[replaced, removed]);
    let mut replacement =
        rfc7606_update(rfc7606_attr_bytes(&[0x80, 4, 4, 0, 0, 0, 10]), &[replaced]);
    replacement.withdrawn_routes = original.nlri.clone();
    session.process_update(original).await;
    assert!(
        matches!(rib_rx.try_recv(), Ok(RibUpdate::RoutesReceived { announced, .. })
        if announced.len() == 2)
    );
    session.process_update(replacement).await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected a replacement and a withdrawal")
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(replaced));
    assert_eq!(withdrawn, [(Prefix::V4(removed), 0)]);
}

#[tokio::test]
async fn rfc7606_short_next_hop_withdraws_the_previous_route() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut attrs = rfc7606_attr_bytes(&[]);
    session
        .process_update(rfc7606_update(attrs.clone(), &[prefix]))
        .await;
    assert!(
        matches!(rib_rx.try_recv(), Ok(RibUpdate::RoutesReceived { announced, .. })
        if announced[0].prefix == Prefix::V4(prefix))
    );

    attrs[15] = 3;
    attrs.pop();
    session
        .process_update(rfc7606_update(attrs, &[prefix]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected a withdrawal")
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, [(Prefix::V4(prefix), 0)]);
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 7606 §7.4 + §2: a malformed MED treats the UPDATE as though its
/// routes had been withdrawn — previously accepted routes for the same
/// NLRI are removed — and the session stays Established. Load-bearing metric
/// proof: removing the dedicated treat-as-withdraw sync leaves usage at `2`
/// after the production accounting removed both routes.
#[tokio::test]
async fn rfc7606_treat_as_withdraw_removes_routes_and_keeps_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix_a = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let prefix_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    // Announce both prefixes cleanly.
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[]),
            &[prefix_a, prefix_b],
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial accepted routes");
    };
    assert_eq!(announced.len(), 2);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(2.0));
    // Re-announce with a malformed MED appended (length 3, must be 4).
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0x80, 4, 3, 0, 0, 1]),
            &[prefix_a, prefix_b],
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected treat-as-withdraw RoutesReceived");
    };
    assert!(
        announced.is_empty(),
        "a malformed MED must not admit any announcement"
    );
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn.contains(&(Prefix::V4(prefix_a), 0)));
    assert!(withdrawn.contains(&(Prefix::V4(prefix_b), 0)));
    assert_eq!(session.known_prefix_count(), 0);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(0.0));
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "treat-as-withdraw must keep the session Established"
    );
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// RFC 4271 §4.3 requires Partial clear on optional non-transitive MED. The
/// released-receiver byte string therefore takes the existing RFC 7606 §7.4
/// treat-as-withdraw path: the replacement is withdrawn, the session remains
/// Established, and the existing disposition metric records exactly one row.
#[tokio::test]
async fn partial_optional_nontransitive_med_withdraws_and_keeps_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial accepted route");
    };
    assert_eq!(announced.len(), 1);

    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&RELEASED_PARTIAL_MED),
            &[prefix],
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("Partial MED must reach the RIB as a withdrawal")
    else {
        panic!("expected treat-as-withdraw RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// RFC 7606 §§7.9-7.10 make malformed route-reflector attributes
/// neighbor-specific. These exact released-receiver bytes are discarded on
/// eBGP so their routes survive, but treat the same replacement as withdrawn
/// on iBGP. Both recoverable branches keep the session Established.
#[tokio::test]
async fn partial_optional_nontransitive_rr_attributes_follow_neighbor_role() {
    let cases: [(u8, &[u8], Ipv4Addr); 2] = [
        (
            rustbgpd_wire::constants::attr_type::ORIGINATOR_ID,
            &RELEASED_PARTIAL_ORIGINATOR_ID,
            Ipv4Addr::new(203, 0, 113, 9),
        ),
        (
            rustbgpd_wire::constants::attr_type::CLUSTER_LIST,
            &RELEASED_PARTIAL_CLUSTER_LIST,
            Ipv4Addr::new(203, 0, 113, 10),
        ),
    ];

    for (type_code, partial_attribute, address) in cases {
        let prefix = Ipv4Prefix::new(address, 32);
        let (mut ebgp, mut ebgp_rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        ebgp.test_install_stream(client);
        establish_test_session(&mut ebgp, 65002).await;
        rfc7606_drain(&mut ebgp_rib_rx);
        ebgp.process_update(rfc7606_update(
            rfc7606_attr_bytes(partial_attribute),
            &[prefix],
        ))
        .await;
        let RibUpdate::RoutesReceived { announced, .. } = ebgp_rib_rx
            .try_recv()
            .expect("eBGP attribute-discard route must reach the RIB")
        else {
            panic!("expected eBGP announcement");
        };
        let [route] = announced.as_slice() else {
            panic!("expected one eBGP route");
        };
        assert_eq!(route.prefix, Prefix::V4(prefix));
        assert!(
            route
                .attributes
                .iter()
                .all(|attribute| attribute.type_code() != type_code),
            "type {type_code}: discarded eBGP attribute reached the RIB"
        );
        assert!(ebgp_rib_rx.try_recv().is_err());
        assert_eq!(ebgp.known_prefix_count(), 1);
        assert_eq!(ebgp.fsm.state(), SessionState::Established);
        assert_single_malformed_disposition(&ebgp, "attribute_discard");

        let (mut ibgp, mut ibgp_rib_rx) = make_test_session_with_rib(65001, 65001);
        let (client, _server) = connected_stream_pair().await;
        ibgp.test_install_stream(client);
        establish_test_session(&mut ibgp, 65001).await;
        rfc7606_drain(&mut ibgp_rib_rx);
        ibgp.process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = ibgp_rib_rx.try_recv().unwrap() else {
            panic!("expected initial iBGP route");
        };
        assert_eq!(announced.len(), 1);

        ibgp.process_update(rfc7606_update(
            rfc7606_attr_bytes(partial_attribute),
            &[prefix],
        ))
        .await;
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = ibgp_rib_rx
            .try_recv()
            .expect("iBGP treat-as-withdraw must reach the RIB")
        else {
            panic!("expected iBGP withdrawal");
        };
        assert!(announced.is_empty());
        assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
        assert!(ibgp_rib_rx.try_recv().is_err());
        assert_eq!(ibgp.known_prefix_count(), 0);
        assert_eq!(ibgp.fsm.state(), SessionState::Established);
        assert_single_malformed_disposition(&ibgp, "treat_as_withdraw");

        assert_eq!(update_malformed_count(&ebgp, "attribute_discard"), 1);
        assert_eq!(update_malformed_count(&ibgp, "attribute_discard"), 0);
        assert_eq!(update_malformed_count(&ebgp, "treat_as_withdraw"), 0);
        assert_eq!(update_malformed_count(&ibgp, "treat_as_withdraw"), 1);
    }
}

/// RFC 9234 / RFC 7606 field regression from the 2025 Qrator incident: the
/// captured OTC attribute set Extended Length but supplied the ordinary
/// one-octet length first, so `04 00` declared 1024 bytes while only the
/// four-byte ASN `0000fe4c` remained. The affected route is withdrawn without
/// resetting the session or admitting the malformed replacement to the RIB.
/// Source: <https://radar.qrator.net/blog/articles/226>.
#[tokio::test]
async fn qrator_malformed_extended_length_otc_withdraws_route_without_reset() {
    const CAPTURED_OTC: [u8; 8] = [0xf0, 0x23, 0x04, 0x00, 0x00, 0x00, 0xfe, 0x4c];

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 35), 32);

    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial clean route");
    };
    assert_eq!(announced.len(), 1);

    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&CAPTURED_OTC), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("treat-as-withdraw must reach the RIB")
    else {
        panic!("expected withdrawal for malformed OTC replacement");
    };
    assert!(
        announced.is_empty(),
        "the malformed OTC announcement must not reach the RIB"
    );
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// RFC 8669 field regression from the 2025 Junos/Arista Prefix-SID incident.
/// The captured type-40 body contains nine complete reserved type-0/length-0
/// TLVs followed by one byte of a tenth TLV header. The trailing truncation is
/// Attribute Length Error / attribute-discard: the route and session survive,
/// while type 40 cannot cross the RIB-to-outbound boundary.
/// Source: <https://blog.benjojo.co.uk/post/bgp-attr-40-junos-arista-session-reset-incident>.
#[tokio::test]
async fn captured_truncated_prefix_sid_is_discarded_before_readvertisement() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Open(_)
    ));
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Keepalive
    ));
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 40), 32);
    let mut captured_prefix_sid = vec![0xe0, 0x28, 0x1c];
    captured_prefix_sid.extend([0_u8; 28]);

    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&captured_prefix_sid),
            &[prefix],
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("attribute-discard route must reach the RIB");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix));
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 40),
        "malformed Prefix-SID must be absent at the RIB boundary"
    );

    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce: vec![announced[0].clone()].into(),
        next_hop_override: vec![None].into(),
        ..empty_outbound_update()
    });
    let Message::Update(egress) = read_single_bgp_message(&mut server).await else {
        panic!("expected outbound UPDATE");
    };
    let parsed = egress.parse(true, false, &[]).unwrap();
    assert_eq!(parsed.announced.len(), 1);
    assert_eq!(parsed.announced[0].prefix, prefix);
    assert!(
        parsed
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 40),
        "discarded Prefix-SID must not be re-advertised"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// Load-bearing RFC 9774 proof: deleting the raw `AS_SET` inspection admits
/// both announcements, so the exact mixed-withdrawal and prefix-state
/// assertions fail. The explicit/replacement overlap also proves one output.
#[tokio::test]
async fn rfc9774_as_set_replacement_withdraws_exactly_once_and_keeps_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let overlap = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let replacement = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let first_seen = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[]),
            &[overlap, replacement],
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial accepted routes");
    };
    assert_eq!(announced.len(), 2);

    let mut withdrawn = Vec::new();
    rustbgpd_wire::nlri::encode_nlri(&[overlap], &mut withdrawn);
    let malformed = UpdateMessage {
        withdrawn_routes: Bytes::from(withdrawn),
        path_attributes: Bytes::from(
            [
                &[0x40, 1, 1, 0][..],
                &[0x40, 2, 6, 1, 1, 0, 0, 0xFD, 0xEA],
                &[0x40, 3, 4, 10, 0, 0, 2],
            ]
            .concat(),
        ),
        nlri: rfc7606_update(Vec::new(), &[overlap, replacement, first_seen]).nlri,
    };
    session.process_update(malformed).await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("RFC 9774 withdrawal must reach RIB")
    else {
        panic!("expected treat-as-withdraw RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(
        withdrawn,
        vec![(Prefix::V4(overlap), 0), (Prefix::V4(replacement), 0)],
        "explicit/replacement overlap is emitted once; first-seen stays silent"
    );
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// Load-bearing RFC 7606 §5.2 composition proof: deleting the new RFC 9774
/// detector (or bypassing existing disposition composition) leaves this
/// no-NLRI `AS_SET` UPDATE Established instead of reset.
#[tokio::test]
async fn rfc9774_as_set_without_reachable_nlri_resets_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    session
        .process_update(rfc7606_update(
            vec![0x40, 1, 1, 0, 0x40, 2, 6, 1, 1, 0, 0, 0xFD, 0xEA],
            &[],
        ))
        .await;
    assert_ne!(session.fsm.state(), SessionState::Established);
    while let Ok(update) = rib_rx.try_recv() {
        assert!(!matches!(update, RibUpdate::RoutesReceived { .. }));
    }
    assert_single_malformed_disposition(&session, "session_reset");
    assert_eq!(
        malformed_cause_rows(&session),
        vec![(
            "2".into(),
            "as_set_prohibited".into(),
            "session_reset".into(),
            1.0
        )]
    );
}

/// RFC 7606 §7.7: a malformed AGGREGATOR is attribute-discard — the UPDATE
/// (and its announcements) proceed without the attribute, and the session
/// stays Established.
#[tokio::test]
async fn rfc7606_attribute_discard_keeps_announcement_and_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    // Directly seed the runtime list to pin ordering: the config validator
    // rejects protected type 7, but even a defensive impossible-state test
    // must not double-count an attribute RFC 7606 already removed.
    session.config.discard_path_attributes = Arc::from([7]);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    // AGGREGATOR with length 5 (must be 8 under 4-octet-AS negotiation).
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0xC0, 7, 5, 0, 0, 0xFD, 0xEA, 1]),
            &[prefix],
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected the announcement to survive attribute-discard");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix));
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
    assert!(
        counter_samples(&session.metrics, "bgp_path_attribute_discarded_total").is_empty(),
        "RFC 7606-removed attributes are absent before configured-discard accounting"
    );
}

/// RFC 4271 section 5: an unrecognized optional non-transitive attribute is
/// ignored while its reachable NLRI and the Established session survive.
#[tokio::test]
async fn unknown_optional_non_transitive_is_absent_from_delivered_route() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 99), 32);

    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0x80, 99, 2, 0xaa, 0xbb]),
            &[prefix],
        ))
        .await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected the announcement to survive");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix));
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 99)
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

#[tokio::test]
async fn assigned_opaque_attributes_reach_rib_while_edge_metadata_is_absent() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Open(_)
    ));
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Keepalive
    ));
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 42), 32);
    let values = [
        // RFC 9012 §3.1: preserve the endpoint's four reserved octets.
        (
            23_u8,
            vec![0, 2, 0, 12, 6, 10, 1, 2, 3, 4, 0, 1, 192, 0, 2, 1],
        ),
        (34, vec![0, 2, 0x5a, 0xa5, 0, 6]),
        (36_u8, vec![1, 0, 0, 0, 0, 0, 0, 0]),
        (37, vec![2, 0, 4, 1, 99, 0, 0]),
        (38, vec![1, 0, 0, 0, 1, 1, 4, 192, 0, 2, 1]),
        (39, vec![0, 1, 1, 4, 192, 0, 2, 1, 0, 1, 0, 0]),
        (41, vec![0, 1, 0, 12, 0, 0, 0, 0, 0, 4, 0, 4, 192, 0, 2, 1]),
    ];
    let mut extra = Vec::new();
    for (code, value) in &values {
        extra.extend([0xc0, *code, u8::try_from(value.len()).unwrap()]);
        extra.extend(value);
    }
    // RFC 9012 §4.3: a relay must not clear received Color flags.
    let color = 0x030b_a55a_0000_002a_u64;
    extra.extend([0xc0, 16, 8]);
    extra.extend(color.to_be_bytes());
    extra.extend([0x80, 24, 1, 0xbb]);
    extra.extend([0x80, 42, 1, 0xaa]);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&extra), &[prefix]))
        .await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected assigned opaque announcement");
    };
    assert_eq!(announced.len(), 1);
    for (code, _) in &values {
        assert!(
            announced[0]
                .attributes
                .iter()
                .any(|attribute| attribute.type_code() == *code),
            "assigned type {code} did not reach the RIB"
        );
    }
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 24)
    );
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 42)
    );
    let delivered = announced[0].clone();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce: vec![delivered].into(),
        next_hop_override: vec![None].into(),
        ..empty_outbound_update()
    });
    let Message::Update(egress) = read_single_bgp_message(&mut server).await else {
        panic!("expected outbound UPDATE");
    };
    let parsed = egress.parse(true, false, &[]).unwrap();
    assert_eq!(
        parsed
            .attributes
            .iter()
            .find_map(PathAttribute::extended_communities),
        Some([rustbgpd_wire::ExtendedCommunity::new(color)].as_slice())
    );
    for (code, value) in &values {
        let Some(PathAttribute::Unknown(raw)) = parsed
            .attributes
            .iter()
            .find(|attribute| attribute.type_code() == *code)
        else {
            panic!("assigned type {code} missing from outbound UPDATE");
        };
        assert_eq!(raw.flags, 0xe0, "assigned type {code} missing Partial");
        assert_eq!(raw.data.as_ref(), value);
    }
    assert!(
        parsed
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 42)
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

#[tokio::test]
async fn ipv6_extended_communities_reach_rib_and_egress_with_received_partial() {
    let raw = std::array::from_fn(|index| u8::try_from(index).unwrap());
    let community = rustbgpd_wire::Ipv6ExtendedCommunity::new(raw);
    for partial in [false, true] {
        let expected = if partial {
            PathAttribute::Ipv6ExtendedCommunitiesPartial(vec![community])
        } else {
            PathAttribute::Ipv6ExtendedCommunities(vec![community])
        };
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        assert!(matches!(
            read_single_bgp_message(&mut server).await,
            Message::Open(_)
        ));
        assert!(matches!(
            read_single_bgp_message(&mut server).await,
            Message::Keepalive
        ));
        rfc7606_drain(&mut rib_rx);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 42), 32);
        let mut extra = vec![0xc0 | if partial { 0x20 } else { 0 }, 25, 20];
        extra.extend(raw);
        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(&extra), &[prefix]))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected typed IPv6 extended community announcement");
        };
        assert_eq!(announced.len(), 1);
        assert_eq!(
            announced[0]
                .attributes
                .iter()
                .find(|attribute| attribute.type_code() == 25),
            Some(&expected)
        );
        session.send_route_update(OutboundRouteUpdate {
            exact_export_snapshot: Some(session.publish_export_profile()),
            announce: vec![announced[0].clone()].into(),
            next_hop_override: vec![None].into(),
            ..empty_outbound_update()
        });
        let Message::Update(egress) = read_single_bgp_message(&mut server).await else {
            panic!("expected outbound UPDATE");
        };
        assert!(
            egress
                .path_attributes
                .windows(extra.len())
                .any(|window| window == extra)
        );
        let parsed = egress.parse(true, false, &[]).unwrap();
        assert_eq!(
            parsed
                .attributes
                .iter()
                .find(|attribute| attribute.type_code() == 25),
            Some(&expected)
        );
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
}

#[tokio::test]
async fn malformed_community_container_withdraws_dual_stack_replacements() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_dual_stack_session(&mut session, false);
    rfc7606_drain(&mut rib_rx);
    let ipv4 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let ipv6 = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let ipv6_nlri = [32, 0x20, 0x01, 0x0d, 0xb8];

    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[ipv4]))
        .await;
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&rfc7606_mp_reach(&ipv6_nlri)),
            &[],
        ))
        .await;
    for expected in [Prefix::V4(ipv4), Prefix::V6(ipv6)] {
        let RibUpdate::RoutesReceived { announced, .. } =
            rib_rx.try_recv().expect("initial route must reach RIB")
        else {
            panic!("expected initial route");
        };
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].prefix, expected);
    }

    let mut replacement = vec![0xc0, 34, 5, 0, 1, 0, 0, 0];
    replacement.extend(rfc7606_mp_reach(&ipv6_nlri));
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&replacement), &[ipv4]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("replacement withdrawals must reach RIB")
    else {
        panic!("expected replacement withdrawals");
    };
    assert!(announced.is_empty(), "malformed attribute must stay absent");
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn.contains(&(Prefix::V4(ipv4), 0)));
    assert!(withdrawn.contains(&(Prefix::V6(ipv6), 0)));
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn traffic_engineering_transitive_conflict_withdraws_route_and_keeps_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 24), 32);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
        .await;
    let _ = rib_rx.try_recv().expect("initial route");

    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0xc0, 24, 1, 0xaa]),
            &[prefix],
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().expect("treat-as-withdraw update")
    else {
        panic!("expected route withdrawal");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn malformed_ipv6_specific_community_withdraws_route_and_keeps_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 25), 32);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
        .await;
    let _ = rib_rx.try_recv().expect("initial route");

    let mut malformed = vec![0xc0, 25, 19];
    malformed.extend([0xaa; 19]);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&malformed), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().expect("treat-as-withdraw update")
    else {
        panic!("expected route withdrawal");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn malformed_domain_path_withdraws_route_and_keeps_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 36), 32);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
        .await;
    let _ = rib_rx.try_recv().expect("initial route");

    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0xc0, 36, 8, 0, 0, 0, 0, 0, 0, 0, 0]),
            &[prefix],
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().expect("treat-as-withdraw update")
    else {
        panic!("expected route withdrawal");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn domain_path_remains_opaque_on_vpn_and_evpn_routes() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel,
        RawAttribute,
    };

    let domain_path = PathAttribute::Unknown(RawAttribute {
        flags: 0xe0,
        type_code: 36,
        data: Bytes::from_static(&[1, 0, 0, 0, 0, 0, 0, 0]),
    });
    for (afi, safi) in [
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::L2Vpn, Safi::Evpn),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let mut negotiated = session.negotiated.as_deref().unwrap().clone();
        negotiated.negotiated_families.push((afi, safi));
        session.negotiated = Some(Arc::new(negotiated));
        rfc7606_drain(&mut rib_rx);
        let mut route = make_vpn_rib_route(3);
        if afi == Afi::Ipv6 {
            route.nlri.prefix = VpnPrefix::v6("2001:db8:100::".parse().unwrap(), 48).unwrap();
            route.next_hop = "2001:db8::2".parse().unwrap();
        }
        let mut mp = MpReachNlri {
            afi,
            safi,
            next_hop: route.next_hop,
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
        if safi == Safi::Evpn {
            mp.evpn_announced.push(EvpnRoute::MacIp(EvpnMacIp {
                rd: route.nlri.route_distinguisher,
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(0),
                mac: MacAddress([0xaa, 0xbb, 0xcc, 0, 0, 1]),
                ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
                label1: MplsLabel::new(100),
                label2: None,
            }));
        } else {
            mp.vpn_announced.push(rustbgpd_wire::VpnNlriEntry {
                path_id: 0,
                nlri: route.nlri,
            });
        }
        let mut attributes = route.attributes.to_vec();
        attributes.extend([
            domain_path.clone(),
            PathAttribute::MpReachNlri(Box::new(mp)),
        ]);
        session
            .process_update(UpdateMessage::build(
                &[],
                &[],
                &attributes,
                true,
                false,
                Ipv4UnicastMode::MpReach,
            ))
            .await;
        let retained = match rib_rx.try_recv().expect("accepted D-PATH route") {
            RibUpdate::VpnRoutesReceived {
                announced,
                withdrawn,
                ..
            } => {
                assert_eq!(safi, Safi::MplsVpn);
                assert_eq!(announced.len(), 1);
                assert_eq!(withdrawn.len(), 0);
                Arc::clone(&announced[0].attributes)
            }
            RibUpdate::RoutesReceived {
                evpn_announced,
                evpn_withdrawn,
                ..
            } => {
                assert_eq!(safi, Safi::Evpn);
                assert_eq!(evpn_announced.len(), 1);
                assert_eq!(evpn_withdrawn.len(), 0);
                Arc::clone(&evpn_announced[0].attributes)
            }
            _ => panic!("unexpected RIB update"),
        };
        assert!(retained.contains(&domain_path));
        assert_eq!(malformed_cause_rows(&session).len(), 0);
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
}

#[tokio::test]
async fn malformed_bfd_discriminator_discards_attribute_and_keeps_route() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 38), 32);
    let malformed = [0xc0, 38, 11, 1, 0, 0, 0, 1, 2, 4, 0, 0, 0, 0];
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&malformed), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } =
        rib_rx.try_recv().expect("attribute-discard announcement")
    else {
        panic!("expected retained route");
    };
    assert_eq!(announced.len(), 1);
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 38)
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
}

#[tokio::test]
async fn empty_bier_attribute_is_discarded_and_keeps_route_and_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 41), 32);
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0xc0, 41, 0]),
            &[prefix],
        ))
        .await;

    let RibUpdate::RoutesReceived { announced, .. } =
        rib_rx.try_recv().expect("attribute-discard announcement")
    else {
        panic!("expected retained route");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix));
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attribute| attribute.type_code() != 41)
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// RFC 6793 / RFC 7606: a malformed `AS4_PATH` is discarded without losing
/// reachable NLRI or the valid ordinary path on a legacy session.
///
/// Load-bearing proof: bypassing AS4 normalization leaves raw type 17 on the
/// delivered route and skips the attribute-discard counter; escalating the
/// parse failure removes the announcement or drops the Established session.
#[tokio::test]
async fn malformed_as4_path_discards_only_sidecar_and_keeps_reachable_nlri() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.four_octet_as = false;
    install_test_negotiated_session(&mut session, negotiated);

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 17), 32);
    let attrs = [
        &[0x40, 1, 1, 0][..],
        &[0x40, 2, 4, 2, 1, 0xFD, 0xEA],
        &[0x40, 3, 4, 10, 0, 0, 2],
        // Optional+Transitive AS4_PATH with a value shorter than one segment.
        &[0xC0, 17, 0],
    ]
    .concat();
    session
        .process_update(rfc7606_update(attrs, &[prefix]))
        .await;

    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("reachable NLRI must survive malformed AS4_PATH")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(withdrawn.len(), 0);
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix));
    assert_eq!(
        announced[0]
            .as_path()
            .expect("ordinary AS_PATH survives")
            .asns()
            .collect::<Vec<_>>(),
        vec![65_002]
    );
    assert!(
        announced[0].attributes.iter().all(|attribute| {
            attribute.type_code() != rustbgpd_wire::constants::attr_type::AS4_PATH
        }),
        "malformed compatibility sidecar must not enter Adj-RIB-In"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// RFC 7606 §7.2: an `AS_PATH` with a zero-length segment withdraws the route
/// on two- and four-octet sessions, also when an `AS4_PATH` would cover the
/// segment or an `AS_SET` and a wrong first AS stand next to it. A zero-length
/// `AS4_PATH` segment costs only that attribute.
#[tokio::test]
async fn zero_length_as_path_segment_withdraws_without_reset() {
    const AS4: &[u8] = &[0xC0, 17, 6, 2, 1, 0, 0, 0xFD, 0xEB]; // [65003]
    const TWO: &[&[u8]] = &[
        // empty, [65002, 65003]
        &[0x40, 2, 8, 2, 0, 2, 2, 0xFD, 0xEA, 0xFD, 0xEB],
        // [65002], empty, [65003]
        &[0x40, 2, 10, 2, 1, 0xFD, 0xEA, 2, 0, 2, 1, 0xFD, 0xEB],
        // [65002, 65003], empty
        &[0x40, 2, 8, 2, 2, 0xFD, 0xEA, 0xFD, 0xEB, 2, 0],
        // [65002, 65003], empty AS_SET
        &[0x40, 2, 8, 2, 2, 0xFD, 0xEA, 0xFD, 0xEB, 1, 0],
        // [65099], empty, AS_SET {65025}, [65003]
        &[
            0x40, 2, 14, 2, 1, 0xFE, 0x4B, 2, 0, 1, 1, 0xFE, 1, 2, 1, 0xFD, 0xEB,
        ],
    ];
    const FOUR: &[&[u8]] = &[
        &[0x40, 2, 8, 2, 0, 2, 1, 0, 0, 0xFD, 0xEA],
        &[
            0x40, 2, 14, 2, 1, 0, 0, 0xFD, 0xEA, 2, 0, 2, 1, 0, 0, 0xFD, 0xEB,
        ],
        &[0x40, 2, 8, 2, 1, 0, 0, 0xFD, 0xEA, 2, 0],
        &[0x40, 2, 8, 2, 1, 0, 0, 0xFD, 0xEA, 1, 0],
        &[
            0x40, 2, 20, 2, 1, 0, 0, 0xFE, 0x4B, 2, 0, 1, 1, 0, 0, 0xFE, 1, 2, 1, 0, 0, 0xFD, 0xEB,
        ],
    ];
    const VALID_TWO: &[u8] = &[0x40, 2, 6, 2, 2, 0xFD, 0xEA, 0xFD, 0xEB];
    const VALID_FOUR: &[u8] = &[0x40, 2, 10, 2, 2, 0, 0, 0xFD, 0xEA, 0, 0, 0xFD, 0xEB];
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let update = |as_path: &[u8], as4_path: &[u8]| {
        let attrs = [
            &[0x40, 1, 1, 0][..],
            as_path,
            &[0x40, 3, 4, 10, 0, 0, 2],
            as4_path,
        ]
        .concat();
        rfc7606_update(attrs, &[prefix])
    };
    for (four_octet_as, valid, malformed) in [(false, VALID_TWO, TWO), (true, VALID_FOUR, FOUR)] {
        for as_path in malformed {
            for as4_path in [&[][..], AS4] {
                let context = format!("{as_path:02x?} + {as4_path:02x?}");
                let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
                let (client, _server) = connected_stream_pair().await;
                session.test_install_stream(client);
                establish_test_session(&mut session, 65002).await;
                let mut negotiated = negotiated_session(65002, false);
                negotiated.four_octet_as = four_octet_as;
                install_test_negotiated_session(&mut session, negotiated);
                session.process_update(update(valid, &[])).await;
                rfc7606_drain(&mut rib_rx);

                session.process_update(update(as_path, as4_path)).await;

                let Ok(RibUpdate::RoutesReceived {
                    announced,
                    withdrawn,
                    ..
                }) = rib_rx.try_recv()
                else {
                    panic!("expected a withdrawal: {context}");
                };
                assert!(announced.is_empty(), "{context}");
                assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)], "{context}");
                assert_eq!(session.fsm.state(), SessionState::Established, "{context}");
                assert_eq!(
                    update_malformed_count(&session, "treat_as_withdraw"),
                    1,
                    "{context}"
                );
            }
        }
    }

    // AS4_PATH [65003], empty: discarded; the route keeps its AS_PATH.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.four_octet_as = false;
    install_test_negotiated_session(&mut session, negotiated);
    rfc7606_drain(&mut rib_rx);
    session
        .process_update(update(
            VALID_TWO,
            &[0xC0, 17, 8, 2, 1, 0, 0, 0xFD, 0xEB, 2, 0],
        ))
        .await;
    let Ok(RibUpdate::RoutesReceived { announced, .. }) = rib_rx.try_recv() else {
        panic!("the route must survive a malformed AS4_PATH");
    };
    assert_eq!(
        announced[0].as_path().unwrap().asns().collect::<Vec<_>>(),
        vec![65002, 65003]
    );
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// RFC 9552 §8.2.2: malformed TLV framing discards the complete BGP-LS
/// Attribute while preserving its BGP-LS NLRI and the session.
///
/// Load-bearing live proof: bypassing the Attribute 29 parser leaves type 29
/// on the delivered route and fails the absence assertion; changing its
/// disposition to treat-as-withdraw removes the announcement and fails the
/// `BgpLsRoutesReceived` assertion.
#[tokio::test]
async fn bgpls_attribute_discard_keeps_nlri_and_session() {
    use rustbgpd_wire::MpReachNlri;

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);

    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::BgpLs, Safi::BgpLs)];
    install_test_negotiated_session(&mut session, negotiated);

    let nlri = BgpLsNlri::try_new(
        BgpLsNlriType::Unknown(65_000),
        None,
        Bytes::from_static(&[0xaa, 0xbb, 0xcc]),
    )
    .unwrap();
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![nlri.clone()],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
        PathAttribute::Unknown(RawAttribute {
            flags: rustbgpd_wire::constants::attr_flags::OPTIONAL,
            type_code: rustbgpd_wire::constants::attr_type::BGP_LS,
            // IGP Metric TLV 1095 declares four bytes but only three remain.
            data: Bytes::from_static(&[0x04, 0x47, 0, 4, 0, 0, 7]),
        }),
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

    let RibUpdate::BgpLsRoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().expect("BGP-LS NLRI must survive")
    else {
        panic!("expected BgpLsRoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].nlri, nlri);
    assert_eq!(withdrawn.len(), 0);
    assert!(
        !announced[0]
            .attributes
            .iter()
            .any(|attr| attr.type_code() == rustbgpd_wire::constants::attr_type::BGP_LS),
        "the malformed Attribute 29 must not enter Adj-RIB-In"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// RFC 7606 §7.11: a malformed `MP_REACH_NLRI` means the NLRI cannot be
/// located — the session-reset approach is retained.
#[tokio::test]
async fn rfc7606_malformed_mp_reach_still_resets_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    // MP_REACH_NLRI truncated to 2 bytes (minimum is 5).
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0x80, 14, 2, 0, 1]),
            &[prefix],
        ))
        .await;
    assert_ne!(
        session.fsm.state(),
        SessionState::Established,
        "malformed MP_REACH_NLRI must reset the session"
    );
    // Teardown emits PeerDown/GR messages; none of them may carry routes.
    while let Ok(msg) = rib_rx.try_recv() {
        assert!(
            !matches!(msg, RibUpdate::RoutesReceived { .. }),
            "no routes may be delivered"
        );
    }
    assert_single_malformed_disposition(&session, "session_reset");
    let notification = read_until_notification(&mut server).await;
    assert_eq!(
        notification.code,
        rustbgpd_wire::notification::NotificationCode::UpdateMessage
    );
    assert_eq!(
        notification.subcode,
        rustbgpd_wire::notification::update_subcode::ATTRIBUTE_LENGTH_ERROR
    );
    assert_eq!(
        notification.data.as_ref(),
        &[0x80, 14, 2, 0, 1],
        "complete undersized MP value must be returned exactly"
    );
}

/// RFC 7606 §§3(j), 4, 5.3: a visible MP attribute whose declared value
/// overruns Total Path Attribute Length cannot expose reliably parsed MP NLRI.
/// Body NLRI is deliberately present so the independent §5.2 no-reachable-NLRI
/// escalation cannot make this test pass.
#[tokio::test]
async fn rfc7606_mp_attribute_value_overrun_sends_optional_attribute_error() {
    for type_code in [14, 15] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let malformed_mp = [0x80, type_code, 8, 0, 2, 1];

        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(&malformed_mp), &[prefix]))
            .await;

        assert_ne!(
            session.fsm.state(),
            SessionState::Established,
            "type {type_code}: MP framing overrun must reset even with body NLRI present"
        );
        while let Ok(message) = rib_rx.try_recv() {
            assert!(
                !matches!(message, RibUpdate::RoutesReceived { .. }),
                "type {type_code}: no route may reach the RIB"
            );
        }
        assert_single_malformed_disposition(&session, "session_reset");

        let notification = read_until_notification(&mut server).await;
        assert_eq!(
            notification.code,
            rustbgpd_wire::notification::NotificationCode::UpdateMessage,
            "type {type_code}"
        );
        assert_eq!(
            notification.subcode,
            rustbgpd_wire::notification::update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
            "type {type_code}"
        );
        assert_eq!(
            notification.data.as_ref(),
            malformed_mp,
            "type {type_code}: NOTIFICATION data must be the exact received attribute bytes"
        );
    }
}

/// RFC 4760 §§3-4 and RFC 7606 §5.3: MP attributes are optional
/// non-transitive and therefore cannot carry Partial. Compact and Extended
/// Length examples exercise the same live session-reset and exact 3/4
/// NOTIFICATION contract; body NLRI prevents a §5.2-only pass.
#[tokio::test]
async fn rfc7606_mp_partial_flag_resets_with_exact_attribute_flags_error() {
    let cases = [
        (14, false, &[0, 1, Safi::FlowSpec as u8, 0, 0][..]),
        (14, true, &[0, 1, Safi::FlowSpec as u8, 0, 0][..]),
        (15, false, &[0, 2, Safi::Unicast as u8][..]),
        (15, true, &[0, 2, Safi::Unicast as u8][..]),
    ];
    for (type_code, extended, value) in cases {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let mut malformed_mp = vec![0x80 | 0x20 | if extended { 0x10 } else { 0 }, type_code];
        if extended {
            malformed_mp.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        } else {
            malformed_mp.push(u8::try_from(value.len()).unwrap());
        }
        malformed_mp.extend_from_slice(value);

        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(&malformed_mp), &[prefix]))
            .await;

        assert_ne!(
            session.fsm.state(),
            SessionState::Established,
            "type {type_code}, extended={extended}: Partial must reset the session"
        );
        while let Ok(message) = rib_rx.try_recv() {
            assert!(
                !matches!(message, RibUpdate::RoutesReceived { .. }),
                "type {type_code}, extended={extended}: no route may reach the RIB"
            );
        }
        assert_single_malformed_disposition(&session, "session_reset");

        let notification = read_until_notification(&mut server).await;
        assert_eq!(
            notification.code,
            rustbgpd_wire::notification::NotificationCode::UpdateMessage,
            "type {type_code}, extended={extended}"
        );
        assert_eq!(
            notification.subcode,
            rustbgpd_wire::notification::update_subcode::ATTRIBUTE_FLAGS_ERROR,
            "type {type_code}, extended={extended}"
        );
        assert_eq!(
            notification.data.as_ref(),
            malformed_mp,
            "type {type_code}, extended={extended}: exact received attribute bytes"
        );
    }
}

/// The post-receipt MED and route-reflector policy must not downgrade either
/// MP attribute. The exact released-receiver bytes retain their UPDATE 3/4
/// notification data and session-reset disposition.
#[tokio::test]
async fn partial_optional_nontransitive_mp_bytes_still_reset() {
    for partial_mp in [
        &RELEASED_PARTIAL_MP_REACH[..],
        &RELEASED_PARTIAL_MP_UNREACH[..],
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(partial_mp), &[prefix]))
            .await;

        assert_ne!(session.fsm.state(), SessionState::Established);
        while let Ok(message) = rib_rx.try_recv() {
            assert!(
                !matches!(message, RibUpdate::RoutesReceived { .. }),
                "Partial MP route reached the RIB"
            );
        }
        assert_single_malformed_disposition(&session, "session_reset");
        let notification = read_until_notification(&mut server).await;
        assert_eq!(
            notification.code,
            rustbgpd_wire::notification::NotificationCode::UpdateMessage
        );
        assert_eq!(
            notification.subcode,
            rustbgpd_wire::notification::update_subcode::ATTRIBUTE_FLAGS_ERROR
        );
        assert_eq!(notification.data.as_ref(), partial_mp);
    }
}

/// RFC 7606 §5.2: an UPDATE carrying path attributes but no reachable NLRI
/// gives no confidence its NLRI parsed; a treat-as-withdraw-class error must
/// escalate to session reset.
#[tokio::test]
async fn rfc7606_malformed_attr_without_reachable_nlri_resets_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    // Malformed MED, no NLRI anywhere in the UPDATE.
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&[0x80, 4, 3, 0, 0, 1]),
            &[],
        ))
        .await;
    assert_ne!(
        session.fsm.state(),
        SessionState::Established,
        "treat-as-withdraw with no reachable NLRI must reset (RFC 7606 §5.2)"
    );
    while let Ok(msg) = rib_rx.try_recv() {
        assert!(
            !matches!(msg, RibUpdate::RoutesReceived { .. }),
            "no routes may be delivered"
        );
    }
    assert_single_malformed_disposition(&session, "session_reset");
}

/// RFC 7606 §5.2: an `MP_REACH_NLRI` attribute that is present but
/// encodes ZERO NLRI provides no reachable NLRI — a
/// treat-as-withdraw-class error must escalate to session reset exactly
/// as when the attribute is absent. Attribute presence must not shield
/// the reset: treat-as-withdraw would withdraw nothing here.
#[tokio::test]
async fn rfc7606_empty_mp_reach_with_taw_error_resets_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    // Malformed MED (treat-as-withdraw) + an empty-NLRI MP_REACH; no
    // body NLRI anywhere.
    let mut extra = vec![0x80, 4, 3, 0, 0, 1];
    extra.extend(rfc7606_mp_reach(&[]));
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&extra), &[]))
        .await;
    assert_ne!(
        session.fsm.state(),
        SessionState::Established,
        "an empty-NLRI MP_REACH encodes no reachable NLRI; the error must reset (RFC 7606 §5.2)"
    );
    while let Ok(msg) = rib_rx.try_recv() {
        assert!(
            !matches!(msg, RibUpdate::RoutesReceived { .. }),
            "no routes may be delivered"
        );
    }
    assert_single_malformed_disposition(&session, "session_reset");
}

/// Regression guard for the §5.2 tightening above: an `MP_REACH` that
/// DOES carry NLRI keeps the ordinary treat-as-withdraw behavior — the
/// session stays Established and no announcement is admitted.
#[tokio::test]
async fn rfc7606_nonempty_mp_reach_with_taw_error_stays_established() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    // Malformed MED + MP_REACH announcing 2001:db8::/32.
    let mut extra = vec![0x80, 4, 3, 0, 0, 1];
    extra.extend(rfc7606_mp_reach(&[32, 0x20, 0x01, 0x0d, 0xb8]));
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&extra), &[]))
        .await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "reachable MP NLRI keeps the treat-as-withdraw path (no over-reset)"
    );
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
    while let Ok(msg) = rib_rx.try_recv() {
        if let RibUpdate::RoutesReceived { announced, .. } = msg {
            assert!(
                announced.is_empty(),
                "treat-as-withdraw must not admit the announcement"
            );
        }
    }
}

/// Each `MP_REACH` announcement vector must keep RFC 7606 §5.2 on the
/// treat-as-withdraw path, while an empty attribute must reset the session.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one table exercises every MP_REACH vector through both RFC 7606 dispositions"
)]
async fn rfc7606_mp_reach_families_count_reachable_nlri() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, LabeledNlri,
        LabeledNlriEntry, MacAddress, MpReachNlri, MplsLabel, NlriEntry, RtcNlri, VpnNlriEntry,
    };

    #[derive(Clone, Copy, Debug)]
    enum Case {
        UnicastV4,
        UnicastV6,
        FlowSpec,
        Evpn,
        BgpLs,
        Vpn,
        Labeled,
        Rtc,
    }

    fn reach(case: Case) -> MpReachNlri {
        let (afi, safi, next_hop) = match case {
            Case::UnicastV4 => (Afi::Ipv4, Safi::Unicast, "192.0.2.2".parse().unwrap()),
            Case::UnicastV6 => (Afi::Ipv6, Safi::Unicast, "2001:db8::2".parse().unwrap()),
            Case::FlowSpec => (Afi::Ipv4, Safi::FlowSpec, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Case::Evpn => (Afi::L2Vpn, Safi::Evpn, "192.0.2.2".parse().unwrap()),
            Case::BgpLs => (Afi::BgpLs, Safi::BgpLs, "192.0.2.2".parse().unwrap()),
            Case::Vpn => (Afi::Ipv4, Safi::MplsVpn, "192.0.2.2".parse().unwrap()),
            Case::Labeled => (
                Afi::Ipv4,
                Safi::LabeledUnicast,
                "192.0.2.2".parse().unwrap(),
            ),
            Case::Rtc => (Afi::Ipv4, Safi::RtConstrain, "192.0.2.2".parse().unwrap()),
        };
        let mut mp = empty_nonunicast_reach(afi, safi, next_hop);
        match case {
            Case::UnicastV4 => mp.announced.push(NlriEntry {
                path_id: 0,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            }),
            Case::UnicastV6 => mp.announced.push(NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48)),
            }),
            Case::FlowSpec => mp.flowspec_announced.push(FlowSpecRule {
                components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: 6,
                }])],
            }),
            Case::Evpn => mp.evpn_announced.push(EvpnRoute::MacIp(EvpnMacIp {
                rd: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 100]),
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(100),
                mac: MacAddress([2, 0, 0, 0, 0, 1]),
                ip: None,
                label1: MplsLabel::new(100),
                label2: None,
            })),
            Case::BgpLs => mp.bgpls_announced.push(
                decode_bgpls_nlri(&[0xfd, 0xe8, 0, 3, 0xaa, 0xbb, 1])
                    .unwrap()
                    .pop()
                    .unwrap(),
            ),
            Case::Vpn => mp.vpn_announced.push(VpnNlriEntry {
                path_id: 0,
                nlri: make_vpn_rib_route(3).nlri,
            }),
            Case::Labeled => mp.labeled_announced.push(LabeledNlriEntry {
                path_id: 0,
                nlri: LabeledNlri {
                    labels: vec![MplsLabelEntry::try_new(4092, 0, true).unwrap()],
                    prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                },
            }),
            Case::Rtc => mp
                .rtc_announced
                .push(RtcNlri::new(65002, 0x0002_fdea_0000_0001, 96).unwrap()),
        }
        mp
    }

    fn route_key(case: Case, update: RibUpdate, announced: bool) -> String {
        fn one_key<A, K>(
            announced_routes: &[A],
            withdrawn_keys: &[K],
            announced: bool,
            announce_key: impl Fn(&A) -> String,
            withdraw_key: impl Fn(&K) -> String,
        ) -> String {
            if announced {
                assert_eq!(announced_routes.len(), 1);
                assert!(withdrawn_keys.is_empty());
                announce_key(&announced_routes[0])
            } else {
                assert!(announced_routes.is_empty());
                assert_eq!(withdrawn_keys.len(), 1);
                withdraw_key(&withdrawn_keys[0])
            }
        }

        match (case, update) {
            (
                Case::UnicastV4 | Case::UnicastV6,
                RibUpdate::RoutesReceived {
                    announced: a,
                    withdrawn: w,
                    ..
                },
            ) => one_key(
                &a,
                &w,
                announced,
                |r| format!("{:?}", (r.prefix, r.path_id)),
                |k| format!("{k:?}"),
            ),
            (
                Case::FlowSpec,
                RibUpdate::RoutesReceived {
                    flowspec_announced: a,
                    flowspec_withdrawn: w,
                    ..
                },
            ) => one_key(
                &a,
                &w,
                announced,
                |r| format!("{:?}", (r.afi, &r.rule)),
                |k| format!("{:?}", (k.afi, &k.rule)),
            ),
            (
                Case::Evpn,
                RibUpdate::RoutesReceived {
                    evpn_announced: a,
                    evpn_withdrawn: w,
                    ..
                },
            ) => one_key(
                &a,
                &w,
                announced,
                |r| format!("{:?}", r.key()),
                |k| format!("{k:?}"),
            ),
            (
                Case::BgpLs,
                RibUpdate::BgpLsRoutesReceived {
                    announced: a,
                    withdrawn: w,
                    ..
                },
            ) => one_key(
                &a,
                &w,
                announced,
                |r| format!("{:?}", r.key()),
                |k| format!("{k:?}"),
            ),
            (
                Case::Vpn,
                RibUpdate::VpnRoutesReceived {
                    announced: a,
                    withdrawn: w,
                    ..
                },
            ) => one_key(
                &a,
                &w,
                announced,
                |r| format!("{:?}", r.key()),
                |k| format!("{k:?}"),
            ),
            (
                Case::Labeled,
                RibUpdate::LabeledRoutesReceived {
                    announced: a,
                    withdrawn: w,
                    ..
                },
            ) => one_key(
                &a,
                &w,
                announced,
                |r| format!("{:?}", r.key()),
                |k| format!("{k:?}"),
            ),
            (
                Case::Rtc,
                RibUpdate::RtcRoutesReceived {
                    announced: a,
                    withdrawn: w,
                    ..
                },
            ) => one_key(
                &a,
                &w,
                announced,
                |r| format!("{:?}", r.key()),
                |k| format!("{k:?}"),
            ),
            _ => panic!("{case:?}: wrong RIB family"),
        }
    }

    for case in [
        Case::UnicastV4,
        Case::UnicastV6,
        Case::FlowSpec,
        Case::Evpn,
        Case::BgpLs,
        Case::Vpn,
        Case::Labeled,
        Case::Rtc,
    ] {
        let mp = reach(case);
        let family = (mp.afi, mp.safi);
        let attrs = [
            nonunicast_accepted_attrs(),
            vec![PathAttribute::MpReachNlri(Box::new(mp.clone()))],
        ]
        .concat();
        let clean = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);

        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        install_test_negotiated_session(&mut session, negotiated);
        rfc7606_drain(&mut rib_rx);

        session.process_update(clean.clone()).await;
        let accepted = route_key(case, rib_rx.try_recv().expect("accepted route"), true);
        assert_eq!(session.fsm.state(), SessionState::Established, "{case:?}");
        assert!(rib_rx.try_recv().is_err(), "{case:?}: extra RIB message");

        let mut malformed = clean.path_attributes.to_vec();
        malformed.extend([0x80, 4, 3, 0, 0, 1]); // malformed MED
        session
            .process_update(UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::from(malformed),
                nlri: Bytes::new(),
            })
            .await;
        assert_eq!(session.fsm.state(), SessionState::Established, "{case:?}");
        let withdrawn = route_key(case, rib_rx.try_recv().expect("withdrawn route"), false);
        assert_eq!(withdrawn, accepted, "{case:?}: exact accepted key");
        assert!(rib_rx.try_recv().is_err(), "{case:?}: extra RIB message");
        assert_single_malformed_disposition(&session, "treat_as_withdraw");

        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        install_test_negotiated_session(&mut session, negotiated);
        rfc7606_drain(&mut rib_rx);
        let empty = empty_nonunicast_reach(mp.afi, mp.safi, mp.next_hop);
        let attrs = [
            nonunicast_accepted_attrs(),
            vec![PathAttribute::MpReachNlri(Box::new(empty))],
        ]
        .concat();
        let clean = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
        let mut malformed = clean.path_attributes.to_vec();
        malformed.extend([0x80, 4, 3, 0, 0, 1]);
        session
            .process_update(UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::from(malformed),
                nlri: Bytes::new(),
            })
            .await;
        assert_ne!(session.fsm.state(), SessionState::Established, "{case:?}");
        assert_single_malformed_disposition(&session, "session_reset");
    }
}

/// RFC 7606 §7.11 reserves reset for MP syntax that prevents reliable NLRI
/// parsing. A structurally complete `MP_REACH` with an invalid unspecified
/// IPv6 next hop is instead treat-as-withdraw: the exact accepted replacement
/// is withdrawn, no announcement survives, and the live session stays up.
#[tokio::test]
async fn rfc7606_semantic_mp_next_hop_error_withdraws_without_reset() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_dual_stack_session(&mut session, false);
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let nlri = [32, 0x20, 0x01, 0x0d, 0xb8];

    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&rfc7606_mp_reach(&nlri)),
            &[],
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx
        .try_recv()
        .expect("valid IPv6 MP route must reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V6(prefix));

    let mut invalid = rfc7606_mp_reach(&nlri);
    invalid[7..23].fill(0); // Preserve complete framing; replace NH with ::.
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&invalid), &[]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("treat-as-withdraw must reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V6(prefix), 0)]);
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert!(
        session.read_half.is_some(),
        "the live transport must stay up"
    );
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
    assert_eq!(
        malformed_cause_rows(&session),
        vec![(
            "14".into(),
            "invalid_next_hop".into(),
            "treat_as_withdraw".into(),
            1.0
        )]
    );
}

/// An `MP_REACH`-only UPDATE whose global next hop is link-local (a peer
/// whose global address is still DAD-tentative) is treated as withdraw. The
/// warning must count the IPv6 announcement and name the rejected next hop
/// and prefix, not report `announced=0` from the empty IPv4 body.
#[tokio::test]
async fn treat_as_withdraw_summary_counts_mp_reach_and_names_next_hop() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_dual_stack_session(&mut session, false);
    rfc7606_drain(&mut rib_rx);

    let nlri = [32, 0x20, 0x01, 0x0d, 0xb8];
    session
        .process_update(rfc7606_update(
            rfc7606_attr_bytes(&rfc7606_mp_reach(&nlri)),
            &[],
        ))
        .await;
    rfc7606_drain(&mut rib_rx);
    let mut mp_reach = rfc7606_mp_reach(&nlri);
    mp_reach[7..23].copy_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
    let update = rfc7606_update(rfc7606_attr_bytes(&mp_reach), &[]);
    let revised = update.parse_revised(true, false, false, &[]).unwrap();
    assert_eq!(
        super::inbound::treat_as_withdraw_summary(&revised.update),
        super::inbound::TreatAsWithdrawSummary {
            announced: 1,
            families: "ipv6_unicast=1".into(),
            next_hop: "fe80::1".into(),
            link_local_next_hop: None,
            prefixes: vec!["2001:db8::/32".into()],
        }
    );

    // The same UPDATE takes the treat-as-withdraw path for this session.
    session.process_update(update).await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("treat-as-withdraw must reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(
        withdrawn,
        vec![(
            Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
            0
        )]
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_eq!(
        malformed_cause_rows(&session),
        vec![(
            "14".into(),
            "invalid_next_hop".into(),
            "treat_as_withdraw".into(),
            1.0
        )]
    );
}

/// The IPv4-body treat-as-withdraw summary keeps its count and bounds the
/// prefix sample.
#[test]
fn treat_as_withdraw_summary_bounds_the_ipv4_body_sample() {
    let prefixes: Vec<Ipv4Prefix> = (0..10).map(v4_prefix).collect();
    let update = rfc7606_update(rfc7606_attr_bytes(&[]), &prefixes);
    let revised = update.parse_revised(true, false, false, &[]).unwrap();
    let summary = super::inbound::treat_as_withdraw_summary(&revised.update);
    assert_eq!(summary.announced, 10);
    assert_eq!(summary.families, "ipv4_unicast=10");
    assert_eq!(summary.next_hop, "10.0.0.2");
    assert_eq!(summary.link_local_next_hop, None);
    assert_eq!(
        summary.prefixes,
        prefixes[..super::inbound::TREAT_AS_WITHDRAW_PREFIX_SAMPLE]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    );
}

/// Non-unicast families use the canonical configuration labels, alongside
/// the IPv4 body.
#[test]
fn treat_as_withdraw_summary_uses_canonical_family_labels() {
    let mut vpn_reach = vec![0x80, 14, 0]; // optional flags, type, len (patched)
    vpn_reach.extend([0, 1, 128, 12]); // AFI=IPv4, SAFI=MPLS-VPN, NH-Len=12
    vpn_reach.extend([0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2]); // RD 0, next hop 10.0.0.2
    vpn_reach.push(0); // reserved
    vpn_reach.push(112); // label (24) + RD (64) + /24
    vpn_reach.extend([0x00, 0x06, 0x41]); // label 100, bottom of stack
    vpn_reach.extend([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]); // RD 0:65000:1
    vpn_reach.extend([10, 1, 0]); // 10.1.0.0/24
    vpn_reach[2] = u8::try_from(vpn_reach.len() - 3).unwrap();
    let update = rfc7606_update(rfc7606_attr_bytes(&vpn_reach), &[v4_prefix(1)]);
    let revised = update.parse_revised(true, false, false, &[]).unwrap();
    let summary = super::inbound::treat_as_withdraw_summary(&revised.update);
    assert_eq!(summary.announced, 2);
    assert_eq!(summary.families, "ipv4_unicast=1, l3vpn_ipv4_unicast=1");
    assert_eq!(summary.next_hop, "10.0.0.2");
    assert_eq!(summary.prefixes.len(), 2, "{:?}", summary.prefixes);
    assert!(
        super::inbound::involved_nlri(&revised.update).contains("l3vpn_ipv4_unicast_announced"),
        "the debug dump shares the canonical label"
    );
}

/// An IPv4 body announcement and an IPv4-unicast `MP_REACH_NLRI` in one
/// UPDATE are reported as one family count, not two `ipv4_unicast` entries.
#[test]
fn treat_as_withdraw_summary_aggregates_body_and_mp_reach_per_family() {
    let mut v4_reach = vec![0x80, 14, 0]; // optional flags, type, len (patched)
    v4_reach.extend([0, 1, 1, 4, 10, 0, 0, 3, 0]); // IPv4 unicast, NH 10.0.0.3, reserved
    v4_reach.extend([24, 10, 2, 0]); // 10.2.0.0/24
    v4_reach[2] = u8::try_from(v4_reach.len() - 3).unwrap();
    let update = rfc7606_update(rfc7606_attr_bytes(&v4_reach), &[v4_prefix(1)]);
    let revised = update.parse_revised(true, false, false, &[]).unwrap();
    let summary = super::inbound::treat_as_withdraw_summary(&revised.update);
    assert_eq!(summary.announced, 2);
    assert_eq!(summary.families, "ipv4_unicast=2");
    assert_eq!(summary.next_hop, "10.0.0.2, 10.0.0.3");
    assert_eq!(summary.prefixes, ["203.0.1.0/24", "10.2.0.0/24"]);
}

/// An UPDATE whose only attributes were discarded as malformed must not be
/// mistaken for an End-of-RIB marker.
#[tokio::test]
async fn rfc7606_discarded_attrs_do_not_fake_end_of_rib() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    // Only a malformed ATOMIC_AGGREGATE (attribute-discard), nothing else.
    session
        .process_update(rfc7606_update(vec![0x40, 6, 1, 0xAB], &[]))
        .await;
    assert!(rib_rx.try_recv().is_err());
    assert!(
        !session
            .received_eor_families
            .contains(&(Afi::Ipv4, Safi::Unicast)),
        "an all-attributes-discarded UPDATE is junk, not an EoR"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// RFC 7606 §2: treat-as-withdraw must cover EVPN too — a previously
/// accepted EVPN route re-announced in an UPDATE with a malformed attribute
/// is withdrawn from the RIB, and the session stays Established.
#[tokio::test]
async fn rfc7606_treat_as_withdraw_covers_previously_accepted_evpn_routes() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MpReachNlri,
        MplsLabel, RouteDistinguisher,
    };
    for malformed in [vec![0x80, 4, 3, 0, 0, 1], vec![0xc0, 40, 3, 6, 0, 0]] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let mut negotiated = session.negotiated.as_deref().unwrap().clone();
        negotiated
            .negotiated_families
            .push((Afi::L2Vpn, Safi::Evpn));
        session.negotiated = Some(Arc::new(negotiated));
        rfc7606_drain(&mut rib_rx);
        let evpn_route = EvpnRoute::MacIp(EvpnMacIp {
            rd: RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac: MacAddress([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01]),
            ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            label1: MplsLabel::new(100),
            label2: None,
        });
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::L2Vpn,
                safi: Safi::Evpn,
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![evpn_route.clone()],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        let clean = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
        session.process_update(clean.clone()).await;
        let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected the clean EVPN announcement to be accepted");
        };
        assert_eq!(evpn_announced.len(), 1);
        assert!(session.known_evpn.contains(&evpn_route.key()));
        // Re-announce with malformed MED or an SRv6 L2 Service TLV.
        let mut attr_bytes = clean.path_attributes.to_vec();
        attr_bytes.extend(malformed);
        session
            .process_update(UpdateMessage {
                withdrawn_routes: Bytes::new(),
                path_attributes: Bytes::from(attr_bytes),
                nlri: Bytes::new(),
            })
            .await;
        let RibUpdate::RoutesReceived {
            evpn_announced,
            evpn_withdrawn,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("expected treat-as-withdraw RoutesReceived for the EVPN route");
        };
        assert!(evpn_announced.is_empty());
        assert_eq!(evpn_withdrawn, vec![evpn_route.key()]);
        assert!(
            session.known_evpn.is_empty(),
            "the previously accepted EVPN route must leave the session's accepted set"
        );
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(0.0));
        assert_single_malformed_disposition(&session, "treat_as_withdraw");
        session.process_update(clean).await;
        let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected recovery announcement");
        };
        assert_eq!(evpn_announced.len(), 1);
        assert!(session.known_evpn.contains(&evpn_route.key()));
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
}

/// RFC 7606 §5.4 / RFC 9136 §3: an unsupported EVPN route type is isolated,
/// while supported NLRIs in the same `MP_REACH` are delivered and the session
/// remains Established. The peer-scoped counter records the exact discard.
#[tokio::test]
async fn unsupported_evpn_route_type_is_observed_without_losing_supported_routes() {
    use rustbgpd_wire::{EthernetTagId, EvpnImet, EvpnRoute, RouteDistinguisher};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated
        .negotiated_families
        .push((Afi::L2Vpn, Safi::Evpn));
    session.negotiated = Some(Arc::new(negotiated));
    rfc7606_drain(&mut rib_rx);

    let route = EvpnRoute::Imet(EvpnImet {
        rd: RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]),
        ethernet_tag: EthernetTagId(100),
        originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    });
    let mut evpn_nlri = Vec::new();
    rustbgpd_wire::encode_evpn_nlri(std::slice::from_ref(&route), &mut evpn_nlri).unwrap();
    evpn_nlri.extend_from_slice(&[99, 2, 0xaa, 0xbb]);
    evpn_nlri.extend_from_slice(&[99, 0]);

    let mut mp_reach = vec![0, 25, 70, 4, 10, 0, 0, 2, 0];
    mp_reach.extend_from_slice(&evpn_nlri);
    let mut attributes = vec![0x40, 1, 1, 0];
    attributes.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]);
    attributes.extend([0x80, 14, u8::try_from(mp_reach.len()).unwrap()]);
    attributes.extend(mp_reach);

    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from(attributes),
            nlri: Bytes::new(),
        })
        .await;

    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx
        .try_recv()
        .expect("supported EVPN route must reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(evpn_announced.len(), 1);
    assert_eq!(evpn_announced[0].route, route);
    assert_eq!(session.fsm.state(), SessionState::Established);
    let samples = counter_samples(&session.metrics, "bgp_evpn_nlri_discarded_total");
    assert_eq!(
        samples,
        vec![(
            HashMap::from([("peer".to_string(), session.peer_label.clone())]),
            2.0
        )]
    );
    let samples = counter_samples(&session.metrics, "bgp_evpn_nlri_discarded_by_type_total");
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].0["route_type"], "other");
    assert_eq!(samples[0].0["peer"], session.peer_label);
    assert!((samples[0].1 - 2.0).abs() < f64::EPSILON);

    // Withdrawals use the same observation path, including both wire bounds
    // and an IANA-assigned unsupported type (7, RFC 9251).
    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[
                0x80, 15, 11, 0, 25, 70, 0, 0, 99, 0, 255, 0, 7, 0,
            ]),
            nlri: Bytes::new(),
        })
        .await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    // The MP_UNREACH encoded NLRI, so it is not an End-of-RIB (RFC 4724 §2)
    // even though every NLRI was discarded.
    assert!(
        !session
            .received_eor_families
            .contains(&(Afi::L2Vpn, Safi::Evpn))
    );
    assert!(rib_rx.try_recv().is_err());
    assert!(
        (counter_samples(&session.metrics, "bgp_evpn_nlri_discarded_total")[0].1 - 6.0).abs()
            < f64::EPSILON
    );
    let samples = counter_samples(&session.metrics, "bgp_evpn_nlri_discarded_by_type_total");
    assert_eq!(samples.len(), 2);
    for (labels, count) in samples {
        let expected = if labels["route_type"] == "other" {
            5.0
        } else {
            assert_eq!(labels["route_type"], "7");
            1.0
        };
        assert!((count - expected).abs() < f64::EPSILON);
    }
}

/// RFC 4724 §2 MP End-of-RIB: an UPDATE whose only content is an empty
/// `MP_UNREACH_NLRI` marks End-of-RIB for that family and the session stays
/// Established.
#[tokio::test]
async fn mp_eor_empty_mp_unreach_marks_end_of_rib() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_dual_stack_session(&mut session, false);
    rfc7606_drain(&mut rib_rx);
    // Hand-crafted MP_UNREACH_NLRI: flags 0x80, type 15, len 3,
    // AFI=2 (IPv6), SAFI=1 (unicast), no NLRI.
    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[0x80, 15, 3, 0, 2, 1]),
            nlri: Bytes::new(),
        })
        .await;
    assert!(
        session
            .received_eor_families
            .contains(&(Afi::Ipv6, Safi::Unicast)),
        "an empty MP_UNREACH must mark End-of-RIB for its family"
    );
    match rib_rx.try_recv().unwrap() {
        RibUpdate::EndOfRib { afi, safi, .. } => {
            assert_eq!(afi, Afi::Ipv6);
            assert_eq!(safi, Safi::Unicast);
        }
        _ => panic!("expected EndOfRib"),
    }
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 4724 §2 End-of-RIB is defined by the `MP_UNREACH_NLRI` value carrying
/// no NLRI. An unknown optional non-transitive attribute alongside it is
/// quietly ignored (RFC 4271 §5) and must not hide the End-of-RIB, including with
/// an extended-length `MP_UNREACH_NLRI` header.
#[tokio::test]
async fn mp_eor_with_ignored_unknown_attribute_marks_end_of_rib() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_dual_stack_session(&mut session, false);
    rfc7606_drain(&mut rib_rx);
    // Unknown optional non-transitive type 254, then an extended-length
    // MP_UNREACH_NLRI: AFI=2 (IPv6), SAFI=1 (unicast), no NLRI.
    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[
                0x80, 254, 2, 0xaa, 0xbb, 0x90, 15, 0, 3, 0, 2, 1,
            ]),
            nlri: Bytes::new(),
        })
        .await;
    assert!(
        session
            .received_eor_families
            .contains(&(Afi::Ipv6, Safi::Unicast))
    );
    match rib_rx.try_recv().unwrap() {
        RibUpdate::EndOfRib { afi, safi, .. } => {
            assert_eq!(afi, Afi::Ipv6);
            assert_eq!(safi, Safi::Unicast);
        }
        _ => panic!("expected EndOfRib"),
    }
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 4724 §2 scopes MP End-of-RIB to an AFI/SAFI negotiated on the session.
/// The same valid empty IPv6 `MP_UNREACH` bytes must be ignored by an IPv4-only
/// session rather than mutating GR state or notifying the RIB.
#[tokio::test]
async fn mp_eor_for_unnegotiated_family_is_ignored() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);

    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[0x80, 15, 3, 0, 2, 1]),
            nlri: Bytes::new(),
        })
        .await;

    assert!(
        !session
            .received_eor_families
            .contains(&(Afi::Ipv6, Safi::Unicast)),
        "an unnegotiated family must not mutate received EoR state"
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "an unnegotiated family must not emit EndOfRib"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 4724 §2 keeps IPv4 unicast on the classic empty-UPDATE End-of-RIB
/// marker. An empty IPv4 `MP_UNREACH` is an ordinary (empty) withdrawal and
/// must not become an MP `EoR`.
#[tokio::test]
async fn mp_eor_ipv4_without_extended_next_hop_is_ignored() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);

    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[0x80, 15, 3, 0, 1, 1]),
            nlri: Bytes::new(),
        })
        .await;

    assert!(
        !session
            .received_eor_families
            .contains(&(Afi::Ipv4, Safi::Unicast)),
        "ineligible IPv4 MP form must not mutate received EoR state"
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "ineligible IPv4 MP form must not emit EndOfRib"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 8950 Extended Next Hop makes IPv4-unicast MP route encoding eligible,
/// but does not amend RFC 4724's classic empty-UPDATE End-of-RIB marker.
#[tokio::test]
async fn mp_eor_ipv4_with_extended_next_hop_is_ignored() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_test_negotiated_session(&mut session, negotiated_session(65002, true));
    rfc7606_drain(&mut rib_rx);

    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::from_static(&[0x80, 15, 3, 0, 1, 1]),
            nlri: Bytes::new(),
        })
        .await;

    assert!(
        !session
            .received_eor_families
            .contains(&(Afi::Ipv4, Safi::Unicast)),
        "Extended Next Hop must not change IPv4's EoR marker"
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "IPv4 MP_UNREACH must not emit EndOfRib even with Extended Next Hop"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

fn ipv4_body_announce_update(prefixes: &[(Ipv4Addr, u8)]) -> UpdateMessage {
    let announced: Vec<Ipv4NlriEntry> = prefixes
        .iter()
        .map(|&(addr, len)| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(addr, len),
        })
        .collect();
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
    ];
    UpdateMessage::build(&announced, &[], &attrs, true, false, Ipv4UnicastMode::Body)
}

async fn establish_session_with_open_caps(
    session: &mut PeerSession,
    remote_asn: u32,
    capabilities: Vec<Capability>,
) {
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: u16::try_from(remote_asn).unwrap_or(23_456),
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities,
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
}

async fn make_ipv6_only_session(
    local_asn: u32,
    remote_asn: u32,
) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (mut session, mut rib_rx) = make_test_session_with_rib(local_asn, remote_asn);
    session.config.peer.families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.fsm = rustbgpd_fsm::Session::new(session.config.peer.clone());
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_session_with_open_caps(
        &mut session,
        remote_asn,
        vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: remote_asn },
        ],
    )
    .await;
    assert_eq!(session.negotiated_families(), &[(Afi::Ipv6, Safi::Unicast)]);
    rfc7606_drain(&mut rib_rx);
    (session, rib_rx)
}

/// RFC 4760 §8: classic IPv4 body NLRI on a session that did not negotiate
/// `(Ipv4, Unicast)` must be ignored with a bounded warning, never reach the
/// RIB or max-prefix accounting, and never reset the session.
#[test]
fn ipv4_body_nlri_on_ipv6_only_session_is_ignored_with_bounded_warning() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut session, mut rib_rx) = runtime.block_on(make_ipv6_only_session(65001, 65002));
    // Cap max_prefixes at 1 and send 2 IPv4 body prefixes: ignored body NLRI
    // must not enter known_prefixes or trigger max-prefix teardown.
    session.config.max_prefixes = Some(1);
    let update = ipv4_body_announce_update(&[
        (Ipv4Addr::new(203, 0, 113, 0), 24),
        (Ipv4Addr::new(198, 51, 100, 0), 24),
    ]);

    let first_logs = super::notification::capture_session_logs(|| {
        runtime.block_on(session.process_update(update.clone()));
    });
    assert!(
        rib_rx.try_recv().is_err(),
        "unnegotiated IPv4 body NLRI must not emit RoutesReceived"
    );
    assert!(
        session.known_paths.is_empty(),
        "unnegotiated IPv4 body NLRI must not be counted in max-prefix state"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert!(
        first_logs.iter().any(|fields| {
            fields
                .get("message")
                .is_some_and(|m| m.contains("Ignoring IPv4 body NLRI for non-negotiated"))
        }),
        "first unnegotiated IPv4 body UPDATE must log a warning: {first_logs:?}"
    );

    // 2nd UPDATE logs (power of two), 3rd UPDATE is suppressed by power-of-two bounding.
    let second_logs = super::notification::capture_session_logs(|| {
        runtime.block_on(session.process_update(update.clone()));
    });
    let third_logs = super::notification::capture_session_logs(|| {
        runtime.block_on(session.process_update(update));
    });
    assert!(
        second_logs.iter().any(|fields| {
            fields
                .get("message")
                .is_some_and(|m| m.contains("Ignoring IPv4 body NLRI for non-negotiated"))
        }),
        "2nd warning (power of two) must log: {second_logs:?}"
    );
    assert!(
        !third_logs.iter().any(|fields| {
            fields
                .get("message")
                .is_some_and(|m| m.contains("Ignoring IPv4 body NLRI for non-negotiated"))
        }),
        "3rd warning must be suppressed by bounded schedule: {third_logs:?}"
    );
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 4760 §8: classic IPv4 body withdrawals (both ordinary and via
/// treat-as-withdraw) on a session without `(Ipv4, Unicast)` negotiated must
/// be ignored and emit no `RoutesReceived`.
#[tokio::test]
async fn ipv4_body_withdrawal_on_ipv6_only_session_is_ignored() {
    let (mut session, mut rib_rx) = make_ipv6_only_session(65001, 65002).await;

    let withdraw = UpdateMessage::build(
        &[],
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(withdraw).await;
    assert!(
        rib_rx.try_recv().is_err(),
        "unnegotiated IPv4 body withdrawal must not emit RoutesReceived"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);

    // Malformed attribute triggering treat-as-withdraw with body announce + withdraw
    // must also emit nothing for unnegotiated IPv4.
    let malformed_update = UpdateMessage {
        withdrawn_routes: Bytes::from_static(&[24, 203, 0, 113]),
        path_attributes: Bytes::from_static(&[
            0x40, 0x01, 0x02, 0x00, 0x00, // malformed ORIGIN (treat-as-withdraw)
            0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFD, 0xEA, // AS_PATH [65002]
            0x40, 0x03, 0x04, 192, 0, 2, 1, // NEXT_HOP
        ]),
        nlri: Bytes::from_static(&[24, 198, 51, 100]),
    };
    session.process_update(malformed_update).await;
    assert!(
        rib_rx.try_recv().is_err(),
        "treat-as-withdraw for unnegotiated IPv4 body must not emit RoutesReceived"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 4724 §2 + RFC 4760 §8: an empty UPDATE is IPv4 unicast End-of-RIB only
/// when `(Ipv4, Unicast)` was negotiated; otherwise it is ignored while still
/// resetting the hold timer.
#[tokio::test(start_paused = true)]
async fn classic_empty_update_eor_on_ipv6_only_session_is_ignored_and_resets_hold_timer() {
    let (mut session, mut rib_rx) = make_ipv6_only_session(65001, 65002).await;
    let initial_hold_deadline = session.timers.hold.as_ref().unwrap().deadline();
    tokio::time::advance(Duration::from_secs(10)).await;

    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::new(),
            nlri: Bytes::new(),
        })
        .await;

    assert!(
        !session
            .received_eor_families
            .contains(&(Afi::Ipv4, Safi::Unicast)),
        "empty UPDATE on IPv6-only session must not record IPv4 unicast EoR"
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "empty UPDATE on IPv6-only session must not emit EndOfRib(1,1)"
    );
    assert!(
        session.timers.hold.as_ref().unwrap().deadline() > initial_hold_deadline,
        "ignored empty UPDATE must still reset the hold timer"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// Control: when `(Ipv4, Unicast)` is negotiated, classic IPv4 body NLRI and
/// empty-UPDATE End-of-RIB continue to install normally.
#[tokio::test]
async fn ipv4_body_nlri_and_eor_install_when_ipv4_unicast_negotiated() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);

    session
        .process_update(ipv4_body_announce_update(&[(
            Ipv4Addr::new(203, 0, 113, 0),
            24,
        )]))
        .await;
    match rib_rx.try_recv().expect("expected RoutesReceived") {
        RibUpdate::RoutesReceived { announced, .. } => {
            assert_eq!(announced.len(), 1);
            assert_eq!(
                announced[0].prefix,
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24))
            );
        }
        _ => panic!("expected RoutesReceived"),
    }

    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::new(),
            nlri: Bytes::new(),
        })
        .await;
    assert!(
        session
            .received_eor_families
            .contains(&(Afi::Ipv4, Safi::Unicast))
    );
    match rib_rx.try_recv().expect("expected EndOfRib") {
        RibUpdate::EndOfRib { afi, safi, .. } => {
            assert_eq!((afi, safi), (Afi::Ipv4, Safi::Unicast));
        }
        _ => panic!("expected EndOfRib"),
    }
}

/// Control: a capability-less legacy peer gets implicit `(Ipv4, Unicast)` from
/// `intersect_families` and still installs classic IPv4 body NLRI.
#[tokio::test]
async fn ipv4_body_nlri_installs_for_capabilityless_legacy_peer() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_session_with_open_caps(&mut session, 65002, Vec::new()).await;
    assert_eq!(session.negotiated_families(), &[(Afi::Ipv4, Safi::Unicast)]);
    rfc7606_drain(&mut rib_rx);

    let legacy_update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1)),
        ],
        false,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(legacy_update).await;
    match rib_rx.try_recv().expect("expected RoutesReceived") {
        RibUpdate::RoutesReceived { announced, .. } => {
            assert_eq!(announced.len(), 1);
            assert_eq!(
                announced[0].prefix,
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24))
            );
        }
        _ => panic!("expected RoutesReceived"),
    }
}

/// Control: a scoped link-local RFC 8950 session with `(Ipv4, Unicast)`
/// negotiated still accepts the classic empty-UPDATE End-of-RIB marker even
/// though classic IPv4 body NLRI is disallowed on scoped link-local peers.
#[tokio::test]
async fn scoped_link_local_rfc8950_session_still_accepts_classic_ipv4_eor() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    session.config.remote_addr = std::net::SocketAddr::new(session.peer_ip, 179);
    session.config.peer.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.fsm = rustbgpd_fsm::Session::new(session.config.peer.clone());
    assert!(
        session.is_scoped_link_local_peer(),
        "test fixture must exercise the scoped link-local path"
    );
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_session_with_open_caps(
        &mut session,
        65002,
        vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::MultiProtocol {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
            },
            Capability::ExtendedNextHop(vec![rustbgpd_wire::ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi: Safi::Unicast,
                next_hop_afi: Afi::Ipv6,
            }]),
            Capability::FourOctetAs { asn: 65002 },
        ],
    )
    .await;
    rfc7606_drain(&mut rib_rx);

    session
        .process_update(UpdateMessage {
            withdrawn_routes: Bytes::new(),
            path_attributes: Bytes::new(),
            nlri: Bytes::new(),
        })
        .await;
    assert!(
        session
            .received_eor_families
            .contains(&(Afi::Ipv4, Safi::Unicast)),
        "RFC 8950 scoped link-local session must accept classic IPv4 End-of-RIB"
    );
    match rib_rx.try_recv().expect("expected EndOfRib") {
        RibUpdate::EndOfRib { afi, safi, .. } => {
            assert_eq!((afi, safi), (Afi::Ipv4, Safi::Unicast));
        }
        _ => panic!("expected EndOfRib"),
    }
}

/// RFC 4760 section 3: `NEXT_HOP` is ignored in an UPDATE without classic IPv4
/// NLRI, whether it announces MP routes or only withdraws. An unusable address
/// there costs neither the routes nor the session.
#[tokio::test]
async fn unusable_next_hop_without_body_nlri_is_ignored() {
    let peer_v6: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    let net_v6 = "2001:db8:1::".parse().unwrap();
    let v4 = Ipv4NlriEntry {
        path_id: 0,
        prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
    };
    let v6 = rustbgpd_wire::NlriEntry {
        path_id: 0,
        prefix: Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(net_v6, 64)),
    };
    let update = |announced: &[Ipv4NlriEntry],
                  withdrawn: &[Ipv4NlriEntry],
                  next_hop: Ipv4Addr,
                  mp: Option<PathAttribute>| {
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(next_hop),
        ];
        attributes.extend(mp);
        UpdateMessage::build(
            announced,
            withdrawn,
            &attributes,
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    };
    let reach = || {
        Some(PathAttribute::MpReachNlri(Box::new(
            rustbgpd_wire::MpReachNlri::unicast(Afi::Ipv6, IpAddr::V6(peer_v6), vec![v6]),
        )))
    };
    let unreach = || {
        Some(PathAttribute::MpUnreachNlri(Box::new(
            rustbgpd_wire::MpUnreachNlri::unicast(Afi::Ipv6, vec![v6]),
        )))
    };
    let families = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let usable = Ipv4Addr::new(10, 0, 0, 2);
    let mut results = Vec::new();
    for next_hop in [
        usable,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::BROADCAST,
    ] {
        for (shape, setup, tested, routes) in [
            (
                "MP announcement",
                None,
                update(&[], &[], next_hop, reach()),
                1,
            ),
            (
                "MP withdrawal",
                Some(update(&[], &[], usable, reach())),
                update(&[], &[], next_hop, unreach()),
                0,
            ),
            (
                "classic withdrawal",
                Some(update(&[v4], &[], usable, None)),
                update(&[], &[v4], next_hop, None),
                0,
            ),
        ] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let (client, _server) = connected_stream_pair().await;
            session.test_install_stream(client);
            session.config.peer.families = families.to_vec();
            session.fsm = rustbgpd_fsm::Session::new(session.config.peer.clone());
            let mut caps = families
                .map(|(afi, safi)| Capability::MultiProtocol { afi, safi })
                .to_vec();
            caps.push(Capability::FourOctetAs { asn: 65002 });
            establish_session_with_open_caps(&mut session, 65002, caps).await;
            rfc7606_drain(&mut rib_rx);
            if let Some(setup) = setup {
                session.process_update(setup).await;
                assert_eq!(session.known_prefix_count(), 1, "{shape}: setup");
            }
            session.process_update(tested).await;
            let got = (
                session.fsm.state(),
                session.known_prefix_count(),
                malformed_cause_rows(&session),
            );
            if got != (SessionState::Established, routes, Vec::new()) {
                results.push((next_hop, shape, got));
            }
        }
    }
    assert!(results.is_empty(), "{results:#?}");
}

/// Regression: on an IPv6-only session under strict next-hop ownership, a
/// mixed UPDATE carrying negotiated `MP_REACH_NLRI` IPv6 (with the peer's own
/// IPv6 next hop) plus unnegotiated classic IPv4 body NLRI (with a foreign
/// `NEXT_HOP`) must still install the IPv6 route and ignore the IPv4 body.
#[tokio::test]
async fn ipv6_only_mixed_update_with_foreign_body_next_hop_installs_ipv6_route() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let peer_v6: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    session.peer_ip = IpAddr::V6(peer_v6);
    session.config.remote_addr = std::net::SocketAddr::new(session.peer_ip, 179);
    session.config.next_hop_ownership_strict_peer = true;
    session.config.peer.families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.fsm = rustbgpd_fsm::Session::new(session.config.peer.clone());
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_session_with_open_caps(
        &mut session,
        65002,
        vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: 65002 },
        ],
    )
    .await;
    rfc7606_drain(&mut rib_rx);

    let v6_prefix = rustbgpd_wire::Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64);
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mixed = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: v4_prefix,
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            // Foreign IPv4 NEXT_HOP (not peer_v6): must be ignored because
            // classic IPv4 body NLRI is unnegotiated on this IPv6-only session.
            PathAttribute::NextHop(Ipv4Addr::new(198, 51, 100, 99)),
            PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri::unicast(
                Afi::Ipv6,
                IpAddr::V6(peer_v6),
                vec![rustbgpd_wire::NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V6(v6_prefix),
                }],
            ))),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );

    session.process_update(mixed).await;

    match rib_rx
        .try_recv()
        .expect("expected RoutesReceived for IPv6 route")
    {
        RibUpdate::RoutesReceived { announced, .. } => {
            assert_eq!(
                announced.len(),
                1,
                "only the negotiated IPv6 route must install"
            );
            assert_eq!(announced[0].prefix, Prefix::V6(v6_prefix));
        }
        _ => panic!("expected RoutesReceived"),
    }
    assert_eq!(
        session.known_prefix_count(),
        1,
        "only the negotiated IPv6 prefix must be tracked (IPv4 body ignored)"
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 7606 §6: the malformed-UPDATE debug dump must capture the ENTIRE
/// UPDATE message (no truncation — the message is protocol-bounded) and
/// list the NLRI involved explicitly, with Add-Path path IDs and per
/// family, not just counts.
#[test]
fn malformed_update_dump_is_untruncated_and_enumerates_nlri() {
    // Body NLRI: 80 Add-Path IPv4 announcements (8 bytes each = 640 B,
    // past the old 512-byte per-section hex cap).
    let mut nlri = Vec::new();
    for i in 0..80u32 {
        nlri.extend_from_slice(&(i + 1).to_be_bytes()); // path ID
        nlri.push(24);
        #[expect(clippy::cast_possible_truncation, reason = "i < 80")]
        nlri.extend_from_slice(&[10, 0, i as u8]);
    }
    // One Add-Path withdrawn route: path ID 7, 192.0.2.0/24.
    let mut withdrawn = Vec::new();
    withdrawn.extend_from_slice(&7u32.to_be_bytes());
    withdrawn.push(24);
    withdrawn.extend_from_slice(&[192, 0, 2]);
    // Attributes: a malformed ORIGIN (length 2 — §7.1 treat-as-withdraw),
    // a valid AS_PATH and NEXT_HOP, and a valid MP_UNREACH_NLRI carrying
    // an IPv6 withdrawal so a second family is involved.
    let attrs: Vec<u8> = [
        &[0x40, 0x01, 0x02, 0x00, 0x00][..], // ORIGIN, bad length
        &[0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xFD, 0xE8], // AS_PATH seq [65000]
        &[0x40, 0x03, 0x04, 192, 0, 2, 1],   // NEXT_HOP
        &[
            0x80, 0x0F, 0x08, 0x00, 0x02, 0x01, 32, 0x20, 0x01, 0x0D, 0xB8,
        ], // MP_UNREACH 2001:db8::/32
    ]
    .concat();
    let update = rustbgpd_wire::UpdateMessage {
        withdrawn_routes: Bytes::from(withdrawn),
        path_attributes: Bytes::from(attrs),
        nlri: Bytes::from(nlri),
    };
    let revised = update
        .parse_revised(true, false, true, &[])
        .expect("revised parse recovers the malformed ORIGIN");
    assert!(
        !revised.malformed.is_empty(),
        "the malformed ORIGIN must be recovered, not dropped silently"
    );

    // (a) The full-message hex covers every byte and carries no
    // truncation marker.
    let hex = super::inbound::full_update_hex(&update);
    assert_eq!(
        hex.len(),
        update.encoded_len() * 2,
        "every byte of the UPDATE is hex-dumped"
    );
    assert!(!hex.contains('…'), "no truncation marker");
    assert!(
        hex.ends_with("00000050180a004f"),
        "the final NLRI entry (path ID 80, 10.0.79.0/24) is present past \
         the old 512-byte cap; got tail {}",
        &hex[hex.len() - 20..]
    );

    // (b) Every involved NLRI is enumerated: per family, with path IDs.
    let listed = super::inbound::involved_nlri(&revised.update);
    assert!(
        listed.contains("ipv4_unicast_announced"),
        "family label present: {listed}"
    );
    assert!(
        listed.contains("10.0.0.0/24 path-id 1"),
        "first announcement with path ID: {listed}"
    );
    assert!(
        listed.contains("10.0.79.0/24 path-id 80"),
        "last announcement (beyond the old cap) with path ID: {listed}"
    );
    assert!(
        listed.contains("ipv4_unicast_withdrawn") && listed.contains("192.0.2.0/24 path-id 7"),
        "withdrawal enumerated: {listed}"
    );
    assert!(
        listed.contains("ipv6_unicast_withdrawn") && listed.contains("2001:db8::/32"),
        "MP family withdrawal enumerated: {listed}"
    );
}

/// ORIGIN, an `AS_SEQUENCE` of `hops` copies of AS 65002 (four-octet), and
/// `NEXT_HOP`, for exercising the `max_as_path_length` ceiling.
fn as_path_attr_bytes(hops: u8) -> Vec<u8> {
    let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN = IGP
    attrs.extend([0x40, 2, 2 + 4 * hops, 2, hops]);
    for _ in 0..hops {
        attrs.extend([0, 0, 0xFD, 0xEA]);
    }
    attrs.extend([0x40, 3, 4, 10, 0, 0, 2]); // NEXT_HOP 10.0.0.2
    attrs
}

/// `max_as_path_length`: a path exactly at the ceiling is accepted; one
/// element over takes the RFC 7606 treat-as-withdraw path — the replacement
/// is withdrawn, the session stays Established, and the disposition metric
/// records exactly one `treat_as_withdraw` row.
#[tokio::test]
async fn as_path_ceiling_withdraws_route_and_keeps_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.max_as_path_length = 3;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session
        .process_update(rfc7606_update(as_path_attr_bytes(3), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected the at-ceiling path to be accepted");
    };
    assert_eq!(announced.len(), 1);
    assert_single_malformed_disposition(&session, "none");

    session
        .process_update(rfc7606_update(as_path_attr_bytes(4), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected treat-as-withdraw RoutesReceived");
    };
    assert!(
        announced.is_empty(),
        "a path over the ceiling must not admit any announcement"
    );
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "the ceiling must keep the session Established"
    );
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
    assert_eq!(
        malformed_cause_rows(&session),
        vec![(
            "2".into(),
            "as_path_limit".into(),
            "treat_as_withdraw".into(),
            1.0
        )]
    );
}

#[tokio::test]
async fn srv6_service_malformed_vpn_replacement_withdraws_and_recovers() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let mut negotiated = session.negotiated.as_deref().unwrap().clone();
        negotiated.negotiated_families.push((afi, Safi::MplsVpn));
        session.negotiated = Some(Arc::new(negotiated));
        rfc7606_drain(&mut rib_rx);
        let mut route = make_vpn_rib_route(3);
        if afi == Afi::Ipv6 {
            route.nlri.prefix = VpnPrefix::v6("2001:db8:100::".parse().unwrap(), 48).unwrap();
            route.next_hop = "2001:db8::2".parse().unwrap();
        }
        let key = route.key();
        let mut attrs = route.attributes.to_vec();
        attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi,
            safi: Safi::MplsVpn,
            next_hop: route.next_hop,
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![rustbgpd_wire::VpnNlriEntry {
                path_id: 0,
                nlri: route.nlri,
            }],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
        let clean = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach);
        session.process_update(clean.clone()).await;
        let RibUpdate::VpnRoutesReceived {
            announced: vpn_announced,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("expected clean VPN announcement");
        };
        assert_eq!(vpn_announced.len(), 1);
        assert!(session.known_vpn.contains(&key));
        assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(1.0));
        let mut malformed = clean.clone();
        let mut bytes = clean.path_attributes.to_vec();
        // L3 Service reserved byte followed by an undersized SID Information sub-TLV.
        bytes.extend([0xc0, 40, 7, 5, 0, 4, 0, 1, 0, 0]);
        malformed.path_attributes = Bytes::from(bytes);
        session.process_update(malformed).await;
        let RibUpdate::VpnRoutesReceived {
            announced: vpn_announced,
            withdrawn: vpn_withdrawn,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("expected VPN withdrawal");
        };
        assert!(vpn_announced.is_empty());
        assert_eq!(vpn_withdrawn, vec![key.clone()]);
        assert!(!session.known_vpn.contains(&key));
        assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(0.0));
        assert_single_malformed_disposition(&session, "treat_as_withdraw");
        assert_eq!(session.fsm.state(), SessionState::Established);
        session.process_update(clean).await;
        let RibUpdate::VpnRoutesReceived {
            announced: vpn_announced,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("expected recovered VPN announcement");
        };
        assert_eq!(vpn_announced.len(), 1);
        assert!(session.known_vpn.contains(&key));
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
}

#[tokio::test]
async fn srv6_service_without_usable_nlri_resets_session() {
    for malformed_mp in [false, true] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        let mut attrs = rfc7606_attr_bytes(&[0xc0, 40, 3, 5, 0, 0]);
        if malformed_mp {
            attrs.extend([0x80, 14, 2, 0, 1]);
        }
        let prefixes = if malformed_mp {
            vec![Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)]
        } else {
            vec![]
        };
        session
            .process_update(rfc7606_update(attrs, &prefixes))
            .await;
        assert_ne!(session.fsm.state(), SessionState::Established);
        assert_single_malformed_disposition(&session, "session_reset");
        while let Ok(message) = rib_rx.try_recv() {
            assert!(!matches!(message, RibUpdate::RoutesReceived { .. }));
        }
        let notification = read_until_notification(&mut server).await;
        assert_eq!(
            notification.code,
            rustbgpd_wire::notification::NotificationCode::UpdateMessage
        );
        assert_eq!(
            notification.subcode,
            rustbgpd_wire::notification::update_subcode::ATTRIBUTE_LENGTH_ERROR
        );
    }
}

#[tokio::test]
async fn srv6_service_generic_prefix_sid_failure_still_discards_only_attribute() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    // Invalid Label-Index followed by a structurally valid L3 Service TLV.
    let attrs = rfc7606_attr_bytes(&[0xc0, 40, 7, 1, 0, 0, 5, 0, 1, 0]);
    session
        .process_update(rfc7606_update(attrs, &[prefix]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected accepted route without malformed generic Prefix-SID");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(withdrawn.len(), 0);
    assert!(
        announced[0]
            .attributes
            .iter()
            .all(|attr| attr.type_code() != 40)
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "attribute_discard");
}

/// IPv4-unicast `MP_REACH_NLRI` next-hop boundary. RFC 4760 permits a
/// 4-octet IPv4 next hop for AFI 1 / SAFI 1 on any session that negotiated
/// the family. RFC 8950 §3 adds the 16/32-octet IPv6 forms, which §4 makes
/// conditional on Extended Next Hop. Without it that length is not the one
/// expected, so the `MP_REACH_NLRI` is malformed (RFC 7606 §7.11): the
/// session resets with UPDATE Message Error / Optional Attribute Error
/// carrying the attribute as received (RFC 4271 §6.3, RFC 4760 §7).
#[tokio::test]
async fn ipv4_mp_reach_next_hop_length_boundary() {
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
    let mut nh32 = global.octets().to_vec();
    nh32.extend_from_slice(&link_local.octets());
    let cases: [(Vec<u8>, IpAddr); 3] = [
        (vec![10, 0, 0, 2], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        (global.octets().to_vec(), IpAddr::V6(global)),
        (nh32, IpAddr::V6(global)),
    ];
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    for (next_hop, expected_next_hop) in cases {
        for extended_nexthop in [false, true] {
            let case = format!("NH-Len={} ENH={extended_nexthop}", next_hop.len());
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let (client, mut server) = connected_stream_pair().await;
            session.test_install_stream(client);
            establish_test_session(&mut session, 65002).await;
            install_test_negotiated_session(
                &mut session,
                negotiated_session(65002, extended_nexthop),
            );
            rfc7606_drain(&mut rib_rx);

            let mut mp_reach = vec![0x80, 14, 0, 0, 1, 1];
            mp_reach.push(u8::try_from(next_hop.len()).unwrap());
            mp_reach.extend_from_slice(&next_hop);
            mp_reach.extend([0, 24, 203, 0, 113]); // reserved, 203.0.113.0/24
            mp_reach[2] = u8::try_from(mp_reach.len() - 3).unwrap();
            let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN = IGP
            attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]); // AS_PATH [65002]
            attrs.extend_from_slice(&mp_reach);
            session
                .process_update(UpdateMessage {
                    withdrawn_routes: Bytes::new(),
                    path_attributes: Bytes::from(attrs),
                    nlri: Bytes::new(),
                })
                .await;

            if next_hop.len() == 4 || extended_nexthop {
                let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
                    panic!("{case}: expected the MP announcement");
                };
                assert_eq!(announced.len(), 1, "{case}");
                assert_eq!(announced[0].prefix, Prefix::V4(prefix), "{case}");
                assert_eq!(announced[0].next_hop, expected_next_hop, "{case}");
                assert_eq!(
                    announced[0].link_local_next_hop,
                    (next_hop.len() == 32).then_some(link_local),
                    "{case}"
                );
                assert_eq!(session.fsm.state(), SessionState::Established, "{case}");
                assert_eq!(
                    session.config.neighbor_counters.notifications_sent(),
                    0,
                    "{case}"
                );
                assert!(malformed_cause_rows(&session).is_empty(), "{case}");
            } else {
                assert_ne!(
                    session.fsm.state(),
                    SessionState::Established,
                    "{case}: the session must leave Established"
                );
                while let Ok(message) = rib_rx.try_recv() {
                    assert!(
                        !matches!(message, RibUpdate::RoutesReceived { .. }),
                        "{case}: no route may reach the RIB"
                    );
                }
                assert_single_malformed_disposition(&session, "session_reset");
                let notification = read_until_notification(&mut server).await;
                assert_eq!(
                    notification.code,
                    rustbgpd_wire::notification::NotificationCode::UpdateMessage,
                    "{case}"
                );
                assert_eq!(
                    notification.subcode,
                    rustbgpd_wire::notification::update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                    "{case}"
                );
                assert_eq!(
                    notification.data.as_ref(),
                    mp_reach,
                    "{case}: NOTIFICATION data must be the attribute as received"
                );
            }
        }
    }
}

/// Labeled-IPv4 (AFI 1 / SAFI 4) `MP_REACH_NLRI` next-hop boundary, the
/// same rule as IPv4 unicast above. RFC 8950 §3 lists SAFI 4 among the
/// families whose 16/32-octet IPv6 next hop needs `<1,4,2>`; without it that
/// length is not the one expected (RFC 7606 §7.11), so the session resets
/// with UPDATE Message Error / Optional Attribute Error carrying the
/// attribute as received. `<1,1,2>` for IPv4 unicast does not stand in for
/// `<1,4,2>`. A 4-octet next hop needs only the family.
#[tokio::test]
async fn labeled_ipv4_mp_reach_next_hop_length_boundary() {
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut nh32 = global.octets().to_vec();
    nh32.extend_from_slice(&"fe80::1".parse::<Ipv6Addr>().unwrap().octets());
    let cases: [(Vec<u8>, IpAddr); 3] = [
        (vec![10, 0, 0, 2], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        (global.octets().to_vec(), IpAddr::V6(global)),
        (nh32, IpAddr::V6(global)),
    ];
    // (unicast <1,1,2>, labeled <1,4,2>)
    for (unicast_enhe, labeled_enhe) in [(false, false), (true, false), (false, true)] {
        for (next_hop, expected_next_hop) in &cases {
            let case = format!(
                "NH-Len={} <1,1,2>={unicast_enhe} <1,4,2>={labeled_enhe}",
                next_hop.len()
            );
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let (client, mut server) = connected_stream_pair().await;
            session.test_install_stream(client);
            establish_test_session(&mut session, 65002).await;
            let mut negotiated = negotiated_session(65002, unicast_enhe);
            negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::LabeledUnicast)];
            if labeled_enhe {
                negotiated
                    .extended_nexthop_families
                    .insert((Afi::Ipv4, Safi::LabeledUnicast), Afi::Ipv6);
            }
            install_test_negotiated_session(&mut session, negotiated);
            rfc7606_drain(&mut rib_rx);

            let mut mp_reach = vec![0x80, 14, 0, 0, 1, 4];
            mp_reach.push(u8::try_from(next_hop.len()).unwrap());
            mp_reach.extend_from_slice(next_hop);
            // reserved; 48 bits = label 100 (bottom of stack) + 203.0.113.0/24
            mp_reach.extend([0, 48, 0x00, 0x06, 0x41, 203, 0, 113]);
            mp_reach[2] = u8::try_from(mp_reach.len() - 3).unwrap();
            let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN = IGP
            attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]); // AS_PATH [65002]
            attrs.extend_from_slice(&mp_reach);
            session
                .process_update(UpdateMessage {
                    withdrawn_routes: Bytes::new(),
                    path_attributes: Bytes::from(attrs),
                    nlri: Bytes::new(),
                })
                .await;

            if next_hop.len() == 4 || labeled_enhe {
                let RibUpdate::LabeledRoutesReceived { announced, .. } = rib_rx.try_recv().unwrap()
                else {
                    panic!("{case}: expected the labeled announcement");
                };
                assert_eq!(announced.len(), 1, "{case}");
                assert_eq!(
                    announced[0].nlri.prefix,
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                    "{case}"
                );
                assert_eq!(announced[0].next_hop, *expected_next_hop, "{case}");
                assert_eq!(session.fsm.state(), SessionState::Established, "{case}");
                assert_eq!(
                    session.config.neighbor_counters.notifications_sent(),
                    0,
                    "{case}"
                );
                assert!(malformed_cause_rows(&session).is_empty(), "{case}");
            } else {
                assert_ne!(
                    session.fsm.state(),
                    SessionState::Established,
                    "{case}: the session must leave Established"
                );
                while let Ok(message) = rib_rx.try_recv() {
                    assert!(
                        !matches!(message, RibUpdate::LabeledRoutesReceived { .. }),
                        "{case}: no route may reach the RIB"
                    );
                }
                assert_single_malformed_disposition(&session, "session_reset");
                let notification = read_until_notification(&mut server).await;
                assert_eq!(
                    notification.code,
                    rustbgpd_wire::notification::NotificationCode::UpdateMessage,
                    "{case}"
                );
                assert_eq!(
                    notification.subcode,
                    rustbgpd_wire::notification::update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
                    "{case}"
                );
                assert_eq!(
                    notification.data.as_ref(),
                    mp_reach,
                    "{case}: NOTIFICATION data must be the attribute as received"
                );
            }
        }
    }
}

/// RFC 4271 §6.3: an Invalid `NEXT_HOP` NOTIFICATION carries the entire
/// erroneous attribute, not just its address octets. Only a next hop in
/// `MP_REACH_NLRI` can reset the session: `NEXT_HOP` itself is checked only
/// beside classic IPv4 NLRI, which is then treated as withdrawn.
#[tokio::test]
async fn invalid_mp_next_hop_notification_carries_the_received_attribute() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let attrs = [
        0x40, 1, 1, 0, // ORIGIN
        0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA, // AS_PATH
        // Extended-length MP_REACH_NLRI with next hop 0.0.0.0 and no NLRI: the
        // received header differs from the canonical attribute a validator
        // would synthesize.
        0x90, 14, 0, 9, 0, 1, 1, 4, 0, 0, 0, 0, 0,
    ];
    session
        .process_update(rfc7606_update(attrs.to_vec(), &[]))
        .await;
    assert_ne!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "session_reset");
    let notification = read_until_notification(&mut server).await;
    assert_eq!(
        notification.code,
        rustbgpd_wire::notification::NotificationCode::UpdateMessage
    );
    assert_eq!(
        notification.subcode,
        rustbgpd_wire::notification::update_subcode::INVALID_NEXT_HOP
    );
    assert_eq!(
        notification.data.as_ref(),
        &attrs[13..],
        "notification data must be the received MP_REACH_NLRI attribute"
    );
}

/// A malformed PMSI Tunnel value with no reachable NLRI escalates to session
/// reset with the attribute's own length or optional-value error and bytes.
#[tokio::test]
async fn malformed_pmsi_without_nlri_sends_a_typed_attribute_error() {
    for (value, subcode) in [
        (
            &[0xc0, 22, 4, 0, 6, 0, 0][..],
            rustbgpd_wire::notification::update_subcode::ATTRIBUTE_LENGTH_ERROR,
        ),
        (
            &[0xc0, 22, 5, 0, 0x09, 0, 0, 0][..],
            rustbgpd_wire::notification::update_subcode::OPTIONAL_ATTRIBUTE_ERROR,
        ),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        session
            .process_update(rfc7606_update(value.to_vec(), &[]))
            .await;
        assert_ne!(session.fsm.state(), SessionState::Established);
        assert_single_malformed_disposition(&session, "session_reset");
        let notification = read_until_notification(&mut server).await;
        assert_eq!(
            notification.code,
            rustbgpd_wire::notification::NotificationCode::UpdateMessage
        );
        assert_eq!(notification.subcode, subcode);
        assert_eq!(notification.data.as_ref(), value);
    }
}

pub(super) fn malformed_cause_rows(session: &PeerSession) -> Vec<(String, String, String, f64)> {
    let mut rows: Vec<_> = counter_samples(&session.metrics, "bgp_update_malformed_causes_total")
        .into_iter()
        .filter(|(labels, _)| labels.get("peer") == Some(&session.peer_label))
        .map(|(labels, value)| {
            (
                labels["type_code"].clone(),
                labels["reason"].clone(),
                labels["disposition"].clone(),
                value,
            )
        })
        .collect();
    rows.sort_by(|a, b| (&a.0, &a.1, &a.2).cmp(&(&b.0, &b.1, &b.2)));
    rows
}

#[tokio::test]
async fn malformed_causes_aggregator_and_first_as_use_one_final_disposition() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session
        .process_update(aspa_first_as_update(prefix, 65002, true))
        .await;
    assert_eq!(malformed_cause_rows(&session).len(), 0);
    rfc7606_drain(&mut rib_rx);
    let mut replacement = aspa_first_as_update(prefix, 65003, true);
    let mut attributes = replacement.path_attributes.to_vec();
    attributes.extend([0xC0, 7, 5, 0, 0, 0xFD, 0xEA, 1]);
    replacement.path_attributes = Bytes::from(attributes);
    session.process_update(replacement).await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().unwrap()
    else {
        panic!("expected replacement withdrawal");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert!(rib_rx.try_recv().is_err());
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
    assert_eq!(
        malformed_cause_rows(&session),
        vec![
            (
                "2".into(),
                "aspa_first_as_mismatch".into(),
                "treat_as_withdraw".into(),
                1.0
            ),
            (
                "7".into(),
                "attribute_length".into(),
                "treat_as_withdraw".into(),
                1.0
            ),
        ]
    );
}

#[tokio::test]
async fn malformed_causes_as_sets_do_not_hide_independent_errors() {
    for four_octet_as in [false, true] {
        for type_code in [2, 17] {
            for segment_type in [1, 4] {
                for extra_error in [0, 1, 2, 3] {
                    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
                    let (client, _server) = connected_stream_pair().await;
                    session.test_install_stream(client);
                    establish_test_session(&mut session, 65002).await;
                    rfc7606_drain(&mut rib_rx);
                    let mut negotiated = negotiated_session(65002, false);
                    negotiated.four_octet_as = four_octet_as;
                    install_test_negotiated_session(&mut session, negotiated);
                    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
                    let mut update = aspa_first_as_update(prefix, 65002, four_octet_as);
                    let mut attributes = if type_code == 2 {
                        vec![0x40, 1, 1, 0, 0x40, 3, 4, 10, 0, 0, 2]
                    } else {
                        update.path_attributes.to_vec()
                    };
                    let wide = four_octet_as || type_code == 17;
                    let segment_len = if wide { 6 } else { 4 };
                    let extra_len = match extra_error {
                        2 => 2,
                        3 => segment_len,
                        _ => 0,
                    };
                    attributes.extend([
                        if type_code == 2 { 0x40 } else { 0xC0 },
                        type_code,
                        segment_len + extra_len,
                        segment_type,
                        1,
                    ]);
                    if wide {
                        attributes.extend([0, 0]);
                    }
                    attributes.extend([0xFD, 0xEA]);
                    if extra_error == 2 {
                        attributes.extend([2, 1]); // Truncated following AS_SEQUENCE.
                    }
                    if extra_error == 3 {
                        attributes.extend([2, 1, 0, 0]); // Following AS_SEQUENCE with AS 0.
                        if wide {
                            attributes.extend([0, 0]);
                        }
                    }
                    if extra_error == 1 {
                        attributes.extend([0x80, 4, 3, 0, 0, 1]);
                    }
                    update.path_attributes = Bytes::from(attributes);
                    session.process_update(update).await;
                    assert_eq!(session.fsm.state(), SessionState::Established);
                    assert_single_malformed_disposition(&session, "treat_as_withdraw");
                    let rows = malformed_cause_rows(&session);
                    let prohibited = rows
                        .iter()
                        .find(|row| row.0 == type_code.to_string() && row.1 == "as_set_prohibited")
                        .expect("prohibited segment cause");
                    assert!(
                        (prohibited.3 - 1.0).abs() < f64::EPSILON,
                        "one AS-set cause per attribute occurrence: {rows:?}"
                    );
                    assert!(rows.iter().all(|row| row.2 == "treat_as_withdraw"));
                    let novel: Vec<_> = rows
                        .iter()
                        .filter(|row| row.1 != "as_set_prohibited")
                        .collect();
                    if extra_error != 0 {
                        assert_eq!(
                            novel.len(),
                            1,
                            "{four_octet_as}/{type_code}/{segment_type}: {rows:?}"
                        );
                        let expected_type = if extra_error == 1 { 4 } else { type_code };
                        let expected_reason = if extra_error == 1 {
                            "attribute_length"
                        } else {
                            "malformed_as_path"
                        };
                        assert_eq!(novel[0].0, expected_type.to_string());
                        assert_eq!(novel[0].1, expected_reason);
                    } else {
                        assert!(
                            novel.is_empty(),
                            "{four_octet_as}/{type_code}/{segment_type}: {rows:?}"
                        );
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn malformed_frame_counts_internal_update_lengths_but_not_bad_headers() {
    for (marker, withdrawn, attributes) in [(0, 0, 1), (0xff, 0, 1), (0xff, 3, 0)] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        session.read_buf.buf.extend_from_slice(&[marker; 16]);
        session
            .read_buf
            .buf
            .extend_from_slice(&[0, 23, 2, 0, withdrawn, 0, attributes]);
        session.process_read_buffer().await;
        assert_eq!(session.fsm.state(), SessionState::Idle);
        let notification = read_until_notification(&mut server).await;
        assert_eq!(notification.subcode, 1);
        assert!(
            !counter_samples(&session.metrics, "bgp_messages_received_total")
                .iter()
                .any(|(labels, value)| labels["type"] == "update" && *value > 0.0)
        );
        if marker == 0 {
            assert_eq!(notification.code, NotificationCode::MessageHeader);
            assert_single_malformed_disposition(&session, "none");
            assert_eq!(malformed_cause_rows(&session), Vec::new());
        } else {
            assert_eq!(notification.code, NotificationCode::UpdateMessage);
            assert_single_malformed_disposition(&session, "session_reset");
            assert_eq!(
                malformed_cause_rows(&session),
                vec![(
                    "none".into(),
                    "attribute_list".into(),
                    "session_reset".into(),
                    1.0
                )]
            );
        }
    }
}

#[tokio::test]
async fn malformed_causes_cover_fatal_and_semantic_context() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    for (attributes, nlri, type_code, reason, disposition) in [
        (
            rfc7606_attr_bytes(&[0xC0, 7, 5, 0, 0, 0xFD, 0xEA, 1]),
            vec![prefix],
            "7",
            "attribute_length",
            "attribute_discard",
        ),
        (
            rfc7606_attr_bytes(&[0x80, 4, 3, 0, 0, 1]),
            vec![],
            "4",
            "attribute_length",
            "session_reset",
        ),
        (
            rfc7606_attr_bytes(&[0x80, 14]),
            vec![prefix],
            "14",
            "optional_attribute",
            "session_reset",
        ),
        (
            rfc7606_attr_bytes(&[0x80, 15]),
            vec![prefix],
            "15",
            "optional_attribute",
            "session_reset",
        ),
        (
            rfc7606_attr_bytes(&[0x80]),
            vec![prefix],
            "none",
            "attribute_list",
            "treat_as_withdraw",
        ),
        (
            vec![0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA, 0x40, 3, 4, 10, 0, 0, 2],
            vec![prefix],
            "1",
            "missing_well_known",
            "treat_as_withdraw",
        ),
        (
            vec![
                0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA, 0x40, 3, 4, 0, 0, 0, 0,
            ],
            vec![prefix],
            "3",
            "invalid_next_hop",
            "treat_as_withdraw",
        ),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        session
            .process_update(rfc7606_update(attributes, &nlri))
            .await;
        assert_single_malformed_disposition(&session, disposition);
        assert_eq!(
            malformed_cause_rows(&session),
            vec![(type_code.into(), reason.into(), disposition.into(), 1.0)]
        );
    }
}

#[tokio::test]
async fn malformed_causes_preserve_novel_as_path_errors_and_type_zero() {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    for (path, expected_reason) in [
        (vec![0xC0, 2, 6, 1, 1, 0, 0, 0xFD, 0xEA], "attribute_flags"),
        (vec![0x40, 2, 6, 1, 1, 0, 0, 0, 0], "malformed_as_path"),
        (
            vec![0x40, 2, 8, 1, 1, 0, 0, 0xFD, 0xEA, 2, 1],
            "malformed_as_path",
        ),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        let mut attributes = vec![0x40, 1, 1, 0, 0x40, 3, 4, 10, 0, 0, 2];
        attributes.extend(path);
        session
            .process_update(rfc7606_update(attributes, &[prefix]))
            .await;
        let rows = malformed_cause_rows(&session);
        assert!(
            rows.iter()
                .any(|row| row.0 == "2" && row.1 == "as_set_prohibited")
        );
        assert!(
            rows.iter()
                .any(|row| row.0 == "2" && row.1 == expected_reason),
            "{rows:?}"
        );
        assert_single_malformed_disposition(&session, "treat_as_withdraw");
    }
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[0x40, 0, 0]), &[prefix]))
        .await;
    assert_eq!(
        malformed_cause_rows(&session),
        vec![(
            "other".into(),
            "unrecognized_well_known".into(),
            "treat_as_withdraw".into(),
            1.0
        )]
    );
}

/// RFC 7606 treat-as-withdraw keeps the withdrawals of the UPDATE; a lost
/// `FlowSpec` withdrawal would keep a traffic filter installed.
#[tokio::test]
async fn treat_as_withdraw_applies_a_flowspec_withdrawal() {
    let rule = FlowSpecRule {
        components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: 6,
        }])],
    };
    let key = FlowSpecKey {
        afi: Afi::Ipv4,
        rd: None,
        rule: rule.clone(),
    };
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec)];
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    session.known_flowspec.insert(key.clone());

    let mut unreach = empty_nonunicast_unreach(Afi::Ipv4, Safi::FlowSpec);
    unreach.flowspec_withdrawn = vec![rule];
    // Our own AS in the path makes the whole UPDATE a withdrawal.
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65001])],
        }),
        PathAttribute::MpUnreachNlri(Box::new(unreach)),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
    session.process_update(update).await;

    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { flowspec_withdrawn, .. }) if flowspec_withdrawn == [key]
    ));
    assert!(session.known_flowspec.is_empty());
    assert_eq!(session.fsm.state(), SessionState::Established);
}

#[tokio::test]
async fn strict_ownership_mixed_update_withdraws_prior_ipv6_route() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let peer_v6: std::net::Ipv6Addr = "2001:db8::2".parse().unwrap();
    session.peer_ip = IpAddr::V6(peer_v6);
    session.config.remote_addr = std::net::SocketAddr::new(session.peer_ip, 179);
    session.config.next_hop_ownership_strict_peer = true;
    session.config.route_server_client = true;
    install_dual_stack_session(&mut session, false);
    let prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:1::".parse().unwrap(),
        64,
    ));
    for mixed in [false, true] {
        let mut body = vec![];
        let mut attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri::unicast(
                Afi::Ipv6,
                IpAddr::V6(peer_v6),
                vec![rustbgpd_wire::NlriEntry { path_id: 0, prefix }],
            ))),
        ];
        if mixed {
            body.push(Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            });
            attrs.push(PathAttribute::NextHop(Ipv4Addr::new(198, 51, 100, 99)));
        }
        session
            .process_update(UpdateMessage::build(
                &body,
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
        } = rib_rx.try_recv().unwrap()
        else {
            panic!()
        };
        if mixed {
            assert!(announced.is_empty());
            assert_eq!(withdrawn, vec![(prefix, 0)]);
        } else {
            assert_eq!(announced.len(), 1);
            assert_eq!(announced[0].prefix, prefix);
        }
    }
}
