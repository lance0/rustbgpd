use super::next_hop::attribute_values;
use super::notification::capture_session_logs_with_attribute_debug;
use super::*;

const LS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
const HOP: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
const OPAQUE: &[u8] = &[0xfd, 0xe8, 0, 1, 0xaa];

fn ls_update(code: u8, nlri: &[u8], attr: Option<&[u8]>) -> UpdateMessage {
    let mut mp = vec![0x40, 4, 71];
    if code == 14 {
        mp.push(16);
        mp.extend(HOP.octets());
        mp.push(0);
    }
    mp.extend_from_slice(nlri);
    let mut attrs = vec![0x80, code, u8::try_from(mp.len()).unwrap()];
    attrs.extend(mp);
    if code == 14 {
        attrs.extend(rfc7606_attr_bytes(&[]));
    }
    if let Some(value) = attr {
        attrs.extend([0x80, 29, u8::try_from(value.len()).unwrap()]);
        attrs.extend_from_slice(value);
    }
    rfc7606_update(attrs, &[])
}

async fn ls_receiver(mixed: bool) -> (PeerSession, TcpStream, mpsc::Receiver<RibUpdate>) {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![LS];
    if mixed {
        negotiated
            .negotiated_families
            .push((Afi::Ipv4, Safi::Unicast));
    }
    install_test_negotiated_session(&mut session, negotiated);
    (session, server, rib)
}

async fn assert_fatal(update: UpdateMessage, mixed: bool) {
    let (mut session, mut wire, mut rib) = ls_receiver(mixed).await;
    session.process_update(update).await;
    assert_ne!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "session_reset");
    while let Ok(msg) = rib.try_recv() {
        assert!(!matches!(
            msg,
            RibUpdate::BgpLsRoutesReceived { .. } | RibUpdate::RoutesReceived { .. }
        ));
    }
    let notification =
        tokio::time::timeout(Duration::from_secs(1), read_until_notification(&mut wire))
            .await
            .expect("missing UPDATE error notification");
    assert_eq!(
        notification.code,
        rustbgpd_wire::notification::NotificationCode::UpdateMessage
    );
}

#[tokio::test]
async fn rfc_rule_bgpls_unrecoverable_lengths_reset() {
    for mixed in [false, true] {
        assert_fatal(ls_update(14, &[0xfd, 0xe8, 0, 2, 0xaa], None), mixed).await;
        // Attribute 29 runs off the end before any MP_REACH is visible.
        assert_fatal(rfc7606_update(vec![0x80, 29, 5, 4, 0, 0, 1], &[]), mixed).await;
    }
}

#[tokio::test]
async fn rfc_rule_bgpls_no_partial_mp_lists() {
    for code in [14, 15] {
        let mut bytes = OPAQUE.to_vec();
        bytes.push(0xff);
        assert_fatal(ls_update(code, &bytes, None), true).await;
    }
}

#[test]
fn rfc_rule_bgpls_syntax_logs_and_whole_attribute_discard() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut session, _wire, mut rib) = runtime.block_on(ls_receiver(false));
    let peer = session.peer_label.clone();
    let events = capture_session_logs_with_attribute_debug(true, || {
        // Descending descriptor types make just this Node unusable.
        let node = [
            0, 1, 0, 17, 2, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0,
        ];
        runtime.block_on(session.process_update(ls_update(14, &node, None)));
        // Complete Node Flags followed by an overrun Metric, within an
        // intact 29. Neither the good TLV nor the broken one may survive.
        let value = [4, 0, 0, 1, 0x80, 4, 0x47, 0, 4, 0, 0, 7];
        for _ in 0..2 {
            runtime.block_on(session.process_update(ls_update(14, OPAQUE, Some(&value))));
            let RibUpdate::BgpLsRoutesReceived { announced, .. } = rib.try_recv().unwrap() else {
                panic!("missing valid LS announcement");
            };
            assert_eq!(announced.len(), 1);
            assert_eq!(announced[0].nlri.payload.as_ref(), &[0xaa]);
            assert!(announced[0].attributes.iter().all(|a| a.type_code() != 29));
            assert_eq!(session.fsm.state(), SessionState::Established);
        }
        runtime.block_on(session.process_update(ls_update(14, &[0xfd, 0xe8, 0, 2, 1], None)));
    });
    let matching = |fields: &[(&str, &str)]| {
        events
            .iter()
            .filter(|event| {
                event.get("peer") == Some(&peer)
                    && fields
                        .iter()
                        .all(|&(k, v)| event.get(k).is_some_and(|s| s == v))
            })
            .count()
    };
    assert_eq!(matching(&[("family", "bgp_ls"), ("discarded", "1")]), 1);
    assert_eq!(
        matching(&[
            ("level", "DEBUG"),
            ("attr_type", "29"),
            ("disposition", "attribute-discard")
        ]),
        2
    );
    assert!(
        events.iter().any(|event| {
            event.get("peer") == Some(&peer)
                && event.get("error").is_some_and(|error| {
                    error.contains("BGP-LS NLRI") && error.contains("truncated")
                })
        }),
        "{events:?}"
    );
}

async fn reflected_update(wire: &mut TcpStream) -> UpdateMessage {
    let Message::Update(msg) =
        tokio::time::timeout(Duration::from_secs(1), read_single_bgp_message(wire))
            .await
            .expect("missing reflection")
    else {
        panic!("expected reflected UPDATE");
    };
    msg
}

fn client_source(family: (Afi, Safi)) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (mut source, rib) = make_test_session_with_rib(65001, 65001);
    let mut negotiated = negotiated_session(65001, false);
    negotiated.peer_router_id = Ipv4Addr::new(10, 0, 1, 2);
    negotiated.negotiated_families = vec![family];
    install_test_negotiated_session(&mut source, negotiated);
    (source, rib)
}

async fn reflector(family: (Afi, Safi)) -> (PeerSession, TcpStream) {
    let mut session = make_test_session(65001, 65001);
    session.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 9));
    session.config.route_reflector_client = true;
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65001, false);
    negotiated.negotiated_families = vec![family];
    install_test_negotiated_session(&mut session, negotiated);
    (session, server)
}

// RFC 9552 §§5.1, 5.2.1.4: 513 is deprecated but part of the identity.
// 65001 is nested in Local Node Descriptors; 65000 is an outer descriptor.
fn ls_object(kind: u8) -> Vec<u8> {
    let mut nlri = vec![0, kind, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1];
    nlri.extend([
        1, 0, 0, 23, 2, 1, 0, 4, 0, 0, 0, 7, 2, 3, 0, 6, 0, 0, 0, 0, 0, 1, 0xfd, 0xe9, 0, 1, 0xaa,
    ]);
    match kind {
        2 => nlri.extend([
            1, 1, 0, 10, 2, 3, 0, 6, 0, 0, 0, 0, 0, 2, 0xfd, 0xe8, 0, 2, 0xab, 0xcd,
        ]),
        3 => nlri.extend([1, 9, 0, 4, 24, 192, 0, 2]),
        4 => nlri.extend([1, 9, 0, 5, 32, 0x20, 1, 0x0d, 0xb8]),
        _ => {}
    }
    nlri[3] = u8::try_from(nlri.len() - 4).unwrap();
    nlri
}

#[tokio::test]
async fn rfc_rule_bgpls_opaque_reflection_and_global_ipv6_hop() {
    let (mut source, mut rib) = client_source(LS);
    let (mut sink, mut wire) = reflector(LS).await;
    for (kind, value) in [
        (2, &[0xfd, 0xe8, 0, 2, 0xde, 0xad][..]),
        (1, &[4, 0x47, 0, 3, 0, 0, 7]), // Link Metric on a Node
        (1, &[]),
        (1, &[4, 0x83, 0, 4, 0, 0, 0, 5]), // Prefix Metric on a Node
        (1, &[4, 0, 0, 1, 1]),
        // RFC 9514 §3.1: SRv6 Capabilities with nonzero reserved octets.
        (1, &[4, 0x0e, 0, 4, 0, 0, 0xa5, 0x5a]),
        // RFC 9514 §§4.1, 4.2, 5.1: End.X, IS-IS LAN End.X and Locator.
        (
            2,
            &[
                4, 0x52, 0, 22, 0, 5, 0, 0, 1, 0xa5, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 1,
            ],
        ),
        (
            2,
            &[
                4, 0x53, 0, 28, 0, 5, 0, 0, 1, 0xa5, 0, 0, 0, 0, 0, 2, 0x20, 1, 0xd, 0xb8, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 1,
            ],
        ),
        (4, &[4, 0x8a, 0, 8, 0, 0, 0xa5, 0x5a, 0, 0, 0, 7]),
        (2, &[4, 0x46, 0, 1, 0x3f]),
        (3, &[4, 0x80, 0, 1, 0x0f]),
    ] {
        let nlri = ls_object(kind);
        source
            .process_update(ls_update(14, &nlri, Some(value)))
            .await;
        let RibUpdate::BgpLsRoutesReceived { announced, .. } = rib.try_recv().unwrap() else {
            panic!("missing LS announcement");
        };
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].next_hop, IpAddr::V6(HOP));
        sink.send_route_update(OutboundRouteUpdate {
            exact_export_snapshot: Some(sink.publish_export_profile()),
            bgpls_announce: announced,
            ..empty_outbound_update()
        });
        let msg = reflected_update(&mut wire).await;
        let attrs = attribute_values(&msg.path_attributes);
        assert!(
            attrs.contains(&(9, &[10, 0, 1, 2][..])),
            "missing ORIGINATOR_ID"
        );
        assert!(attrs.contains(&(29, value)), "{attrs:?}");
        let mp = attrs.iter().find(|(code, _)| *code == 14).unwrap().1;
        assert_eq!(&mp[..4], &[0x40, 4, 71, 16]);
        assert_eq!(&mp[4..20], &HOP.octets());
        assert_eq!(&mp[21..], nlri);
    }
}

#[tokio::test]
async fn rfc_rule_vpnv6_mapped_hop_and_ula_reflection() {
    let family = (Afi::Ipv6, Safi::MplsVpn);
    let (mut source, mut rib) = client_source(family);
    let (mut sink, mut wire) = reflector(family).await;
    let mapped = Ipv4Addr::new(192, 0, 2, 9).to_ipv6_mapped();
    let mut reach = empty_nonunicast_reach(family.0, family.1, mapped.into());
    let mut expected = Vec::new();
    for prefix in ["2001:db8:123::", "fd00::"] {
        let mut nlri = make_vpn_rib_route(100).nlri;
        nlri.prefix = VpnPrefix::v6(prefix.parse().unwrap(), 48).unwrap();
        expected.push(nlri.clone());
        reach
            .vpn_announced
            .push(rustbgpd_wire::VpnNlriEntry { path_id: 0, nlri });
    }
    let mut attrs = nonunicast_accepted_attrs();
    let targets = [0x0002_fde8_0000_0001_u64, 0x0002_fde8_0000_0002];
    attrs.push(PathAttribute::ExtendedCommunities(
        targets.map(rustbgpd_wire::ExtendedCommunity::new).to_vec(),
    ));
    attrs.push(PathAttribute::LocalPref(100));
    attrs.push(PathAttribute::MpReachNlri(Box::new(reach)));
    source
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::VpnRoutesReceived { announced, .. } = rib.try_recv().unwrap() else {
        panic!("missing VPNv6 announcement");
    };
    assert_eq!(announced.len(), 2);
    sink.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(sink.publish_export_profile()),
        vpn_announce: announced.into(),
        ..empty_outbound_update()
    });
    while !expected.is_empty() {
        let msg = reflected_update(&mut wire).await;
        let attrs = attribute_values(&msg.path_attributes);
        let mp = attrs.iter().find(|(code, _)| *code == 14).unwrap().1;
        assert!(
            attrs.contains(&(9, &[10, 0, 1, 2][..])),
            "missing ORIGINATOR_ID"
        );
        let communities = attrs.iter().find(|(code, _)| *code == 16).unwrap().1;
        for target in targets {
            assert!(
                communities
                    .as_chunks::<8>()
                    .0
                    .contains(&target.to_be_bytes())
            );
        }
        assert_eq!(&mp[..4], &[0, 2, 128, 24]);
        assert_eq!(&mp[4..12], &[0; 8]);
        assert_eq!(&mp[12..28], &mapped.octets());
        for nlri in rustbgpd_wire::vpn::decode_vpnv6_nlri(&mp[29..]).unwrap() {
            let index = expected.iter().position(|n| n == &nlri).unwrap();
            expected.swap_remove(index);
        }
    }
}
