use super::*;
use rustbgpd_rib::AttrSet;

#[cfg(test)]
mod rfc_fix_bgpls {
    use super::*;
    use rustbgpd_wire::constants::{attr_flags, attr_type};

    const METRIC: &[u8] = &[0x04, 0x47, 0, 1, 7];

    #[tokio::test]
    async fn rfc_fix_partial_only_keeps_bgpls_replacement() {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![(Afi::BgpLs, Safi::BgpLs)];
        install_test_negotiated_session(&mut session, negotiated);
        enter_test_fsm_established(&mut session);

        let route = make_bgpls_route(0xcc);
        let mut attrs = route.attributes.to_vec();
        attrs.push(PathAttribute::MpReachNlri(Box::new(
            rustbgpd_wire::MpReachNlri {
                afi: Afi::BgpLs,
                safi: Safi::BgpLs,
                next_hop: route.next_hop,
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![route.nlri.clone()],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            },
        )));
        for partial in [false, true] {
            let mut update =
                UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
            let mut raw = update.path_attributes.to_vec();
            let flags = attr_flags::OPTIONAL | if partial { attr_flags::PARTIAL } else { 0 };
            raw.extend([flags, attr_type::BGP_LS, 5]);
            raw.extend_from_slice(METRIC);
            update.path_attributes = raw.into();
            session.process_update(update).await;
            let RibUpdate::BgpLsRoutesReceived {
                announced,
                withdrawn,
                ..
            } = rib_rx.try_recv().unwrap()
            else {
                panic!("expected BGP-LS replacement");
            };
            assert_eq!(withdrawn, []);
            let [replacement] = announced.as_slice() else {
                panic!("expected one announcement");
            };
            assert_eq!(replacement.key(), route.key());
            assert_eq!(
                replacement
                    .attributes
                    .iter()
                    .any(|a| a.type_code() == attr_type::BGP_LS),
                !partial
            );
            assert_eq!(session.fsm.state(), SessionState::Established);
        }
    }

    #[tokio::test]
    async fn rfc_fix_bgpls_attribute_only_on_link_state_projection() {
        let (session, _rib_rx) = make_test_session_with_rib(65001, 65001);
        let profile = session.publish_export_profile();
        let mut unicast = make_route(100);
        let metric = PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: attr_flags::OPTIONAL,
            type_code: attr_type::BGP_LS,
            data: Bytes::from_static(METRIC),
        });
        AttrSet::edit(&mut unicast.attributes, |attrs| attrs.push(metric.clone()));
        let mut vpn = make_vpn_rib_route(17);
        let mut ls = make_bgpls_route(0xcc);
        vpn.attributes = Arc::clone(&unicast.attributes);
        ls.attributes = Arc::clone(&unicast.attributes);
        for attrs in [
            profile.prepare_unicast_attributes(&unicast, None, None),
            profile.prepare_vpn_attributes(&vpn),
        ] {
            assert!(attrs.iter().all(|a| a.type_code() != attr_type::BGP_LS));
            assert!(attrs.contains(&PathAttribute::Origin(Origin::Igp)));
        }
        assert!(profile.prepare_bgpls_attributes(&ls).contains(&metric));
    }
}

#[tokio::test]
async fn send_route_update_emits_bgpls_reach_and_unreach() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::BgpLs, Safi::BgpLs)];
    session.negotiated = Some(Arc::new(negotiated));
    let route = make_bgpls_route(0xcc);
    let key = route.key();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        bgpls_announce: vec![route.clone()],
        ..empty_outbound_update()
    });
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected BGP-LS MP_REACH UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("BGP-LS announcement must use MP_REACH");
    assert_eq!(mp.afi, Afi::BgpLs);
    assert_eq!(mp.safi, Safi::BgpLs);
    assert_eq!(mp.next_hop, route.next_hop);
    assert_eq!(mp.bgpls_announced, vec![route.nlri.clone()]);
    let mut attributes = parsed.attributes.clone();
    attributes.retain(|attr| !matches!(attr, PathAttribute::MpReachNlri(_)));
    attributes.sort_by_key(PathAttribute::type_code);
    assert_eq!(
        attributes,
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 65002])],
            }),
        ],
        "BGP-LS eBGP announcement must retain ORIGIN and one prepended AS_PATH"
    );
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        bgpls_withdraw: vec![key],
        ..empty_outbound_update()
    });
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected BGP-LS MP_UNREACH UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::MpUnreachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("BGP-LS withdrawal must use MP_UNREACH");
    assert_eq!(mp.afi, Afi::BgpLs);
    assert_eq!(mp.safi, Safi::BgpLs);
    assert_eq!(mp.bgpls_withdrawn, vec![route.nlri]);
}

#[tokio::test]
async fn oversized_bgpls_output_tears_down_session() {
    use rustbgpd_wire::notification::{NotificationCode, cease_subcode};
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::BgpLs, Safi::BgpLs)];
    session.negotiated = Some(Arc::new(negotiated));
    let mut route = make_bgpls_route(0xdd);
    route.nlri = BgpLsNlri::try_new(
        BgpLsNlriType::Unknown(65_000),
        None,
        Bytes::from(vec![0xab; usize::from(rustbgpd_wire::MAX_MESSAGE_LEN)]),
    )
    .expect("oversize-for-peer fixture still fits BGP-LS NLRI length");
    session.send_route_update(OutboundRouteUpdate {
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
        announce: vec![].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![route],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    });
    assert!(
        session.read_half.is_none(),
        "structurally unsendable BGP-LS output must tear down the peer"
    );
    let join = session
        .writer_join
        .take()
        .expect("writer_join stays for run-loop observation after teardown");
    let Message::Notification(notif) = read_single_bgp_message(&mut server).await else {
        panic!("expected Cease/Out-of-Resources for oversize BGP-LS output");
    };
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(notif.subcode, cease_subcode::OUT_OF_RESOURCES);
    let result = tokio::time::timeout(Duration::from_secs(2), join)
        .await
        .expect("writer should exit after oversize-triggered teardown")
        .expect("writer join should not panic");
    assert!(
        matches!(result, Err(super::writer::WriterExit::TornDown)),
        "oversize output routes through the out-of-resources hard close, got: {result:?}"
    );
}

/// Import-policy denial retires an accepted RTC identity exactly once,
/// deduplicates an overlapping explicit withdrawal, keeps first-seen denials
/// silent, and reconciles max-prefix plus Enhanced Refresh accounting.
///
/// Break-to-red: deleting denied-key collection leaves the accepted route and
/// stale refresh identity live; appending without `known_rtc.remove` duplicates
/// the overlap and emits a first-seen withdrawal; capturing refresh state
/// without the synthetic withdrawal leaves the stale count unchanged.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered refresh sequence proves replacement, deduplication, and accounting"
)]
async fn denied_rtc_replacements_reconcile_exact_refresh_identity() {
    use rustbgpd_wire::{MpReachNlri, MpUnreachNlri, RtcNlri};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let family = (Afi::Ipv4, Safi::RtConstrain);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![family];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);

    let nlri =
        |admin: u16| RtcNlri::new(65002, 0x0002_FDEA_0000_0000 | u64::from(admin), 96).unwrap();
    let first = nlri(11);
    let overlap = nlri(22);
    let first_seen = nlri(33);
    let key = |nlri| rustbgpd_rib::RtcRibRouteKey { nlri, path_id: 0 };
    let base_attrs = || {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]
    };
    let reach = |nlris: Vec<RtcNlri>| {
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: nlris,
            vpn_flowspec_announced: vec![],
        }))
    };
    let unreach = |nlris: Vec<RtcNlri>| {
        PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            labeled_withdrawn: vec![],
            vpn_withdrawn: vec![],
            rtc_withdrawn: nlris,
            vpn_flowspec_withdrawn: vec![],
        }))
    };
    let update = |mut attributes: Vec<PathAttribute>, reach_attr, unreach_attr| {
        attributes.push(reach_attr);
        if let Some(unreach_attr) = unreach_attr {
            attributes.push(unreach_attr);
        }
        UpdateMessage::build(&[], &[], &attributes, true, false, Ipv4UnicastMode::Body)
    };

    session
        .process_update(update(base_attrs(), reach(vec![first, overlap]), None))
        .await;
    let RibUpdate::RtcRoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("accepted RTC routes reach the RIB")
    else {
        panic!("expected RtcRoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert_eq!(withdrawn.len(), 0);
    assert_eq!(session.known_prefix_count(), 2);

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::RtConstrain,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            ..
        })
    ));
    assert_eq!(session.refresh_accounting_stale_count(family), Some(2));

    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])));

    session
        .process_update(update(base_attrs(), reach(vec![first]), None))
        .await;
    let RibUpdate::RtcRoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("denied RTC replacement reaches the RIB")
    else {
        panic!("expected RtcRoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![key(first)]);
    assert_eq!(session.known_prefix_count(), 1);
    assert_eq!(session.refresh_accounting_stale_count(family), Some(1));

    session
        .process_update(update(
            base_attrs(),
            reach(vec![overlap]),
            Some(unreach(vec![overlap])),
        ))
        .await;
    let RibUpdate::RtcRoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().expect("overlap reaches the RIB once")
    else {
        panic!("expected RtcRoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![key(overlap)]);
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.refresh_accounting_stale_count(family), Some(0));

    session
        .process_update(update(base_attrs(), reach(vec![first_seen]), None))
        .await;
    assert!(
        rib_rx.try_recv().is_err(),
        "first-seen RTC denial is silent"
    );
    assert!(!session.known_rtc.contains(&key(first_seen)));
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.refresh_accounting_stale_count(family), Some(0));

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::RtConstrain,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::EndRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::RtConstrain,
            ..
        })
    ));
    assert_eq!(session.refresh_accounting_window_count(), 0);
}

/// Import-policy denial retires an accepted BGP-LS identity exactly once for
/// SAFI 71 and 72, deduplicates an overlapping explicit withdrawal, keeps
/// first-seen denials silent, and reconciles max-prefix plus Enhanced Refresh.
///
/// Break-to-red: deleting denied-key collection leaves the accepted topology
/// object and stale refresh identity live; appending without
/// `forget_bgpls` duplicates the overlap and emits first-seen state;
/// omitting the synthetic withdrawal from refresh capture leaves stale count.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered refresh sequence covers both BGP-LS SAFIs"
)]
async fn denied_bgpls_replacements_reconcile_exact_refresh_identity_for_both_safis() {
    use rustbgpd_rib::BgpLsFamily;
    use rustbgpd_wire::{MpReachNlri, MpUnreachNlri};

    fn nlri(safi: Safi, suffix: u8) -> BgpLsNlri {
        match safi {
            Safi::BgpLs => decode_bgpls_nlri(&[0xfd, 0xe8, 0, 3, 0xaa, 0xbb, suffix]),
            Safi::BgpLsVpn => decode_bgpls_vpn_nlri(&[
                0xfd, 0xe8, 0, 11, // 8-byte RD + 3-byte opaque payload
                0, 0, 0xfd, 0xea, 0, 0, 0, 44, 0xaa, 0xbb, suffix,
            ]),
            _ => unreachable!("fixture covers only BGP-LS SAFIs"),
        }
        .expect("fixture BGP-LS NLRI decodes")
        .pop()
        .expect("fixture contains one BGP-LS NLRI")
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the per-SAFI sequence proves replacement, deduplication, and accounting"
    )]
    async fn exercise(safi: Safi) {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let afi = Afi::BgpLs;
        let family = (afi, safi);
        let bgpls_family = BgpLsFamily::from_afi_safi(afi, safi).unwrap();
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![family];
        negotiated.peer_route_refresh = true;
        negotiated.peer_enhanced_route_refresh = true;
        install_test_negotiated_session(&mut session, negotiated);
        enter_test_fsm_established(&mut session);

        let first = nlri(safi, 11);
        let overlap = nlri(safi, 22);
        let first_seen = nlri(safi, 33);
        let key = |nlri: &BgpLsNlri| rustbgpd_rib::BgpLsRouteKey {
            family: bgpls_family,
            nlri: nlri.key(),
            path_id: 0,
        };
        let base_attrs = || {
            vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
            ]
        };
        let reach = |nlris: Vec<BgpLsNlri>| {
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi,
                safi,
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: nlris,
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            }))
        };
        let unreach = |nlris: Vec<BgpLsNlri>| {
            PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
                afi,
                safi,
                withdrawn: vec![],
                flowspec_withdrawn: vec![],
                evpn_withdrawn: vec![],
                bgpls_withdrawn: nlris,
                labeled_withdrawn: vec![],
                vpn_withdrawn: vec![],
                rtc_withdrawn: vec![],
                vpn_flowspec_withdrawn: vec![],
            }))
        };
        let update = |mut attributes: Vec<PathAttribute>, reach_attr, unreach_attr| {
            attributes.push(reach_attr);
            if let Some(unreach_attr) = unreach_attr {
                attributes.push(unreach_attr);
            }
            UpdateMessage::build(&[], &[], &attributes, true, false, Ipv4UnicastMode::Body)
        };

        session
            .process_update(update(
                base_attrs(),
                reach(vec![first.clone(), overlap.clone()]),
                None,
            ))
            .await;
        let RibUpdate::BgpLsRoutesReceived {
            announced,
            withdrawn,
            ..
        } = rib_rx.try_recv().expect("accepted BGP-LS routes reach RIB")
        else {
            panic!("expected BgpLsRoutesReceived");
        };
        assert_eq!(announced.len(), 2);
        assert_eq!(withdrawn.len(), 0);
        assert_eq!(session.known_prefix_count(), 2);

        buffer_route_refresh(&mut session, afi, safi, RouteRefreshSubtype::BoRR);
        session.process_read_buffer().await;
        assert!(matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::BeginRouteRefresh {
                afi: Afi::BgpLs,
                safi: marker_safi,
                ..
            }) if marker_safi == safi
        ));
        assert_eq!(session.refresh_accounting_stale_count(family), Some(2));

        session.install_import_policy(Some(PolicyChain::new(vec![Policy {
            entries: vec![],
            default_action: PolicyAction::Deny,
        }])));

        session
            .process_update(update(base_attrs(), reach(vec![first.clone()]), None))
            .await;
        let RibUpdate::BgpLsRoutesReceived {
            announced,
            withdrawn,
            ..
        } = rib_rx
            .try_recv()
            .expect("denied BGP-LS replacement reaches RIB")
        else {
            panic!("expected BgpLsRoutesReceived");
        };
        assert!(announced.is_empty());
        assert_eq!(withdrawn, vec![key(&first)]);
        assert_eq!(session.known_prefix_count(), 1);
        assert_eq!(session.refresh_accounting_stale_count(family), Some(1));

        session
            .process_update(update(
                base_attrs(),
                reach(vec![overlap.clone()]),
                Some(unreach(vec![overlap.clone()])),
            ))
            .await;
        let RibUpdate::BgpLsRoutesReceived {
            announced,
            withdrawn,
            ..
        } = rib_rx.try_recv().expect("BGP-LS overlap reaches RIB once")
        else {
            panic!("expected BgpLsRoutesReceived");
        };
        assert!(announced.is_empty());
        assert_eq!(withdrawn, vec![key(&overlap)]);
        assert_eq!(session.known_prefix_count(), 0);
        assert_eq!(session.refresh_accounting_stale_count(family), Some(0));

        session
            .process_update(update(base_attrs(), reach(vec![first_seen.clone()]), None))
            .await;
        assert!(
            rib_rx.try_recv().is_err(),
            "first-seen BGP-LS denial is silent"
        );
        assert!(!session.known_bgpls[bgpls_family as usize].contains(&key(&first_seen)));
        assert_eq!(session.known_prefix_count(), 0);
        assert_eq!(session.refresh_accounting_stale_count(family), Some(0));

        buffer_route_refresh(&mut session, afi, safi, RouteRefreshSubtype::EoRR);
        session.process_read_buffer().await;
        assert!(matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::EndRouteRefresh {
                afi: Afi::BgpLs,
                safi: marker_safi,
                ..
            }) if marker_safi == safi
        ));
        assert_eq!(session.refresh_accounting_window_count(), 0);
    }

    exercise(Safi::BgpLs).await;
    exercise(Safi::BgpLsVpn).await;
}

/// RTC `MP_REACH` carries the membership NLRI verbatim with the stored
/// next-hop; the locally-originated default (stored with an unspecified
/// next-hop) is emitted with the session-local address. The withdraw uses
/// the same NLRI codec via `MP_UNREACH`.
#[expect(
    clippy::too_many_lines,
    reason = "pins announce grouping, both next-hop forms, and the withdraw in one wire sequence"
)]
#[tokio::test]
async fn send_route_update_emits_rtc_reach_and_unreach() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    // The test socket is on loopback, which is never a valid next hop.
    let session_local_ip: IpAddr = "192.0.2.10".parse().unwrap();
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::RtConstrain)];
    session.negotiated = Some(Arc::new(negotiated));
    let route = make_rtc_rib_route(100);
    let key = route.key();
    // A locally-originated default rides in the same update; its stored
    // next-hop is unspecified and must be rewritten to the session-local
    // address on the wire.
    let local_default = rustbgpd_rib::RtcRibRoute {
        nlri: rustbgpd_wire::RtcNlri::DEFAULT,
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    };
    let profile =
        SessionExportProfile::capture(&session).with_test_local_addr(Some(session_local_ip));
    let snapshot = session.export_encoder.publish(profile);
    session.send_route_update(OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(snapshot),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_announce: vec![route.clone(), local_default],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    });
    // Distinct next-hops (stored vs session-local) split into two UPDATEs.
    let mut seen_nlris = Vec::new();
    let mut seen_next_hops = Vec::new();
    for _ in 0..2 {
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected RTC MP_REACH UPDATE");
        };
        let parsed = msg.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("RTC announcement must use MP_REACH");
        assert_eq!(mp.afi, Afi::Ipv4);
        assert_eq!(mp.safi, Safi::RtConstrain);
        seen_nlris.extend(mp.rtc_announced.iter().copied());
        seen_next_hops.push(mp.next_hop);
    }
    assert!(
        seen_nlris.contains(&route.nlri),
        "membership NLRI must ride through verbatim"
    );
    assert!(
        seen_nlris.contains(&rustbgpd_wire::RtcNlri::DEFAULT),
        "default NLRI must be emitted"
    );
    assert!(
        seen_next_hops.contains(&route.next_hop),
        "stored RTC next-hop must pass through unchanged"
    );
    assert!(
        seen_next_hops.contains(&session_local_ip),
        "local default must be emitted with the session-local address, got {seen_next_hops:?}"
    );
    session.send_route_update(OutboundRouteUpdate {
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
        announce: vec![].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_announce: vec![],
        rtc_withdraw: vec![key],
        request_refresh_all_negotiated: false,
        shared_group_encode: None,
    });
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected RTC MP_UNREACH UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::MpUnreachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("RTC withdrawal must use MP_UNREACH");
    assert_eq!(mp.afi, Afi::Ipv4);
    assert_eq!(mp.safi, Safi::RtConstrain);
    assert_eq!(mp.rtc_withdrawn, vec![route.nlri]);
}

/// iBGP reflection of an RTC route on an RR adds `ORIGINATOR_ID` and
/// `CLUSTER_LIST` — identical semantics to the VPN preparation.
#[test]
fn prepare_outbound_attributes_rtc_adds_rr_attrs_for_ibgp_reflection() {
    let mut session = make_test_session(65001, 65001);
    let cluster_id = Ipv4Addr::new(10, 0, 0, 9);
    let source_id = Ipv4Addr::new(10, 0, 0, 42);
    session.config.cluster_id = Some(cluster_id);
    let mut route = make_rtc_rib_route(100);
    route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
    route.peer_router_id = source_id;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(200),
        PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 99)),
        PathAttribute::MpReachNlri(Box::new(empty_nonunicast_reach(
            Afi::Ipv4,
            Safi::RtConstrain,
            route.next_hop,
        ))),
        PathAttribute::MpUnreachNlri(Box::new(empty_nonunicast_unreach(
            Afi::Ipv4,
            Safi::RtConstrain,
        ))),
    ]);
    let attrs = session.prepare_outbound_attributes_rtc(&route, false);
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::OriginatorId(id) if *id == source_id))
    );
    assert!(
        attrs.iter().any(
            |a| matches!(a, PathAttribute::ClusterList(ids) if ids.as_slice() == [cluster_id])
        )
    );
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(200)))
    );
    assert!(!attrs.iter().any(|a| matches!(
        a,
        PathAttribute::NextHop(_) | PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_)
    )));
}

async fn emit_rr_rtc_update(
    client_role: bool,
    ipv6_transport: bool,
    local_addr_override: Option<IpAddr>,
    route: rustbgpd_rib::RtcRibRoute,
) -> (rustbgpd_wire::UpdateMessage, IpAddr) {
    let (mut session, _rib_rx) = make_test_session_with_rib(65000, 65000);
    session.config.peer.local_router_id = Ipv4Addr::new(10, 0, 0, 1);
    session.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 9));
    session.config.route_reflector_client = client_role;
    let (client, mut server) = if ipv6_transport {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (c.unwrap(), s.unwrap().0)
    } else {
        connected_stream_pair().await
    };
    // The test socket is on loopback, which is never a valid next hop.
    let local_ip = local_addr_override.unwrap_or_else(|| {
        let addr = if ipv6_transport {
            "2001:db8::10"
        } else {
            "192.0.2.10"
        };
        addr.parse().unwrap()
    });
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65000, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::RtConstrain)];
    session.negotiated = Some(Arc::new(negotiated));
    let profile = SessionExportProfile::capture(&session).with_test_local_addr(Some(local_ip));
    let snapshot = session.export_encoder.publish(profile);
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(snapshot),
        rtc_announce: vec![route],
        ..empty_outbound_update()
    });
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected RTC MP_REACH UPDATE");
    };
    (msg, local_ip)
}

fn make_ibgp_rtc_route(
    nlri: rustbgpd_wire::RtcNlri,
    source_id: Ipv4Addr,
    next_hop: IpAddr,
    extra_attrs: Vec<PathAttribute>,
) -> rustbgpd_rib::RtcRibRoute {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
    ];
    attrs.extend(extra_attrs);
    rustbgpd_rib::RtcRibRoute {
        nlri,
        next_hop,
        peer: PeerId::from_addr(IpAddr::V4(source_id)),
        attributes: AttrSet::new(attrs),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: source_id,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

fn parse_rr_mp_fields(
    msg: &rustbgpd_wire::UpdateMessage,
) -> (
    Vec<Ipv4Addr>,
    Option<Vec<Ipv4Addr>>,
    rustbgpd_wire::MpReachNlri,
) {
    let parsed = msg.parse(true, false, &[]).unwrap();
    let originators = parsed
        .attributes
        .iter()
        .filter_map(|a| match a {
            PathAttribute::OriginatorId(id) => Some(*id),
            _ => None,
        })
        .collect();
    let cluster = parsed.attributes.iter().find_map(|a| match a {
        PathAttribute::ClusterList(ids) => Some(ids.clone()),
        _ => None,
    });
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp.clone()),
            _ => None,
        })
        .expect("expected MP_REACH_NLRI");
    (originators, cluster, *mp)
}

#[tokio::test]
async fn rtc_client_receives_rr_originator_and_local_next_hop_with_controls() {
    use rustbgpd_wire::RtcNlri;

    let rr_id = Ipv4Addr::new(10, 0, 0, 1);
    let cluster_id = Ipv4Addr::new(10, 0, 0, 9);
    let upstream_cluster = Ipv4Addr::new(10, 0, 0, 88);
    let source_id = Ipv4Addr::new(10, 0, 1, 2);
    let incoming_originator = Ipv4Addr::new(10, 0, 1, 45);
    let source_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let local_nlri = RtcNlri::new(65000, 0x0002_FDE8_0000_002A, 96).unwrap();
    let foreign_nlri = RtcNlri::new(65200, 0x0002_FDE8_0000_002A, 96).unwrap();

    // 1. Client, local-AS RTC without incoming ORIGINATOR_ID.
    let (msg, local_ip) = emit_rr_rtc_update(
        true,
        false,
        None,
        make_ibgp_rtc_route(local_nlri, source_id, source_nh, vec![]),
    )
    .await;
    let (origs, cluster, mp) = parse_rr_mp_fields(&msg);
    assert_eq!(origs, vec![rr_id]);
    assert_eq!(cluster.as_deref(), Some([cluster_id].as_slice()));
    assert_eq!(mp.next_hop, local_ip);
    assert_eq!(mp.rtc_announced, vec![local_nlri]);

    // 1b. Client, locally-originated non-default RTC (no ORIGINATOR_ID from
    // `apply_reflector_attributes`): inserts ORIGINATOR_ID = rr_id and keeps
    // CLUSTER_LIST absent.
    let mut local_origin_route = make_ibgp_rtc_route(local_nlri, source_id, source_nh, vec![]);
    local_origin_route.origin_type = rustbgpd_rib::RouteOrigin::Local;
    let (msg, local_ip) = emit_rr_rtc_update(true, false, None, local_origin_route).await;
    let (origs, cluster, mp) = parse_rr_mp_fields(&msg);
    assert_eq!(origs, vec![rr_id]);
    assert_eq!(cluster, None);
    assert_eq!(mp.next_hop, local_ip);

    // 2. Client, local-AS RTC with incoming ORIGINATOR_ID + CLUSTER_LIST.
    let (msg, local_ip) = emit_rr_rtc_update(
        true,
        false,
        None,
        make_ibgp_rtc_route(
            local_nlri,
            source_id,
            source_nh,
            vec![
                PathAttribute::OriginatorId(incoming_originator),
                PathAttribute::ClusterList(vec![upstream_cluster]),
            ],
        ),
    )
    .await;
    let (origs, cluster, mp) = parse_rr_mp_fields(&msg);
    assert_eq!(origs, vec![rr_id]);
    assert_eq!(
        cluster.as_deref(),
        Some([cluster_id, upstream_cluster].as_slice())
    );
    assert_eq!(mp.next_hop, local_ip);

    // 3. Control: non-client keeps source ORIGINATOR_ID and source next hop.
    let (msg, _) = emit_rr_rtc_update(
        false,
        false,
        None,
        make_ibgp_rtc_route(local_nlri, source_id, source_nh, vec![]),
    )
    .await;
    let (origs, cluster, mp) = parse_rr_mp_fields(&msg);
    assert_eq!(origs, vec![source_id]);
    assert_eq!(cluster.as_deref(), Some([cluster_id].as_slice()));
    assert_eq!(mp.next_hop, source_nh);

    // 4. Control: foreign origin AS keeps source ORIGINATOR_ID and next hop.
    let (msg, _) = emit_rr_rtc_update(
        true,
        false,
        None,
        make_ibgp_rtc_route(foreign_nlri, source_id, source_nh, vec![]),
    )
    .await;
    let (origs, _, mp) = parse_rr_mp_fields(&msg);
    assert_eq!(origs, vec![source_id]);
    assert_eq!(mp.next_hop, source_nh);

    // 5. Control: /0 default keeps ordinary reflection (not rewritten by §3.2(i)).
    let (msg, _) = emit_rr_rtc_update(
        true,
        false,
        None,
        make_ibgp_rtc_route(RtcNlri::DEFAULT, source_id, source_nh, vec![]),
    )
    .await;
    let (origs, _, mp) = parse_rr_mp_fields(&msg);
    assert_eq!(origs, vec![source_id]);
    assert_eq!(mp.next_hop, source_nh);
}

#[tokio::test]
async fn vpnv4_client_reflection_keeps_source_originator_and_next_hop() {
    use rustbgpd_wire::{MplsLabelEntry, RouteDistinguisher, VpnPrefix};

    let rr_id = Ipv4Addr::new(10, 0, 0, 1);
    let cluster_id = Ipv4Addr::new(10, 0, 0, 9);
    let source_id = Ipv4Addr::new(10, 0, 1, 2);
    let source_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

    let (mut vpn_session, _rib_rx) = make_test_session_with_rib(65000, 65000);
    vpn_session.config.peer.local_router_id = rr_id;
    vpn_session.config.cluster_id = Some(cluster_id);
    vpn_session.config.route_reflector_client = true;
    let (client, mut server) = connected_stream_pair().await;
    vpn_session.test_install_stream(client);
    let mut negotiated = negotiated_session(65000, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::MplsVpn)];
    vpn_session.negotiated = Some(Arc::new(negotiated));
    let vpn_route = rustbgpd_rib::VpnRibRoute {
        nlri: rustbgpd_wire::VpnNlri {
            labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher::new([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
            prefix: VpnPrefix::v4(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap(),
        },
        next_hop: source_nh,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(source_id)),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: source_id,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
    };
    vpn_session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(vpn_session.publish_export_profile()),
        vpn_announce: vec![vpn_route].into(),
        ..empty_outbound_update()
    });
    let Message::Update(vpn_msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected VPNv4 MP_REACH UPDATE");
    };
    let (origs, cluster, mp) = parse_rr_mp_fields(&vpn_msg);
    assert_eq!(origs, vec![source_id]);
    assert_eq!(cluster.as_deref(), Some([cluster_id].as_slice()));
    assert_eq!(mp.next_hop, source_nh);
}

#[tokio::test]
async fn rtc_client_receives_local_ipv6_next_hop_on_ipv6_session() {
    use rustbgpd_wire::RtcNlri;

    let rr_id = Ipv4Addr::new(10, 0, 0, 1);
    let source_id = Ipv4Addr::new(10, 0, 1, 2);
    let source_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let local_nlri = RtcNlri::new(65000, 0x0002_FDE8_0000_002A, 96).unwrap();

    let (msg, local_ip) = emit_rr_rtc_update(
        true,
        true,
        None,
        make_ibgp_rtc_route(local_nlri, source_id, source_nh, vec![]),
    )
    .await;
    assert!(local_ip.is_ipv6());
    let (origs, _, mp) = parse_rr_mp_fields(&msg);
    assert_eq!(origs, vec![rr_id]);
    assert_eq!(mp.next_hop, local_ip);
    assert_eq!(mp.link_local_next_hop, None);
    assert_eq!(mp.rtc_announced, vec![local_nlri]);

    // Receivers treat a link-local or loopback next hop as a withdraw, so the
    // router ID is used instead.
    for invalid in ["fe80::1", "::1", "127.0.0.1"] {
        let invalid: IpAddr = invalid.parse().unwrap();
        let (msg, _) = emit_rr_rtc_update(
            true,
            invalid.is_ipv6(),
            Some(invalid),
            make_ibgp_rtc_route(local_nlri, source_id, source_nh, vec![]),
        )
        .await;
        let (origs, _, mp) = parse_rr_mp_fields(&msg);
        assert_eq!(origs, vec![rr_id], "{invalid}");
        assert_eq!(mp.next_hop, IpAddr::V4(rr_id), "{invalid}");
    }
}

fn make_local_default_rtc_route(rr_id: Ipv4Addr) -> rustbgpd_rib::RtcRibRoute {
    rustbgpd_rib::RtcRibRoute {
        nlri: rustbgpd_wire::RtcNlri::DEFAULT,
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Local,
        peer_router_id: rr_id,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

#[tokio::test]
async fn scoped_link_local_rtc_falls_back_even_when_capability_negotiated() {
    use rustbgpd_wire::RtcNlri;

    let rr_id = Ipv4Addr::new(10, 0, 0, 1);
    let source_id = Ipv4Addr::new(10, 0, 1, 2);
    let client_id = Ipv4Addr::new(10, 0, 1, 3);
    let source_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let ll_rr = IpAddr::V6("fe80::1".parse().unwrap());
    let ll_client = IpAddr::V6("fe80::2".parse().unwrap());
    let cfg_global_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let local_nlri = RtcNlri::new(65000, 0x0002_FDE8_0000_002A, 96).unwrap();

    let cases: [(
        &str,
        Option<std::net::Ipv6Addr>,
        rustbgpd_rib::RtcRibRoute,
        IpAddr,
    ); 4] = [
        (
            "local-AS membership without configured global IPv6 next hop",
            None,
            make_ibgp_rtc_route(local_nlri, source_id, source_nh, vec![]),
            IpAddr::V4(rr_id),
        ),
        (
            "local-AS membership with configured global IPv6 next hop",
            Some(cfg_global_v6),
            make_ibgp_rtc_route(local_nlri, source_id, source_nh, vec![]),
            IpAddr::V6(cfg_global_v6),
        ),
        (
            "self-originated /0 without configured global IPv6 next hop",
            None,
            make_local_default_rtc_route(rr_id),
            IpAddr::V4(rr_id),
        ),
        (
            "self-originated /0 with configured global IPv6 next hop",
            Some(cfg_global_v6),
            make_local_default_rtc_route(rr_id),
            IpAddr::V6(cfg_global_v6),
        ),
    ];

    for (label, configured_v6, route, expected_nh) in cases {
        let expected_nlri = route.nlri;

        // Sender: scoped IPv6 link-local iBGP RR-client session with link-local
        // next-hop capability negotiated.
        let (mut rr_session, _rr_rib_rx) = make_test_session_with_rib(65000, 65000);
        rr_session.peer_ip = ll_client;
        rr_session.config.peer.local_router_id = rr_id;
        rr_session.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 9));
        rr_session.config.route_reflector_client = true;
        rr_session.config.peer_interface = Some("eth0".to_string());
        rr_session.config.peer_scope_id = Some(2);
        rr_session.config.local_ipv6_nexthop = configured_v6;
        let (client_sock, mut server_sock) = connected_stream_pair().await;
        rr_session.test_install_stream(client_sock);
        let mut rr_neg = negotiated_session(65000, false);
        rr_neg.negotiated_families = vec![(Afi::Ipv4, Safi::RtConstrain)];
        rr_neg.link_local_next_hop = true;
        rr_session.negotiated = Some(Arc::new(rr_neg));
        let profile = SessionExportProfile::capture(&rr_session).with_test_local_addr(Some(ll_rr));
        let snapshot = rr_session.export_encoder.publish(profile);
        rr_session.send_route_update(OutboundRouteUpdate {
            exact_export_snapshot: Some(snapshot),
            rtc_announce: vec![route],
            ..empty_outbound_update()
        });
        let Message::Update(wire_msg) = read_single_bgp_message(&mut server_sock).await else {
            panic!("{label}: expected RTC MP_REACH UPDATE");
        };

        // Receiver: scoped link-local rustbgpd speaker with the same negotiated
        // capability runs full wire decode + validation.
        let (mut client_session, mut rib_rx) = make_test_session_with_rib(65000, 65000);
        client_session.peer_ip = ll_rr;
        client_session.config.peer.local_router_id = client_id;
        client_session.config.peer_interface = Some("eth0".to_string());
        client_session.config.peer_scope_id = Some(2);
        let mut client_neg = negotiated_session(65000, false);
        client_neg.negotiated_families = vec![(Afi::Ipv4, Safi::RtConstrain)];
        client_neg.link_local_next_hop = true;
        install_test_negotiated_session(&mut client_session, client_neg);
        enter_test_fsm_established(&mut client_session);

        client_session.process_update(wire_msg).await;

        let RibUpdate::RtcRoutesReceived { announced, .. } = rib_rx
            .try_recv()
            .unwrap_or_else(|e| panic!("{label}: receiver rejected RTC UPDATE ({e})"))
        else {
            panic!("{label}: expected RtcRoutesReceived");
        };
        assert_eq!(announced.len(), 1, "{label}");
        assert_eq!(announced[0].nlri, expected_nlri, "{label}");
        assert_eq!(announced[0].next_hop, expected_nh, "{label}");
    }
}

#[tokio::test]
async fn client_accepts_reflected_local_as_rtc_carrying_its_originator_id() {
    use rustbgpd_wire::RtcNlri;

    let rr_local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let client_id = Ipv4Addr::new(10, 0, 1, 2);
    let other_peer_id = Ipv4Addr::new(10, 0, 1, 9);
    let source_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let local_nlri = RtcNlri::new(65000, 0x0002_FDE8_0000_002A, 96).unwrap();

    // Another peer's winning path arrives already carrying client_id in
    // ORIGINATOR_ID (RIB distribution suppresses sending a peer's own winning
    // path back to that peer). Rewriting ORIGINATOR_ID to the reflector's
    // router ID lets the client accept the reflected membership.
    let (reflected_msg, _) = emit_rr_rtc_update(
        true,
        false,
        Some(rr_local_ip),
        make_ibgp_rtc_route(
            local_nlri,
            other_peer_id,
            source_nh,
            vec![PathAttribute::OriginatorId(client_id)],
        ),
    )
    .await;

    let (mut client_session, mut rib_rx) = make_test_session_with_rib(65000, 65000);
    client_session.config.peer.local_router_id = client_id;
    let mut negotiated = negotiated_session(65000, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::RtConstrain)];
    install_test_negotiated_session(&mut client_session, negotiated);
    enter_test_fsm_established(&mut client_session);

    client_session.process_update(reflected_msg).await;

    let RibUpdate::RtcRoutesReceived { announced, .. } = rib_rx.try_recv().expect(
        "client must accept reflected local-AS membership when another peer's path carried its ORIGINATOR_ID",
    ) else {
        panic!("expected RtcRoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].nlri, local_nlri);
    assert_eq!(announced[0].next_hop, rr_local_ip);
}
