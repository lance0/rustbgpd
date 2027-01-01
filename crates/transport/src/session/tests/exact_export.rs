use super::*;
use rustbgpd_rib::AttrSet;

#[tokio::test]
async fn typed_probe_builds_once_per_wire_shape_across_interleaved_sources() {
    use super::outbound::{SLICE_PROBE, SliceProbePoint};
    use rustbgpd_rib::{ExactExportCandidate as Candidate, ExactExportSnapshot};

    let (mut session, _rib) = make_test_session_with_rib(65001, 65001);
    session.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    let profile = session.publish_export_profile();
    let evpn = make_smet_route(2);
    let vpn = make_vpn_rib_route(100);
    let builds = [(1, 8), (1, 32), (8, 4), (64, 4), (150, 4)].map(|(sources, rounds)| {
        let mut evpns = Vec::new();
        let mut vpns = Vec::new();
        for round in 0..rounds {
            for source in 1..=sources {
                let id = Ipv4Addr::new(192, 0, 2, source);
                let mut route = evpn.clone();
                let mut path = vpn.clone();
                route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
                path.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
                route.peer_router_id = id;
                path.peer_router_id = id;
                route.peer = PeerId::from_ipv4(id);
                path.peer = route.peer;
                route.next_hop = id.into();
                path.next_hop = id.into();
                let EvpnRoute::Smet(smet) = &mut route.route else {
                    unreachable!()
                };
                smet.originator_ip = Ipv4Addr::new(10, 0, source, round).into();
                path.nlri.prefix = VpnPrefix::v4(Ipv4Addr::new(10, source, round, 0), 24).unwrap();
                evpns.push(route);
                vpns.push(path);
            }
        }
        let candidates = evpns
            .iter()
            .map(Candidate::Evpn)
            .chain(vpns.iter().map(Candidate::Vpn))
            .collect::<Vec<_>>();
        let prepares = std::rc::Rc::new(std::cell::Cell::new(0));
        let observed = prepares.clone();
        SLICE_PROBE.replace(Some(Box::new(move |point| {
            if point == SliceProbePoint::Prepare {
                observed.set(observed.get() + 1);
            }
        })));
        let mut fixed = 0;
        profile.probe_announcements_with_checkpoint(&[], &mut || fixed += 1);
        let mut checkpoints = 0;
        let results = profile.probe_announcements_with_checkpoint(&candidates, &mut || {
            checkpoints += 1;
        });
        SLICE_PROBE.replace(None);
        assert_eq!(results.len(), candidates.len());
        assert_eq!(checkpoints - fixed, candidates.len());
        for (row, result) in candidates.into_iter().zip(results) {
            let scalar = ExactExportSnapshot::probe_announcement(profile.as_ref(), row);
            assert!(scalar.is_ok());
            assert_eq!(result, scalar);
        }
        prepares.get()
    });
    assert_eq!(builds, [2; 5], "one full check per family");
}

#[tokio::test]
async fn typed_probe_checks_vpnv6_scope_even_with_add_path() {
    use rustbgpd_rib::{ExactExportCandidate as Candidate, ExactExportSnapshot};

    let (mut session, _rib) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    let family = (Afi::Ipv6, Safi::MplsVpn);
    negotiated.negotiated_families = vec![family];
    negotiated
        .add_path_families
        .insert(family, AddPathMode::Send);
    install_test_negotiated_session(&mut session, negotiated);
    let profile = session.publish_export_profile();
    let mut vpn = make_vpn_rib_route(100);
    vpn.nlri.prefix = VpnPrefix::v6("2001:db8:1::".parse().unwrap(), 64).unwrap();
    vpn.next_hop = "2001:db8::1".parse().unwrap();
    vpn.link_local_next_hop = Some("fe80::1".parse().unwrap());
    let mut path = vpn.clone();
    path.path_id = 123;
    path.peer_router_id = Ipv4Addr::new(192, 0, 2, 99);
    path.next_hop = "2001:db8::2".parse().unwrap();
    let mut missing = path.clone();
    missing.next_hop = Ipv6Addr::UNSPECIFIED.into();
    let mut wrong_family = path.clone();
    wrong_family.next_hop = Ipv4Addr::LOCALHOST.into();
    let batch = [&vpn, &path, &missing, &wrong_family, &path].map(Candidate::Vpn);
    let scalar = batch.map(|row| ExactExportSnapshot::probe_announcement(profile.as_ref(), row));
    assert!(scalar[0].is_ok());
    assert_eq!(scalar[0], scalar[1]);
    assert!(scalar[2].is_err());
    assert!(scalar[3].is_err());
    assert_eq!(profile.probe_announcements(&batch), scalar);

    configure_scoped_link_local_peer(&mut session);
    let scoped = session.publish_export_profile();
    let mut local = missing.clone();
    local.next_hop_scope = session.link_local_next_hop_scope.clone().map(Box::new);
    let rows = [&local, &missing, &local].map(Candidate::Vpn);
    let expected = rows.map(|row| ExactExportSnapshot::probe_announcement(scoped.as_ref(), row));
    assert!(expected[0].is_ok());
    assert!(expected[1].is_err());
    assert_eq!(scoped.probe_announcements(&rows), expected);

    let mut without_companion = local.clone();
    without_companion.link_local_next_hop = None;
    let rows = [&local, &without_companion].map(Candidate::Vpn);
    let expected = rows.map(|row| ExactExportSnapshot::probe_announcement(scoped.as_ref(), row));
    assert!(expected[0].is_ok());
    assert!(expected[1].is_err());
    assert_eq!(scoped.probe_announcements(&rows), expected);
}

#[tokio::test]
async fn typed_probe_rechecks_nlri_and_export_inputs_after_a_hit() {
    use rustbgpd_rib::{ExactExportCandidate as Candidate, ExactExportSnapshot};

    let (session, _rib) = make_test_session_with_rib(65001, 65002);
    let profile = session.publish_export_profile();
    let evpn = make_smet_route(2);
    let mut changed = evpn.clone();
    let EvpnRoute::Smet(smet) = &mut changed.route else {
        unreachable!()
    };
    smet.source_ip = None;
    let mut invalid = evpn.clone();
    let EvpnRoute::Smet(smet) = &mut invalid.route else {
        unreachable!()
    };
    smet.group_ip = None;
    // Swap address widths without changing the total. The source and group
    // now disagree, so even a hit on the new source's framing must fail.
    let mut malformed = evpn.clone();
    malformed.peer_router_id = Ipv4Addr::new(192, 0, 2, 99);
    malformed.next_hop = malformed.peer_router_id.into();
    let EvpnRoute::Smet(smet) = &mut malformed.route else {
        unreachable!()
    };
    smet.group_ip = Some("239.0.0.1".parse().unwrap());
    smet.originator_ip = "2001:db8::1".parse().unwrap();
    let mut stale = evpn.clone();
    stale.is_llgr_stale = true;
    let mut v6 = evpn.clone();
    v6.next_hop = "2001:db8::1".parse().unwrap();
    let vpn = make_vpn_rib_route(100);
    let mut other = vpn.clone();
    other.nlri.prefix = VpnPrefix::v4(Ipv4Addr::LOCALHOST, 32).unwrap();
    other.nlri.labels[0] = MplsLabelEntry::try_new(200, 0, true).unwrap();
    let mut broken = vpn.clone();
    broken.nlri.labels[0].bottom_of_stack = false;
    broken.peer_router_id = malformed.peer_router_id;
    broken.next_hop = malformed.next_hop;
    let mut multiple = vpn.clone();
    multiple.nlri.labels.push(vpn.nlri.labels[0]);
    let mut wrong_hop = vpn.clone();
    wrong_hop.next_hop = v6.next_hop;
    let mut distinct = vpn.clone();
    distinct.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
    let candidates = [
        &evpn, &evpn, &malformed, &invalid, &evpn, &changed, &evpn, &stale, &evpn, &v6,
    ]
    .map(Candidate::Evpn)
    .into_iter()
    .chain(
        [
            &vpn, &vpn, &broken, &vpn, &multiple, &vpn, &wrong_hop, &vpn, &distinct, &vpn, &other,
        ]
        .map(Candidate::Vpn),
    )
    .collect::<Vec<_>>();
    let expected = candidates
        .iter()
        .map(|&row| ExactExportSnapshot::probe_announcement(profile.as_ref(), row))
        .collect::<Vec<_>>();
    assert_eq!(expected.iter().filter(|r| r.is_err()).count(), 5);
    assert_eq!(profile.probe_announcements(&candidates), expected);
}

/// Inject a mismatch at the handoff, not an input rejected by the RIB.
/// The writer must not certify the incomplete table in this or a later envelope.
fn committed_error(inject: impl FnOnce(&mut PeerSession, &mut OutboundRouteUpdate)) {
    use rustbgpd_wire::notification::{NotificationCode, cease_subcode};

    let (mut session, _rib) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    enter_test_fsm_established(&mut session);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_enhanced_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    let (bulk, mut frames) = mpsc::channel(8);
    let (priority, mut notifications) = mpsc::unbounded_channel();
    session.writer_bulk_tx = Some(bulk);
    session.writer_priority_tx = Some(priority);
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.refresh_markers = vec![(Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR)];
    inject(&mut session, &mut update);
    session.send_route_update(update);
    let mut later = empty_outbound_update();
    later.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
    session.send_route_update(later);

    assert!(frames.try_recv().is_err(), "incomplete table certified");
    assert!(session.writer_bulk_tx.is_none());
    assert_eq!(
        session.pending_outbound_teardown_cause,
        Some(crate::handle::SessionFailureCause::PostCommitInvariant)
    );
    let mut bytes = notifications.try_recv().unwrap();
    let Message::Notification(notification) =
        rustbgpd_wire::decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
    else {
        panic!("expected Cease");
    };
    assert_eq!(notification.code, NotificationCode::Cease);
    assert_eq!(notification.subcode, cease_subcode::OUT_OF_RESOURCES);
    assert!(notifications.try_recv().is_err());
}

#[tokio::test]
async fn committed_ipv4_body_without_next_hop_stops_markers() {
    committed_error(|_, update| {
        let mut route = make_route(100);
        route.next_hop = "2001:db8::1".parse().unwrap();
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
        });
        update.announce = vec![route].into();
        update.next_hop_override = vec![None].into();
    });
}

#[tokio::test]
async fn committed_non_ip_flowspec_withdrawal_stops_markers() {
    committed_error(|_, update| {
        let mut key = make_flowspec_route().selection_key();
        key.afi = Afi::L2Vpn;
        update.flowspec_withdraw.push(key);
    });
}

#[tokio::test]
async fn committed_non_ip_vpn_flowspec_withdrawal_stops_markers() {
    committed_error(|_, update| {
        let mut key = make_flowspec_route().selection_key();
        key.afi = Afi::L2Vpn;
        key.rd = Some(RouteDistinguisher([1; 8]));
        update.flowspec_withdraw.push(key);
    });
}

#[tokio::test]
async fn committed_bulk_encode_error_stops_later_marker() {
    committed_error(|session, update| {
        // A real connection cannot change its negotiated ceiling in place.
        let mut extended = negotiated_session(65002, false);
        extended.peer_extended_message = true;
        install_test_negotiated_session(session, extended);
        let profile = session.publish_export_profile();
        let mut route = make_route(100);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities((0..1100).collect()));
        });
        profile
            .probe_announcement(ExportCandidate::Unicast {
                route: &route,
                next_hop_override: None,
            })
            .unwrap();
        update.exact_export_snapshot = Some(profile);
        update.announce = vec![route].into();
        update.next_hop_override = vec![None].into();
        install_test_negotiated_session(session, negotiated_session(65002, false));
    });
}

#[tokio::test]
async fn committed_bulk_counter_exhaustion_stops_later_marker() {
    committed_error(|session, update| {
        // The announcement would overflow, but a subsequent IPv4 EoR fits.
        session.writer_bulk_admitted = u64::MAX - 23;
        update.announce = vec![make_route(100)].into();
        update.next_hop_override = vec![None].into();
    });
}

#[tokio::test]
async fn scoped_ipv4_without_extended_next_hop_still_sends_marker() {
    let (mut session, _rib) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let (bulk, mut frames) = mpsc::channel(8);
    let (priority, mut notifications) = mpsc::unbounded_channel();
    session.writer_bulk_tx = Some(bulk);
    session.writer_priority_tx = Some(priority);
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.withdraw.push((make_route(100).prefix, 0));
    update.announce = vec![make_route(100)].into();
    update.next_hop_override = vec![None].into();
    update.end_of_rib.push((Afi::Ipv4, Safi::Unicast));
    session.send_route_update(update);
    assert!(session.writer_bulk_tx.is_some());
    assert!(notifications.try_recv().is_err());
    assert!(super::super::replay::ordinary_eor(
        &frames.try_recv().unwrap()
    ));
    assert!(frames.try_recv().is_err());
}

/// A route-bearing envelope is valid only when the RIB attaches the concrete
/// snapshot used by precommit. Missing snapshots, foreign concrete types, and
/// same-type snapshots owned by another session are invariant breaches, so all
/// take the established Cease/8 teardown path rather than letting logical
/// Adj-RIB-Out get ahead of the wire.
#[tokio::test]
async fn route_bearing_envelope_without_own_session_snapshot_fails_closed() {
    use rustbgpd_wire::notification::{NotificationCode, cease_subcode};

    type SnapshotFailureCase = (
        &'static str,
        Option<Arc<dyn rustbgpd_rib::ExactExportSnapshot>>,
        crate::handle::SessionFailureCause,
    );

    let (other_session, _other_rib_rx) = make_test_session_with_rib(65001, 65002);
    let cases: Vec<SnapshotFailureCase> = vec![
        (
            "missing",
            None,
            crate::handle::SessionFailureCause::ExportSnapshotMissing,
        ),
        (
            "foreign concrete type",
            Some(Arc::new(ForeignExactExportSnapshot)),
            crate::handle::SessionFailureCause::ExportSnapshotIncompatible,
        ),
        (
            "same concrete type from another session",
            Some(other_session.publish_export_profile()),
            crate::handle::SessionFailureCause::ExportSnapshotWrongOwner,
        ),
    ];
    for (name, snapshot, cause) in cases {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = snapshot;
        update.announce = vec![make_route(100)].into();
        update.next_hop_override = vec![None].into();

        session.send_route_update(update);

        let Message::Notification(notification) = read_single_bgp_message(&mut server).await else {
            panic!("{name}: expected Cease notification");
        };
        assert_eq!(notification.code, NotificationCode::Cease);
        assert_eq!(notification.subcode, cease_subcode::OUT_OF_RESOURCES);
        assert_eq!(
            session.pending_outbound_teardown_cause,
            Some(cause),
            "{name}"
        );
        assert_eq!(session.last_error, cause.to_string(), "{name}");
        assert!(session.read_half.is_none(), "{name}: read half must close");
        assert!(
            session.writer_bulk_tx.is_none(),
            "{name}: bulk sender must close"
        );
    }
}

/// LAN-380: the high-level exact probe must be byte-identical to the real
/// `OutboundRouteUpdate -> send_route_update -> writer -> TCP` path. This is
/// intentionally a socket receipt rather than a probe-vs-builder unit test:
/// it catches drift in grouping, next-hop selection, withdrawal-key rebuild,
/// Add-Path, ENHE, and the profile generation held by one envelope.
#[expect(
    clippy::too_many_lines,
    reason = "one matrix pins every outbound subfamily and both directions against real writer bytes"
)]
#[expect(
    clippy::items_after_statements,
    reason = "local helper and macros keep the full wire matrix readable"
)]
#[tokio::test]
async fn exact_export_probe_matches_real_writer_for_every_family_and_limit() {
    for extended_messages in [false, true] {
        for extended_nexthop in [false, true] {
            let (mut session, _rib_rx) = make_test_session_with_rib(65_001, 65_002);
            let (client, mut server) = connected_stream_pair().await;
            session.test_install_stream(client);
            session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());

            let families = vec![
                (Afi::Ipv4, Safi::Unicast),
                (Afi::Ipv6, Safi::Unicast),
                (Afi::Ipv4, Safi::FlowSpec),
                (Afi::Ipv6, Safi::FlowSpec),
                (Afi::L2Vpn, Safi::Evpn),
                (Afi::BgpLs, Safi::BgpLs),
                (Afi::BgpLs, Safi::BgpLsVpn),
                (Afi::Ipv4, Safi::MplsVpn),
                (Afi::Ipv6, Safi::MplsVpn),
                (Afi::Ipv4, Safi::LabeledUnicast),
                (Afi::Ipv6, Safi::LabeledUnicast),
                (Afi::Ipv4, Safi::RtConstrain),
            ];
            let mut negotiated = negotiated_session(65_002, extended_nexthop);
            negotiated.peer_extended_message = extended_messages;
            negotiated.negotiated_families.clone_from(&families);
            for family in [
                (Afi::Ipv4, Safi::Unicast),
                (Afi::Ipv6, Safi::Unicast),
                (Afi::Ipv4, Safi::MplsVpn),
                (Afi::Ipv6, Safi::MplsVpn),
                (Afi::Ipv4, Safi::LabeledUnicast),
                (Afi::Ipv6, Safi::LabeledUnicast),
            ] {
                negotiated
                    .add_path_families
                    .insert(family, AddPathMode::Send);
            }
            install_test_negotiated_session(&mut session, negotiated);
            let held = session.publish_export_profile();
            assert_eq!(
                held.max_message_len(),
                if extended_messages { 65_535 } else { 4_096 }
            );
            let held_generation = held.generation();

            let mut v4 = make_route(100);
            v4.path_id = 101;
            let mut v6 = make_v6_unicast_route("2001:db8:ffff::1".parse().unwrap());
            v6.path_id = 102;

            let fs_v4 = make_flowspec_route();
            let mut fs_v6 = make_flowspec_route();
            fs_v6.afi = Afi::Ipv6;
            fs_v6.rule = FlowSpecRule {
                components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(
                    Ipv6PrefixOffset {
                        prefix: Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 64),
                        offset: 0,
                    },
                ))],
            };

            let evpn = rustbgpd_rib::EvpnRibRoute {
                route: EvpnRoute::MacIp(rustbgpd_wire::EvpnMacIp {
                    rd: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 100]),
                    esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
                    ethernet_tag: rustbgpd_wire::EthernetTagId(100),
                    mac: rustbgpd_wire::MacAddress([0x02, 0, 0, 0xaa, 0xbb, 0xcc]),
                    ip: Some(IpAddr::V6("2001:db8::10".parse().unwrap())),
                    label1: rustbgpd_wire::MplsLabel::new(10_000),
                    label2: None,
                }),
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
                link_local_next_hop: None,
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                attributes: AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath {
                        segments: vec![AsPathSegment::AsSequence(vec![65_002])],
                    }),
                ]),
                received_at: Instant::now(),
                origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
                peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
                is_stale: false,
                is_llgr_stale: false,
            };

            let bgpls = make_bgpls_route(0xcc);
            let mut bgpls_vpn = make_bgpls_route(0xdd);
            bgpls_vpn.family = rustbgpd_rib::BgpLsFamily::LinkStateVpn;
            bgpls_vpn.nlri.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 2]);

            let mut vpn_v4 = make_vpn_rib_route(20_000);
            vpn_v4.path_id = 103;
            let mut vpn_v6 = make_vpn_rib_route(20_001);
            vpn_v6.path_id = 104;
            vpn_v6.nlri.prefix = VpnPrefix::v6("2001:db8:200::".parse().unwrap(), 64).unwrap();
            vpn_v6.next_hop = IpAddr::V6("2001:db8::20".parse().unwrap());
            vpn_v6.link_local_next_hop = Some("fe80::20".parse().unwrap());

            let mut labeled_v4 = make_labeled_rib_route(20_002);
            labeled_v4.path_id = 105;
            let mut labeled_v6 = make_labeled_rib_route(20_003);
            labeled_v6.path_id = 106;
            labeled_v6.nlri.prefix =
                Prefix::V6(Ipv6Prefix::new("2001:db8:300::".parse().unwrap(), 64));
            labeled_v6.next_hop = IpAddr::V6("2001:db8::30".parse().unwrap());
            labeled_v6.link_local_next_hop = Some("fe80::30".parse().unwrap());

            let rtc = make_rtc_rib_route(100);

            // On IPv4 transport only an explicit IPv6 override selects MP
            // for this eBGP export. Exercise the ordinary rewrite as well.
            let explicit = extended_nexthop
                .then(|| rustbgpd_policy::NextHopAction::Specific("2001:db8::7".parse().unwrap()));
            assert_eq!(
                matches!(
                    held.prepare_unicast_candidate(&v4, explicit.as_ref())
                        .unwrap(),
                    super::export::PreparedUnicastCandidate::Mp { .. }
                ),
                extended_nexthop,
                "matrix must exercise both IPv4 body and IPv4-over-IPv6 ENHE"
            );

            async fn assert_frame(
                session: &mut PeerSession,
                server: &mut TcpStream,
                probe: super::export::ExactExportProbe,
                mut update: OutboundRouteUpdate,
                generation: u64,
            ) {
                assert_eq!(probe.generation, generation);
                let expected = rustbgpd_wire::encode_message(&Message::Update(probe.message))
                    .unwrap()
                    .to_vec();
                update.exact_export_snapshot = Some(session.export_encoder.snapshot());
                session.send_route_update(update);
                let actual = read_single_raw_bgp_message(server).await;
                assert_eq!(actual, expected);
                assert_eq!(session.export_encoder.snapshot().generation(), generation);
            }

            macro_rules! announce {
                ($candidate:expr, $field:ident, $route:expr) => {{
                    let probe = held.probe_announcement($candidate).unwrap();
                    let mut update = empty_outbound_update();
                    update.$field = vec![$route.clone()].into();
                    assert_frame(&mut session, &mut server, probe, update, held_generation).await;
                }};
            }
            macro_rules! withdraw {
                ($withdrawal:expr, $field:ident, $key:expr) => {{
                    let probe = held.probe_withdrawal($withdrawal).unwrap();
                    let mut update = empty_outbound_update();
                    update.$field = vec![$key.clone()];
                    assert_frame(&mut session, &mut server, probe, update, held_generation).await;
                }};
            }

            for (route, action) in [(&v4, None), (&v6, None)]
                .into_iter()
                .chain(explicit.map(|action| (&v4, Some(action))))
            {
                let probe = held
                    .probe_announcement(ExportCandidate::Unicast {
                        route,
                        next_hop_override: action.as_ref(),
                    })
                    .unwrap();
                let mut update = empty_outbound_update();
                update.announce = vec![route.clone()].into();
                update.next_hop_override = vec![action].into();
                assert_frame(&mut session, &mut server, probe, update, held_generation).await;
            }
            announce!(ExportCandidate::FlowSpec(&fs_v4), flowspec_announce, fs_v4);
            announce!(ExportCandidate::FlowSpec(&fs_v6), flowspec_announce, fs_v6);
            announce!(ExportCandidate::Evpn(&evpn), evpn_announce, evpn);
            announce!(ExportCandidate::BgpLs(&bgpls), bgpls_announce, bgpls);
            announce!(
                ExportCandidate::BgpLs(&bgpls_vpn),
                bgpls_announce,
                bgpls_vpn
            );
            announce!(ExportCandidate::Vpn(&vpn_v4), vpn_announce, vpn_v4);
            announce!(ExportCandidate::Vpn(&vpn_v6), vpn_announce, vpn_v6);
            announce!(
                ExportCandidate::Labeled(&labeled_v4),
                labeled_announce,
                labeled_v4
            );
            announce!(
                ExportCandidate::Labeled(&labeled_v6),
                labeled_announce,
                labeled_v6
            );
            announce!(ExportCandidate::Rtc(&rtc), rtc_announce, rtc);

            for route in [&v4, &v6] {
                let probe = held
                    .probe_withdrawal(ExportWithdrawal::Unicast {
                        prefix: route.prefix,
                        path_id: route.path_id,
                    })
                    .unwrap();
                let mut update = empty_outbound_update();
                update.withdraw = vec![(route.prefix, route.path_id)];
                assert_frame(&mut session, &mut server, probe, update, held_generation).await;
            }

            let fs_v4_key = fs_v4.selection_key();
            let fs_v6_key = fs_v6.selection_key();
            let evpn_key = evpn.route.key();
            let bgpls_key = bgpls.key();
            let bgpls_vpn_key = bgpls_vpn.key();
            let vpn_v4_key = vpn_v4.key();
            let vpn_v6_key = vpn_v6.key();
            let labeled_v4_key = labeled_v4.key();
            let labeled_v6_key = labeled_v6.key();
            let rtc_key = rtc.key();
            withdraw!(
                ExportWithdrawal::FlowSpec(&fs_v4_key),
                flowspec_withdraw,
                fs_v4_key
            );
            withdraw!(
                ExportWithdrawal::FlowSpec(&fs_v6_key),
                flowspec_withdraw,
                fs_v6_key
            );
            withdraw!(ExportWithdrawal::Evpn(&evpn_key), evpn_withdraw, evpn_key);
            withdraw!(
                ExportWithdrawal::BgpLs(&bgpls_key),
                bgpls_withdraw,
                bgpls_key
            );
            withdraw!(
                ExportWithdrawal::BgpLs(&bgpls_vpn_key),
                bgpls_withdraw,
                bgpls_vpn_key
            );
            withdraw!(ExportWithdrawal::Vpn(&vpn_v4_key), vpn_withdraw, vpn_v4_key);
            withdraw!(ExportWithdrawal::Vpn(&vpn_v6_key), vpn_withdraw, vpn_v6_key);
            withdraw!(
                ExportWithdrawal::Labeled(&labeled_v4_key),
                labeled_withdraw,
                labeled_v4_key
            );
            withdraw!(
                ExportWithdrawal::Labeled(&labeled_v6_key),
                labeled_withdraw,
                labeled_v6_key
            );
            withdraw!(ExportWithdrawal::Rtc(&rtc_key), rtc_withdraw, rtc_key);
        }
    }
}

/// Every modeled EVPN key must prepare and retain its identifying fields in
/// decoded withdrawal NLRI, including both Type 1 variants.
#[test]
fn exact_export_withdrawal_preserves_every_modeled_evpn_key() {
    use rustbgpd_wire::{EthernetSegmentIdentifier, EthernetTagId, EvpnIpPrefixValue, MacAddress};

    let session = make_test_session(65001, 65002);
    let profile = session.publish_export_profile();
    let rd = RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 100]);
    let esi = EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let ethernet_tag = EthernetTagId(100);
    let keys = [
        EvpnRouteKey::EadPerEs {
            rd,
            esi,
            ethernet_tag: EthernetTagId::MAX_ET,
        },
        EvpnRouteKey::EadPerEvi {
            rd,
            esi,
            ethernet_tag,
        },
        EvpnRouteKey::MacIp {
            rd,
            ethernet_tag,
            mac: MacAddress([0x02, 0, 0, 0xaa, 0xbb, 0xcc]),
            ip: Some(IpAddr::V6("2001:db8::10".parse().unwrap())),
        },
        EvpnRouteKey::Imet {
            rd,
            ethernet_tag,
            originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        },
        EvpnRouteKey::Es {
            rd,
            esi,
            originator_ip: IpAddr::V6("2001:db8::7".parse().unwrap()),
        },
        EvpnRouteKey::IpPrefix {
            rd,
            ethernet_tag,
            prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)),
        },
        EvpnRouteKey::IpPrefix {
            rd,
            ethernet_tag,
            prefix: EvpnIpPrefixValue::V6(Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 64)),
        },
        make_smet_route(0xf2).key(),
    ];
    for key in keys {
        let probe = profile
            .probe_withdrawal(ExportWithdrawal::Evpn(&key))
            .expect("every modeled EVPN key must prepare a withdrawal");
        let parsed = probe.message.parse(true, false, &[]).unwrap();
        let [PathAttribute::MpUnreachNlri(mp)] = parsed.attributes.as_slice() else {
            panic!("EVPN withdrawal must carry exactly one MP_UNREACH: {key:?}");
        };
        assert_eq!((mp.afi, mp.safi), (Afi::L2Vpn, Safi::Evpn));
        assert_eq!(
            mp.evpn_withdrawn
                .iter()
                .map(EvpnRoute::key)
                .collect::<Vec<_>>(),
            vec![key],
            "EVPN withdrawal must preserve its complete key"
        );
    }
}

#[tokio::test]
#[allow(
    clippy::items_after_statements,
    reason = "local async helpers keep the generation transition assertions compact"
)]
async fn export_profile_generation_changes_once_per_wire_runtime_mutation() {
    let mut session = make_test_session(65_001, 65_002);
    install_test_negotiated_session(&mut session, negotiated_session(65_002, false));
    let initial = session.publish_export_profile();
    let generation = initial.generation();

    async fn runtime_update(
        session: &mut PeerSession,
        local_ipv6_nexthop: Option<Ipv6Addr>,
        remove_private_as: RemovePrivateAs,
    ) {
        let (reply, done) = oneshot::channel();
        assert_eq!(
            session
                .handle_command(PeerCommand::UpdateRuntimeConfig {
                    refusable: true,
                    config: Box::new(crate::handle::PeerRuntimeConfigUpdate {
                        max_prefixes: Some(123),
                        max_prefixes_ipv4: None,
                        max_prefixes_ipv6: None,
                        max_prefixes_received_ipv4: None,
                        max_prefixes_received_ipv6: None,
                        max_prefixes_family: session.config.max_prefixes_family,
                        max_prefix_action: crate::config::MaxPrefixAction::Shutdown,
                        max_prefix_warning_percent: None,
                        gr_stale_routes_time: 999,
                        gr_peer_restart_time_max: 333,
                        local_ipv6_nexthop,
                        remove_private_as,
                        retain_pre_policy: false,
                    }),
                    ticket: crate::CommandTicket::default(),
                    reply,
                })
                .await,
            ControlFlow::Continue(())
        );
        done.await.unwrap().unwrap();
    }

    async fn gshut(session: &mut PeerSession, enabled: bool) {
        let (reply, done) = oneshot::channel();
        let ticket = crate::CommandTicket::default();
        assert_eq!(
            session
                .handle_command(PeerCommand::UpdateGracefulShutdown {
                    enabled,
                    ticket: ticket.clone(),
                    reply,
                })
                .await,
            ControlFlow::Continue(())
        );
        assert!(
            !ticket.claim(),
            "session must claim the ticket when applying UpdateGracefulShutdown"
        );
        done.await.unwrap().unwrap();
    }

    runtime_update(&mut session, None, RemovePrivateAs::Disabled).await;
    assert_eq!(
        session.config.gr_peer_restart_time_max, 333,
        "dropping the hot-apply assignment leaves the default 4095"
    );
    assert_eq!(
        session.export_encoder.snapshot().generation(),
        generation,
        "non-wire/equal runtime fields must not republish"
    );
    gshut(&mut session, false).await;
    assert_eq!(session.export_encoder.snapshot().generation(), generation);

    let local_v6 = Some("2001:db8::1".parse().unwrap());
    runtime_update(&mut session, local_v6, RemovePrivateAs::Disabled).await;
    assert_eq!(
        session.export_encoder.snapshot().generation(),
        generation + 1
    );
    runtime_update(&mut session, local_v6, RemovePrivateAs::Disabled).await;
    assert_eq!(
        session.export_encoder.snapshot().generation(),
        generation + 1
    );

    runtime_update(&mut session, local_v6, RemovePrivateAs::All).await;
    assert_eq!(
        session.export_encoder.snapshot().generation(),
        generation + 2
    );
    gshut(&mut session, true).await;
    assert_eq!(
        session.export_encoder.snapshot().generation(),
        generation + 3
    );
    gshut(&mut session, true).await;
    assert_eq!(
        session.export_encoder.snapshot().generation(),
        generation + 3
    );
}

#[tokio::test(start_paused = true)]
async fn timed_out_runtime_config_update_does_not_apply_later() {
    let mut peer_config = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.max_prefixes = Some(100);
    config.remove_private_as = RemovePrivateAs::Disabled;
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    install_test_negotiated_session(&mut session, negotiated_session(65_002, false));
    let initial_generation = session.publish_export_profile().generation();

    // Session is busy and does not poll `command_rx` before the deadline.
    let deadline = Duration::from_millis(50);
    let update = crate::handle::PeerRuntimeConfigUpdate {
        max_prefixes: Some(7),
        max_prefixes_ipv4: None,
        max_prefixes_ipv6: None,
        max_prefixes_received_ipv4: None,
        max_prefixes_received_ipv6: None,
        max_prefixes_family: session.config.max_prefixes_family,
        max_prefix_action: session.config.max_prefix_action,
        max_prefix_warning_percent: session.config.max_prefix_warning_percent,
        gr_stale_routes_time: session.config.gr_stale_routes_time,
        gr_peer_restart_time_max: session.config.gr_peer_restart_time_max,
        local_ipv6_nexthop: session.config.local_ipv6_nexthop,
        remove_private_as: RemovePrivateAs::All,
        retain_pre_policy: session.config.retain_pre_policy,
    };
    let call = tokio::spawn(crate::PeerHandle::update_runtime_config_with(
        cmd_tx, update, true, deadline,
    ));
    tokio::time::advance(deadline + Duration::from_millis(1)).await;
    let outcome = call.await.unwrap();
    assert!(
        matches!(
            outcome,
            Err(PeerCommandError::TimedOut {
                operation: "update_runtime_config",
                ..
            })
        ),
        "expected timeout while session is busy, got {outcome:?}"
    );

    // The session resumes and dequeues the stale queued command: neither
    // `remove_private_as` nor `max_prefixes` may change.
    let queued = session
        .commands
        .try_recv()
        .expect("timed-out command was queued before the deadline");
    assert_eq!(
        session.handle_command(queued).await,
        ControlFlow::Continue(())
    );
    assert_eq!(
        session.config.remove_private_as,
        RemovePrivateAs::Disabled,
        "timed-out remove_private_as must not take effect later"
    );
    assert_eq!(
        session.config.max_prefixes,
        Some(100),
        "timed-out max_prefixes must not take effect later"
    );
    assert_eq!(
        session.export_encoder.snapshot().generation(),
        initial_generation,
        "timed-out runtime update must not republish the export profile"
    );
}

#[tokio::test(start_paused = true)]
async fn timed_out_send_route_refresh_does_not_apply_later() {
    let mut peer_config = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    let mut negotiated = negotiated_session(65_002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    let (bulk, _frames) = mpsc::channel(4);
    session.writer_bulk_tx = Some(bulk);
    let (priority_tx, mut priority_rx) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority_tx);
    session.writer_refresh_pending = Some(super::writer::RefreshPending::default());

    let deadline = Duration::from_millis(50);
    let call = tokio::spawn(crate::PeerHandle::send_route_refresh_with(
        cmd_tx,
        Afi::Ipv4,
        Safi::Unicast,
        false,
        false,
        deadline,
    ));
    tokio::time::advance(deadline + Duration::from_millis(1)).await;
    let outcome = call.await.unwrap();
    assert!(
        matches!(
            outcome,
            Err(PeerCommandError::TimedOut {
                operation: "send_route_refresh",
                ..
            })
        ),
        "expected timeout while session is busy, got {outcome:?}"
    );

    let queued = session
        .commands
        .try_recv()
        .expect("timed-out route refresh was queued before the deadline");
    assert_eq!(
        session.handle_command(queued).await,
        ControlFlow::Continue(())
    );
    assert!(
        priority_rx.try_recv().is_err(),
        "withdrawn SendRouteRefresh must not send a frame later"
    );
}
