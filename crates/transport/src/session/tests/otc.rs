use super::*;
use rustbgpd_rib::AttrSet;

fn otc(asn: u32) -> PathAttribute {
    PathAttribute::OnlyToCustomer(asn)
}

fn otc_routes_blocked_count(session: &PeerSession, reason: &str) -> u64 {
    session
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_otc_routes_blocked_total")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "reason" && label.value() == reason)
                    .then(|| {
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss,
                            reason = "Prometheus counters are monotonic non-negative integers exposed as f64"
                        )]
                        let value = metric.get_counter().get_value() as u64;
                        value
                    })
            })
        })
        .unwrap_or(0)
}

#[test]
fn otc_egress_adds_local_asn_for_provider_peer_and_route_server() {
    for role in [BgpRole::Provider, BgpRole::Peer, BgpRole::RouteServer] {
        let mut session = make_test_session(65001, 65002);
        session.config.peer.local_role = Some(role);
        let route = make_route(100);
        let attrs =
            session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::OnlyToCustomer(65001))),
            "role {role:?} must add OTC(local AS) on eBGP unicast egress"
        );
    }
}

#[tokio::test]
async fn route_server_adds_otc_to_ipv6_without_changing_the_next_hop() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    install_dual_stack_session(&mut session, false);
    session.config.peer.local_role = Some(BgpRole::RouteServer);
    session.config.route_server_client = true;
    let hop = "2001:db8::9".parse().unwrap();
    let route = make_v6_unicast_route(hop);
    let prefix = route.prefix;
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce = vec![route].into();
    update.next_hop_override = vec![None].into();
    update.end_of_rib = vec![(Afi::Ipv6, Safi::Unicast)];
    session.send_route_update(update);

    let Message::Update(message) = read_single_bgp_message(&mut server).await else {
        panic!("expected IPv6 announcement");
    };
    let parsed = message.parse(true, false, &[]).unwrap();
    assert!(parsed.attributes.contains(&otc(65001)));
    assert!(parsed.attributes.iter().any(|attr| matches!(
        attr,
        PathAttribute::MpReachNlri(mp)
            if mp.next_hop == IpAddr::V6(hop)
                && mp.announced == [NlriEntry { path_id: 0, prefix }]
    )));
}

/// RFC 9234: a route with OTC must not go to a provider, even when the RIB
/// hands it to this session.
#[tokio::test]
async fn a_route_with_otc_is_not_sent_to_a_provider() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.config.peer.local_role = Some(BgpRole::Customer);
    let route = make_route(100);
    let mut attrs = route.attributes.to_vec();
    attrs.push(otc(64512));
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce = vec![replace_route_attrs(&route, attrs)].into();
    update.next_hop_override = vec![None].into();
    update.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
    session.send_route_update(update);
    let Message::Update(first) = read_single_bgp_message(&mut server).await else {
        panic!("expected End-of-RIB");
    };
    assert_eq!(first.parse(true, false, &[]).unwrap().announced, []);
    assert_eq!(session.config.neighbor_counters.otc_routes_blocked(), 1);
}

#[tokio::test]
async fn otc_egress_actually_blocks_tagged_unicast_for_every_upstream_role_and_family() {
    for role in [BgpRole::Customer, BgpRole::Peer, BgpRole::RouteServerClient] {
        for family in [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)] {
            let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
            let (client, mut server) = connected_stream_pair().await;
            session.test_install_stream(client);
            let mut negotiated = negotiated_session(65002, false);
            negotiated.negotiated_families =
                vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
            session.negotiated = Some(Arc::new(negotiated));
            session.config.peer.local_role = Some(role);
            let route = if family.0 == Afi::Ipv4 {
                make_route(100)
            } else {
                make_v6_unicast_route("2001:db8::2".parse().unwrap())
            };
            let mut attrs = route.attributes.to_vec();
            attrs.push(otc(64512));
            let route = replace_route_attrs(&route, attrs);
            let mut update = empty_outbound_update();
            update.exact_export_snapshot = Some(session.publish_export_profile());
            update.announce = vec![route].into();
            update.next_hop_override = vec![None].into();
            update.end_of_rib = vec![family];
            session.send_route_update(update);
            let Message::Update(first) = read_single_bgp_message(&mut server).await else {
                panic!("role {role:?} {family:?}: expected only End-of-RIB");
            };
            let parsed = first.parse(true, false, &[]).unwrap();
            assert!(
                parsed.announced.is_empty(),
                "role {role:?} {family:?}: tagged route announced"
            );
            assert!(
                !parsed
                    .attributes
                    .iter()
                    .any(|attr| matches!(attr, PathAttribute::MpReachNlri(_))),
                "role {role:?} {family:?}: tagged IPv6 route announced"
            );
            assert_eq!(
                session.config.neighbor_counters.otc_routes_blocked(),
                1,
                "role {role:?} {family:?}"
            );
        }
    }
}

#[test]
fn otc_egress_preserves_existing_otc() {
    let mut session = make_test_session(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Provider);
    let route = replace_route_attrs(
        &make_route(100),
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            otc(64512),
        ],
    );
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let otcs: Vec<u32> = attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::OnlyToCustomer(asn) | PathAttribute::OnlyToCustomerPartial(asn) => {
                Some(*asn)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        otcs,
        vec![64512],
        "E1 must not overwrite or duplicate an existing OTC attribute"
    );
}

#[test]
fn otc_egress_blocks_unicast_to_provider_peer_or_route_server_client() {
    for role in [BgpRole::Customer, BgpRole::Peer, BgpRole::RouteServerClient] {
        for (prefix, route_next_hop) in [
            (
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ),
            (
                Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 64)),
                IpAddr::V6("2001:db8::2".parse().unwrap()),
            ),
        ] {
            let mut session = make_test_session(65001, 65002);
            session.config.peer.local_role = Some(role);
            let mut attributes = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002])],
                }),
                otc(65002),
            ];
            if let IpAddr::V4(next_hop) = route_next_hop {
                attributes.push(PathAttribute::NextHop(next_hop));
            }
            let mut route = replace_route_attrs(&make_route(100), attributes);
            route.prefix = prefix;
            route.next_hop = route_next_hop;
            assert!(
                session.otc_egress_blocks_unicast(&route),
                "role {role:?} must not propagate an OTC-tagged {prefix} route"
            );
        }
    }
}

#[tokio::test]
async fn otc_ingress_adds_remote_asn_for_route_from_provider_unicast() {
    for role in [BgpRole::Customer, BgpRole::Peer, BgpRole::RouteServerClient] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.peer.local_role = Some(role);
        session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let update = UpdateMessage::build(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        );
        session.process_update(update).await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected RoutesReceived");
        };
        assert_eq!(announced.len(), 1);
        assert!(
            announced[0]
                .attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::OnlyToCustomer(65002))),
            "I3 must add OTC(remote AS) for local role {role:?} receiving untagged unicast"
        );
    }
}

/// The MP-unicast form carries the added OTC too, unlike the form the other
/// MP families share.
#[tokio::test]
async fn otc_ingress_adds_remote_asn_for_ipv6_route_from_provider() {
    for role in [BgpRole::Customer, BgpRole::Peer, BgpRole::RouteServerClient] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.peer.local_role = Some(role);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        install_test_negotiated_session(&mut session, negotiated);
        let prefix = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
        session.process_update(ipv6_announce(prefix, 0)).await;
        let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("expected RoutesReceived");
        };
        assert_eq!(announced.len(), 1);
        let otcs: Vec<u32> = announced[0]
            .attributes
            .iter()
            .filter_map(PathAttribute::only_to_customer)
            .collect();
        assert_eq!(otcs, vec![65002], "role {role:?}");
    }
}

#[tokio::test]
async fn otc_ingress_provider_drops_tagged_unicast_from_customer_but_keeps_withdrawals() {
    for role in [BgpRole::Provider, BgpRole::RouteServer] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.peer.local_role = Some(role);
        session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
        let announced_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let withdrawn_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            otc(65002),
        ];
        let update = UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: announced_prefix,
            }],
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: withdrawn_prefix,
            }],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        );
        session.process_update(update).await;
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
            "I1 must drop tagged unicast announces for local role {role:?}"
        );
        assert_eq!(
            withdrawn,
            vec![(Prefix::V4(withdrawn_prefix), 0)],
            "I1 must preserve withdrawals from the same UPDATE for local role {role:?}"
        );
    }
}

#[tokio::test]
async fn otc_ingress_provider_applies_role_rule_to_partial_typed_otc() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Provider);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::OnlyToCustomerPartial(65_002),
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
    assert!(rib_rx.try_recv().is_err(), "E0 OTC must trigger I1 like C0");
}

#[tokio::test]
async fn otc_replacements_withdraw_accepted_classic_and_mp_routes_only() {
    check_otc_replacements(BgpRole::Provider, 65002, None, otc(65002)).await;
}

#[tokio::test]
async fn otc_rs_client_checks_the_server_not_the_first_as() {
    // The transparent server (65002) relays a member's path unmodified.
    for (accepted, foreign) in [
        (None, otc(64512)),
        (
            Some(otc(65002)),
            PathAttribute::OnlyToCustomerPartial(64512),
        ),
    ] {
        check_otc_replacements(BgpRole::RouteServerClient, 64512, accepted, foreign).await;
    }
}

/// An OTC safety rejection replaces accepted classic and MP-unicast routes
/// with exact withdrawals. First-seen rejected identities remain silent.
#[expect(
    clippy::too_many_lines,
    reason = "pins classic and MP replacement withdrawal, first-seen gating, accounting, and explain state"
)]
async fn check_otc_replacements(
    role: BgpRole,
    first_as: u32,
    accepted: Option<PathAttribute>,
    rejected: PathAttribute,
) {
    use super::import_decision_cache::{CachedOutcome, ImportDecisionKey, LookupResult};
    use rustbgpd_wire::{MpReachNlri, NlriEntry};

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(role);
    session.import_explain_enabled = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);
    let accepted_v4 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let first_seen_v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let accepted_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:440:1::".parse().unwrap(), 64));
    let first_seen_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:440:2::".parse().unwrap(), 64));
    let attrs = |mp_announced: Vec<NlriEntry>, tag: Option<PathAttribute>| {
        let mut attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![first_as])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        attrs.extend(tag);
        attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop: "2001:db8::2".parse().unwrap(),
            link_local_next_hop: None,
            announced: mp_announced,
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
        attrs
    };
    session
        .process_update(UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: accepted_v4,
            }],
            &[],
            &attrs(
                vec![NlriEntry {
                    path_id: 0,
                    prefix: accepted_v6,
                }],
                accepted,
            ),
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected accepted classic and MP routes");
    };
    assert_eq!(announced.len(), 2);
    if role == BgpRole::RouteServerClient {
        for route in &announced {
            assert!(
                route
                    .attributes
                    .iter()
                    .filter_map(PathAttribute::only_to_customer)
                    .eq([65002])
            );
        }
    }

    session
        .process_update(UpdateMessage::build(
            &[
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: accepted_v4,
                },
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: first_seen_v4,
                },
            ],
            &[],
            &attrs(
                vec![
                    NlriEntry {
                        path_id: 0,
                        prefix: accepted_v6,
                    },
                    NlriEntry {
                        path_id: 0,
                        prefix: first_seen_v6,
                    },
                ],
                Some(rejected),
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
        .expect("accepted OTC replacements must become withdrawals")
    else {
        panic!("expected RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn.contains(&(Prefix::V4(accepted_v4), 0)));
    assert!(withdrawn.contains(&(accepted_v6, 0)));
    assert_eq!(session.known_prefix_count(), 0);
    assert!(
        rib_rx.try_recv().is_err(),
        "first-seen rejects must stay silent"
    );
    if role == BgpRole::RouteServerClient {
        let reason = "ingress_rs_mismatch";
        assert_eq!(otc_routes_blocked_count(&session, reason), 4);
        assert_eq!(
            otc_routes_blocked_count(&session, "ingress_peer_mismatch"),
            0
        );
        let entries = session.rejected_routes.snapshot();
        assert_eq!(entries.len(), 4);
        for (_, entry) in entries {
            assert_eq!(
                entry.reason,
                rustbgpd_telemetry::reason_labels::ImportRejectReason::OtcRouteLeak
            );
            assert_eq!(entry.detail.as_deref(), Some(reason));
        }
    }

    let key = |prefix| ImportDecisionKey {
        afi: match prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        },
        safi: Safi::Unicast,
        prefix,
        path_id: 0,
    };
    for prefix in [Prefix::V4(accepted_v4), accepted_v6] {
        match session
            .import_decision_cache
            .lookup(&key(prefix), session.import_policy_generation)
        {
            LookupResult::Hit(decision) => {
                assert_eq!(decision.outcome, CachedOutcome::Withdrawn);
            }
            other => panic!("expected OTC-withdrawn {prefix}, got {other:?}"),
        }
    }
    for prefix in [Prefix::V4(first_seen_v4), first_seen_v6] {
        assert!(matches!(
            session
                .import_decision_cache
                .lookup(&key(prefix), session.import_policy_generation),
            LookupResult::NotSeen
        ));
    }
}

#[tokio::test]
async fn otc_ingress_peer_drops_tagged_unicast_from_wrong_as() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Peer);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        otc(64512),
    ];
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert!(
        rib_rx.try_recv().is_err(),
        "I2 must drop tagged unicast announces whose OTC ASN is not the peer AS"
    );
}

#[tokio::test]
async fn otc_ingress_malformed_length_withdraws_a_real_accepted_replacement() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = None;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let announced_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let overlap_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let first_seen_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let accepted_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    session
        .process_update(UpdateMessage::build(
            &[
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: announced_prefix,
                },
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: overlap_prefix,
                },
            ],
            &[],
            &accepted_attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial accepted route");
    };
    assert_eq!(announced.len(), 2);

    let malformed_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: rustbgpd_wire::constants::attr_flags::OPTIONAL
                | rustbgpd_wire::constants::attr_flags::TRANSITIVE,
            type_code: rustbgpd_wire::constants::attr_type::ONLY_TO_CUSTOMER,
            data: Bytes::from_static(&[0, 0, 0]),
        }),
    ];
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry {
                path_id: 0,
                prefix: announced_prefix,
            },
            Ipv4NlriEntry {
                path_id: 0,
                prefix: overlap_prefix,
            },
            Ipv4NlriEntry {
                path_id: 0,
                prefix: first_seen_prefix,
            },
        ],
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: overlap_prefix,
        }],
        &malformed_attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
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
        "malformed OTC length must use treat-as-withdraw behavior for unicast"
    );
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn.contains(&(Prefix::V4(announced_prefix), 0)));
    assert!(withdrawn.contains(&(Prefix::V4(overlap_prefix), 0)));
    assert!(!withdrawn.contains(&(Prefix::V4(first_seen_prefix), 0)));
    assert!(
        rib_rx.try_recv().is_err(),
        "first-seen malformed route stays silent"
    );
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn otc_ingress_wrong_flags_are_role_independent_treat_as_withdraw() {
    let cases = [
        (
            rustbgpd_wire::constants::attr_flags::TRANSITIVE,
            &[0, 0, 0, 1][..],
        ),
        (
            rustbgpd_wire::constants::attr_flags::OPTIONAL,
            &[0, 0, 0, 1][..],
        ),
        (0, &[0, 0, 0, 1][..]),
        // The flags error wins when the value length is also malformed.
        (0, &[0, 0, 1][..]),
    ];
    for (flags, value) in cases {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.peer.local_role = None;
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, flags), 32);
        let base = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        session
            .process_update(UpdateMessage::build(
                &[Ipv4NlriEntry { path_id: 0, prefix }],
                &[],
                &base,
                true,
                false,
                Ipv4UnicastMode::Body,
            ))
            .await;
        assert!(matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::RoutesReceived { announced, .. }) if announced.len() == 1
        ));

        let mut malformed = base;
        malformed.push(PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags,
            type_code: rustbgpd_wire::constants::attr_type::ONLY_TO_CUSTOMER,
            data: Bytes::copy_from_slice(value),
        }));
        let blocked_before = session.config.neighbor_counters.otc_routes_blocked();
        let malformed_counter_before = otc_routes_blocked_count(&session, "malformed_length");
        session
            .process_update(UpdateMessage::build(
                &[Ipv4NlriEntry { path_id: 0, prefix }],
                &[],
                &malformed,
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
            panic!("wrong-flags OTC must reach RIB as withdrawal");
        };
        assert!(announced.is_empty());
        assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert_eq!(
            session.config.neighbor_counters.otc_routes_blocked(),
            blocked_before,
            "flags errors must not be mislabeled malformed_length"
        );
        assert_eq!(
            otc_routes_blocked_count(&session, "malformed_length"),
            malformed_counter_before,
            "flags errors must not increment the malformed_length metric"
        );
        assert_single_malformed_disposition(&session, "treat_as_withdraw");
    }
}

#[test]
fn rib_staged_otc_denial_publishes_existing_egress_diagnostics() {
    let mut session = make_test_session(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Customer);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let route = replace_route_attrs(
        &make_route(100),
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![64512])],
            }),
            otc(64512),
        ],
    );
    let blocked_before = session.config.neighbor_counters.otc_routes_blocked();
    let mut update = empty_outbound_update();
    update.otc_blocked.push(route.clone());

    session.send_route_update(update);

    assert_eq!(
        session.config.neighbor_counters.otc_routes_blocked(),
        blocked_before + 1
    );
    assert_eq!(
        otc_routes_blocked_count(&session, "egress_to_upstream_via_otc"),
        1
    );
}

#[tokio::test]
async fn otc_ingress_malformed_length_without_role_counts_and_treats_as_withdraw() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = None;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let malformed_counter_before = otc_routes_blocked_count(&session, "malformed_length");
    let announced_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: rustbgpd_wire::constants::attr_flags::OPTIONAL
                | rustbgpd_wire::constants::attr_flags::TRANSITIVE,
            type_code: rustbgpd_wire::constants::attr_type::ONLY_TO_CUSTOMER,
            data: Bytes::from_static(&[0, 0, 0]),
        }),
    ];
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: announced_prefix,
        }],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert_eq!(
        otc_routes_blocked_count(&session, "malformed_length"),
        malformed_counter_before + 1
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn otc_ingress_truncated_framing_publishes_malformed_length_diagnostics() {
    let cases = [
        ("ordinary length", &[0xc0, 35][..]),
        ("ordinary value", &[0xc0, 35, 4, 0, 0, 1][..]),
        ("extended length", &[0xd0, 35, 0][..]),
        ("extended value", &[0xd0, 35, 0, 4, 0, 0, 1][..]),
    ];
    for (index, (case, malformed_otc)) in cases.into_iter().enumerate() {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.peer.local_role = None;
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        rfc7606_drain(&mut rib_rx);
        let prefix = Ipv4Prefix::new(
            Ipv4Addr::new(203, 0, 113, u8::try_from(index + 1).unwrap()),
            32,
        );

        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
            .await;
        assert!(
            matches!(
                rib_rx.try_recv(),
                Ok(RibUpdate::RoutesReceived { announced, .. }) if announced.len() == 1
            ),
            "{case}: expected the clean route to be accepted"
        );

        let blocked_before = session.config.neighbor_counters.otc_routes_blocked();
        let malformed_counter_before = otc_routes_blocked_count(&session, "malformed_length");
        session
            .process_update(rfc7606_update(rfc7606_attr_bytes(malformed_otc), &[prefix]))
            .await;
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("{case}: truncated OTC framing must reach the RIB as a withdrawal");
        };
        assert!(announced.is_empty(), "{case}");
        assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)], "{case}");
        assert_eq!(
            session.config.neighbor_counters.otc_routes_blocked(),
            blocked_before + 1,
            "{case}"
        );
        assert_eq!(
            otc_routes_blocked_count(&session, "malformed_length"),
            malformed_counter_before + 1,
            "{case}"
        );
        assert_eq!(session.fsm.state(), SessionState::Established, "{case}");
        assert_single_malformed_disposition(&session, "treat_as_withdraw");
    }
}

#[tokio::test]
async fn otc_ingress_counts_mp_reach_v6_prefixes() {
    // Regression: the blocked count must include IPv6 unicast
    // MP_REACH_NLRI announcements, not just IPv4 body NLRI. Otherwise
    // an IPv6-only OTC violation would record nothing.
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Provider);
    install_dual_stack_session(&mut session, false);
    let blocked_before = session.config.neighbor_counters.otc_routes_blocked();
    let v6_prefix = Ipv6Prefix::new(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32);
    let mp_reach = rustbgpd_wire::MpReachNlri {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
        next_hop: IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        link_local_next_hop: None,
        announced: vec![rustbgpd_wire::NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(v6_prefix),
        }],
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
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        otc(65002),
        PathAttribute::MpReachNlri(Box::new(mp_reach)),
    ];
    let update = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
    session.process_update(update).await;
    assert_eq!(
        session.config.neighbor_counters.otc_routes_blocked(),
        blocked_before + 1
    );
}

#[tokio::test]
async fn otc_ingress_count_excludes_unnegotiated_mp_unicast() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Provider);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48);
    let mp_reach = rustbgpd_wire::MpReachNlri {
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
        next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
        link_local_next_hop: None,
        announced: vec![rustbgpd_wire::NlriEntry {
            path_id: 0,
            prefix: Prefix::V6(v6_prefix),
        }],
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
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        otc(65002),
        PathAttribute::MpReachNlri(Box::new(mp_reach)),
    ];
    let blocked_before = session.config.neighbor_counters.otc_routes_blocked();
    let otc_counter_before = otc_routes_blocked_count(&session, "ingress_from_customer_rsclient");
    session
        .process_update(UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: v4_prefix,
            }],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;

    assert_eq!(
        session.config.neighbor_counters.otc_routes_blocked(),
        blocked_before + 1
    );
    assert_eq!(
        otc_routes_blocked_count(&session, "ingress_from_customer_rsclient"),
        otc_counter_before + 1
    );
}

#[tokio::test]
async fn otc_ingress_malformed_without_reachable_nlri_resets_without_block_count() {
    // RFC 7606 §5.2: a malformed-length OTC UPDATE with no reachable
    // NLRI must reset rather than applying a vacuous treat-as-withdraw.
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = None;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib_rx);
    let baseline_blocked = session.config.neighbor_counters.otc_routes_blocked();
    let baseline_malformed_counter = otc_routes_blocked_count(&session, "malformed_length");
    let withdrawn_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut withdrawn = Vec::new();
    rustbgpd_wire::nlri::encode_nlri(&[withdrawn_prefix], &mut withdrawn);
    // No announced NLRI — only the withdrawal.
    let update = UpdateMessage {
        withdrawn_routes: Bytes::from(withdrawn),
        path_attributes: Bytes::from(rfc7606_attr_bytes(&[0xc0, 35])),
        nlri: Bytes::new(),
    };
    session.process_update(update).await;
    assert_eq!(
        session.config.neighbor_counters.otc_routes_blocked(),
        baseline_blocked,
        "rejected=0 must not bump the per-peer counter"
    );
    assert_eq!(
        otc_routes_blocked_count(&session, "malformed_length"),
        baseline_malformed_counter,
        "no reachable NLRI must not bump the malformed_length metric"
    );
    assert_ne!(session.fsm.state(), SessionState::Established);
    while let Ok(update) = rib_rx.try_recv() {
        assert!(!matches!(update, RibUpdate::RoutesReceived { .. }));
    }
    assert_single_malformed_disposition(&session, "session_reset");
}

#[tokio::test]
async fn otc_ingress_no_count_when_no_decision() {
    // Untagged UPDATE from a customer arrives at a Customer-role
    // local — no OTC rule fires, so nothing is recorded.
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Customer);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let blocked_before = session.config.neighbor_counters.otc_routes_blocked();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert_eq!(
        session.config.neighbor_counters.otc_routes_blocked(),
        blocked_before
    );
}

/// Load-bearing role-independent propagation proof: valid canonical and
/// Partial-bearing OTC stay typed across decode, import policy, the RIB
/// handoff, and ordinary egress preparation when no local Role is configured.
#[tokio::test]
async fn otc_roleless_canonical_and_partial_roundtrip_ingress_rib_egress_bytes() {
    for partial in [false, true] {
        let (mut inbound, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        inbound.config.peer.local_role = None;
        install_test_negotiated_session(&mut inbound, negotiated_session(65002, false));
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            if partial {
                PathAttribute::OnlyToCustomerPartial(64_512)
            } else {
                PathAttribute::OnlyToCustomer(64_512)
            },
        ];
        inbound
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
            panic!("valid role-less OTC must reach the RIB");
        };
        let [route] = announced.as_slice() else {
            panic!("expected one accepted route");
        };
        assert!(route.attributes.iter().any(|attr| match attr {
            PathAttribute::OnlyToCustomer(asn) => *asn == 64_512 && !partial,
            PathAttribute::OnlyToCustomerPartial(asn) => *asn == 64_512 && partial,
            _ => false,
        }));

        let mut outbound = make_test_session(65003, 65004);
        outbound.config.peer.local_role = None;
        assert!(!outbound.otc_egress_blocks_unicast(route));
        let emitted_attrs =
            outbound.prepare_outbound_attributes(route, true, Ipv4Addr::new(10, 0, 0, 3), None);
        let bytes = UpdateMessage::build(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &[],
            &emitted_attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        )
        .path_attributes;
        let expected = [
            rustbgpd_wire::constants::attr_flags::OPTIONAL
                | rustbgpd_wire::constants::attr_flags::TRANSITIVE
                | if partial {
                    rustbgpd_wire::constants::attr_flags::PARTIAL
                } else {
                    0
                },
            rustbgpd_wire::constants::attr_type::ONLY_TO_CUSTOMER,
            4,
            0,
            0,
            0xfc,
            0x00,
        ];
        assert!(
            bytes
                .windows(expected.len())
                .any(|window| window == expected),
            "role-less egress must preserve typed OTC flags and bytes"
        );
    }
}

/// RFC 9234 section 5 I2 boundary: a Peer that sends OTC equal to its own AS
/// is eligible, and the OTC reaches the RIB unchanged (not replaced or
/// duplicated by I3).
#[tokio::test]
async fn otc_ingress_peer_accepts_tagged_unicast_from_matching_as_unchanged() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Peer);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        otc(65002),
    ];
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("I2 must accept OTC equal to the peer AS");
    };
    assert_eq!(announced.len(), 1);
    let otcs: Vec<u32> = announced[0]
        .attributes
        .iter()
        .filter_map(PathAttribute::only_to_customer)
        .collect();
    assert_eq!(otcs, vec![65002]);
    assert_eq!(
        otc_routes_blocked_count(&session, "ingress_peer_mismatch"),
        0
    );
}

/// RFC 9234 section 5 E2 negative: with the Provider or RS local role the
/// neighbor is a Customer or RS-Client, so an OTC-tagged unicast route is
/// sent, and E1 keeps the existing OTC rather than adding the local AS.
#[test]
fn otc_egress_sends_tagged_unicast_to_customer_and_route_server_client() {
    for role in [BgpRole::Provider, BgpRole::RouteServer] {
        let mut session = make_test_session(65001, 65002);
        session.config.peer.local_role = Some(role);
        let route = replace_route_attrs(
            &make_route(100),
            vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65003])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                otc(65003),
            ],
        );
        assert!(
            !session.otc_egress_blocks_unicast(&route),
            "role {role:?} must still send an OTC-tagged route"
        );
        let attrs =
            session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
        let otcs: Vec<u32> = attrs
            .iter()
            .filter_map(PathAttribute::only_to_customer)
            .collect();
        assert_eq!(otcs, vec![65003], "role {role:?}");
    }
}

pub(super) fn otc_test_vpn_update(with_otc: Option<u32>) -> UpdateMessage {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi: Safi::MplsVpn,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![rustbgpd_wire::VpnNlriEntry {
                path_id: 0,
                nlri: VpnNlri {
                    labels: vec![MplsLabelEntry::try_new(4093, 0, true).unwrap()],
                    route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
                    prefix: VpnPrefix::v4(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap(),
                },
            }],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    ];
    attrs.extend(with_otc.map(otc));
    UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body)
}

/// RFC 9234 section 5 applies only to IPv4/IPv6 unicast. On `VPNv4`, I1 does
/// not drop an OTC-tagged route from a Customer, and I3 does not add OTC to an
/// untagged route from a Provider.
#[tokio::test]
async fn otc_ingress_rules_do_not_apply_to_vpn() {
    for (role, sent_otc) in [
        (BgpRole::Provider, Some(64512)),
        (BgpRole::RouteServer, Some(64512)),
        (BgpRole::RouteServerClient, Some(64512)),
        (BgpRole::RouteServerClient, None),
        (BgpRole::Customer, None),
        (BgpRole::Peer, None),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        session.config.peer.local_role = Some(role);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::MplsVpn)];
        install_test_negotiated_session(&mut session, negotiated);

        session.process_update(otc_test_vpn_update(sent_otc)).await;
        let RibUpdate::VpnRoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
            panic!("role {role:?}: expected VpnRoutesReceived");
        };
        assert_eq!(announced.len(), 1, "role {role:?}");
        let otcs: Vec<u32> = announced[0]
            .attributes
            .iter()
            .filter_map(PathAttribute::only_to_customer)
            .collect();
        assert_eq!(
            otcs,
            sent_otc.into_iter().collect::<Vec<_>>(),
            "role {role:?}"
        );
    }
}

/// RFC 9234 section 5 E1 is unicast-only: `VPNv4` export toward a Customer,
/// Peer or RS-Client does not add OTC, and an existing OTC is kept.
#[test]
fn otc_egress_does_not_add_otc_to_vpn() {
    for role in [BgpRole::Provider, BgpRole::Peer, BgpRole::RouteServer] {
        let mut session = make_test_session(65001, 65002);
        session.config.peer.local_role = Some(role);
        let route = make_vpn_rib_route(100);
        let attrs = session.prepare_outbound_attributes_vpn(&route, true);
        assert!(
            attrs.iter().all(|a| a.only_to_customer().is_none()),
            "role {role:?} must not add OTC to a VPN route"
        );

        let mut tagged = make_vpn_rib_route(100);
        AttrSet::edit(&mut tagged.attributes, |attrs| attrs.push(otc(64512)));
        let attrs = session.prepare_outbound_attributes_vpn(&tagged, true);
        let otcs: Vec<u32> = attrs
            .iter()
            .filter_map(PathAttribute::only_to_customer)
            .collect();
        assert_eq!(otcs, vec![64512], "role {role:?}");
    }
}
