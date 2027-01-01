use super::*;
use rustbgpd_rib::AttrSet;

#[test]
fn ebgp_prepends_asn() {
    let session = make_test_session(65001, 65002);
    let route = make_route(100);
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let as_paths = attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(as_paths.len(), 1);
    assert_eq!(
        as_paths[0].segments,
        vec![AsPathSegment::AsSequence(vec![65001, 65002])]
    );
}

#[test]
fn route_server_client_ebgp_does_not_prepend_asn() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    let route = make_route(100);
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let as_path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        as_path.segments,
        vec![AsPathSegment::AsSequence(vec![65002])],
    );
}

#[test]
fn route_server_client_ebgp_does_not_synthesize_as_path() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    let route = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(!attrs.iter().any(|a| matches!(a, PathAttribute::AsPath(_))));
    assert!(attrs.iter().any(|a| matches!(
        a,
        PathAttribute::NextHop(nh) if *nh == Ipv4Addr::new(10, 0, 0, 2)
    )));
}

#[test]
fn ebgp_strips_local_pref() {
    let session = make_test_session(65001, 65002);
    let route = make_route(200);
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(
        !attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(_)))
    );
}

#[test]
fn classic_export_strips_rr_attrs_only_for_ebgp() {
    let originator = Ipv4Addr::new(10, 0, 0, 42);
    let clusters = vec![Ipv4Addr::new(10, 0, 0, 7), Ipv4Addr::new(10, 0, 0, 8)];
    let rr_attrs = vec![
        PathAttribute::OriginatorId(originator),
        PathAttribute::ClusterList(clusters),
    ];
    for (remote_asn, route_server_client) in [(65002, false), (65002, true), (65001, false)] {
        let mut session = make_test_session(65001, remote_asn);
        session.config.route_server_client = route_server_client;
        let mut route = make_route(100);
        route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
        route.peer_router_id = originator;
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.extend(rr_attrs.clone());
        });
        let is_ebgp = remote_asn != 65001;
        let attrs =
            session.prepare_outbound_attributes(&route, is_ebgp, Ipv4Addr::new(10, 0, 0, 1), None);
        let mut actual = attrs
            .into_iter()
            .filter(|attr| {
                matches!(
                    attr,
                    PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_)
                )
            })
            .collect::<Vec<_>>();
        let mut expected = if is_ebgp { vec![] } else { rr_attrs.clone() };
        actual.sort_by_key(PathAttribute::type_code);
        expected.sort_by_key(PathAttribute::type_code);
        assert_eq!(
            actual, expected,
            "remote_asn={remote_asn}, route_server_client={route_server_client}"
        );
    }
}

#[test]
fn ibgp_preserves_local_pref() {
    let session = make_test_session(65001, 65001);
    let route = make_route(200);
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    let lp = attrs.iter().find_map(|a| match a {
        PathAttribute::LocalPref(lp) => Some(*lp),
        _ => None,
    });
    assert_eq!(lp, Some(200));
}

#[test]
fn ebgp_sets_next_hop() {
    let session = make_test_session(65001, 65002);
    let route = make_route(100);
    // In production, local_ipv4 is extracted from the TCP stream's local
    // address. Test sessions have no real stream, so the caller provides
    // the address directly. Here we simulate a real local address.
    let local_ipv4 = Ipv4Addr::new(172, 16, 0, 1);
    let attrs = session.prepare_outbound_attributes(&route, true, local_ipv4, None);
    let nh = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::NextHop(nh) => Some(*nh),
            _ => None,
        })
        .unwrap();
    assert_eq!(nh, local_ipv4);
}

#[test]
fn route_server_client_ebgp_preserves_next_hop() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    let route = make_route(100);
    let attrs =
        session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(172, 16, 0, 1), None);
    let nh = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::NextHop(nh) => Some(*nh),
            _ => None,
        })
        .unwrap();
    assert_eq!(nh, Ipv4Addr::new(10, 0, 0, 2));
}

#[test]
fn route_server_client_force_next_hop_self_still_wins() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    let route = make_route(100);
    let local_ipv4 = Ipv4Addr::new(172, 16, 0, 1);
    let attrs = session.prepare_outbound_attributes(
        &route,
        true,
        local_ipv4,
        Some(&rustbgpd_policy::NextHopAction::Self_),
    );
    let nh = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::NextHop(nh) => Some(*nh),
            _ => None,
        })
        .unwrap();
    assert_eq!(nh, local_ipv4);
}

/// RFC 9494 §4.6 intra-AS exception: an LLGR-stale route advertised to
/// an iBGP peer that did NOT advertise the LLGR capability carries
/// `NO_EXPORT` and `LOCAL_PREF` zero — and keeps the `LLGR_STALE`
/// community, which "MUST NOT be removed when the route is further
/// advertised". (eBGP peers without LLGR never see the route: the RIB
/// export gate suppresses it at staging.)
#[test]
fn llgr_stale_to_non_llgr_ibgp_peer_carries_no_export_and_lpref_zero() {
    let session = make_test_session(65001, 65001);
    let route = Route {
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::LocalPref(100),
            PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_LLGR_STALE]),
        ]),
        ..make_route(100)
    };
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    let comms = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::Communities(comms) => Some(comms),
            _ => None,
        })
        .expect("communities attribute present");
    assert!(
        comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "LLGR_STALE must not be removed on re-advertisement"
    );
    assert!(
        comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT),
        "§4.6 requires NO_EXPORT toward a non-LLGR iBGP peer"
    );
    assert_eq!(
        attrs
            .iter()
            .filter_map(|attr| match attr {
                PathAttribute::LocalPref(value) => Some(*value),
                _ => None,
            })
            .collect::<Vec<_>>(),
        vec![0],
        "§4.6 requires exactly one LOCAL_PREF zero toward a non-LLGR iBGP peer"
    );
    // Everything else rides through untouched.
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::Origin(Origin::Igp)))
    );
}

#[test]
fn llgr_rewrite_preserves_partial_communities() {
    let session = make_test_session(65001, 65001);
    let route = Route {
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::LocalPref(100),
            PathAttribute::CommunitiesPartial(vec![rustbgpd_wire::COMMUNITY_LLGR_STALE]),
        ]),
        ..make_route(100)
    };

    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    let communities = attrs
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::CommunitiesPartial(values) => Some(values),
            _ => None,
        })
        .expect("LLGR rewrite retains Partial");
    assert!(communities.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(communities.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));
    assert_eq!(
        attrs
            .iter()
            .filter_map(|attr| match attr {
                PathAttribute::LocalPref(value) => Some(*value),
                _ => None,
            })
            .collect::<Vec<_>>(),
        vec![0]
    );
}

#[test]
fn outbound_attribute_preparation_preserves_partial_community_variants() {
    let session = make_test_session(65001, 65002);
    let community = 0x0001_0002;
    let extended = rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE8_0000_0064);
    let large = rustbgpd_wire::LargeCommunity::new(65_000, 1, 100);
    let route = Route {
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::CommunitiesPartial(vec![community]),
            PathAttribute::ExtendedCommunitiesPartial(vec![extended]),
            PathAttribute::LargeCommunitiesPartial(vec![large]),
        ]),
        ..make_route(100)
    };

    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(matches!(
        attrs.iter().find(|attr| attr.communities().is_some()),
        Some(PathAttribute::CommunitiesPartial(values)) if values == &[community]
    ));
    assert!(matches!(
        attrs
            .iter()
            .find(|attr| attr.extended_communities().is_some()),
        Some(PathAttribute::ExtendedCommunitiesPartial(values)) if values == &[extended]
    ));
    assert!(matches!(
        attrs
            .iter()
            .find(|attr| attr.large_communities().is_some()),
        Some(PathAttribute::LargeCommunitiesPartial(values)) if values == &[large]
    ));

    let mut wire = Vec::new();
    rustbgpd_wire::attribute::encode_path_attributes(&attrs, &mut wire, true, false).unwrap();
    for (type_code, value) in [
        (8, community.to_be_bytes().to_vec()),
        (16, extended.as_u64().to_be_bytes().to_vec()),
        (
            32,
            [large.global_admin, large.local_data1, large.local_data2]
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .collect(),
        ),
    ] {
        let mut frame = vec![0xe0, type_code, u8::try_from(value.len()).unwrap()];
        frame.extend(value);
        assert!(wire.windows(frame.len()).any(|window| window == frame));
    }
}

#[test]
fn plain_ebgp_strips_non_transitive_extended_communities_for_unicast() {
    let session = make_test_session(65001, 65002);
    let transitive = rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE8_0000_0064);
    let non_transitive = rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID;
    let route = Route {
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::ExtendedCommunities(vec![transitive, non_transitive]),
        ]),
        ..make_route(100)
    };

    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(matches!(
        attrs
            .iter()
            .find(|attr| attr.extended_communities().is_some()),
        Some(PathAttribute::ExtendedCommunities(values)) if values == &[transitive]
    ));

    let route = Route {
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::ExtendedCommunitiesPartial(vec![non_transitive]),
        ]),
        ..make_route(100)
    };
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(
        attrs
            .iter()
            .all(|attr| attr.extended_communities().is_none()),
        "an empty filtered attribute is removed rather than encoded"
    );
}

#[test]
fn plain_ebgp_strips_non_transitive_extended_communities_for_mp_export() {
    let session = make_test_session(65001, 65002);
    let transitive = rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE8_0000_0064);
    let non_transitive = rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID;
    let mut route = make_flowspec_route();
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::ExtendedCommunitiesPartial(vec![
            non_transitive,
            transitive,
        ]));
    });

    let attrs = session.prepare_outbound_attributes_flowspec(&route, true);
    assert!(matches!(
        attrs
            .iter()
            .find(|attr| attr.extended_communities().is_some()),
        Some(PathAttribute::ExtendedCommunitiesPartial(values)) if values == &[transitive]
    ));
}

#[test]
fn non_transitive_extended_communities_preserve_on_exempt_or_opted_in_export() {
    let non_transitive = rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID;
    let route = Route {
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::ExtendedCommunitiesPartial(vec![non_transitive]),
        ]),
        ..make_route(100)
    };

    for (name, local_asn, remote_asn, route_server_client, opted_in) in [
        ("iBGP", 65001, 65001, false, false),
        ("route-server client", 65001, 65002, true, false),
        ("plain eBGP opt-in", 65001, 65002, false, true),
    ] {
        let mut session = make_test_session(local_asn, remote_asn);
        session.config.route_server_client = route_server_client;
        session.config.send_non_transitive_extended_communities = opted_in;
        let attrs = session.prepare_outbound_attributes(
            &route,
            local_asn != remote_asn,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
        );
        assert!(
            matches!(
                attrs
                    .iter()
                    .find(|attr| attr.extended_communities().is_some()),
                Some(PathAttribute::ExtendedCommunitiesPartial(values))
                    if values == &[non_transitive]
            ),
            "{name} must preserve the Partial attribute and value"
        );
    }
}

#[test]
fn route_server_client_ipv6_keeps_full_communities_and_strips_rr_attrs() {
    let standard = 0x0001_0001;
    let large = rustbgpd_wire::LargeCommunity::new(65001, 1, 2);
    let transitive = rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE8_0000_0064);
    let non_transitive = rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_INVALID;
    let originator = Ipv4Addr::new(10, 0, 0, 42);
    let clusters = vec![Ipv4Addr::new(10, 0, 0, 7)];
    let mut route = make_v6_unicast_route("2001:db8::2".parse().unwrap());
    route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
    route.peer_router_id = originator;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::Communities(vec![standard]),
        PathAttribute::LargeCommunities(vec![large]),
        PathAttribute::ExtendedCommunities(vec![transitive, non_transitive]),
        PathAttribute::OriginatorId(originator),
        PathAttribute::ClusterList(clusters),
    ]);
    for (remote_asn, route_server_client, keep_rr) in [(65002, true, false), (65001, false, true)] {
        let mut session = make_test_session(65001, remote_asn);
        session.config.route_server_client = route_server_client;
        let attrs = session.prepare_outbound_attributes(
            &route,
            remote_asn != 65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
        );
        assert!(attrs.contains(&PathAttribute::Communities(vec![standard])));
        assert!(attrs.contains(&PathAttribute::LargeCommunities(vec![large])));
        assert!(matches!(
            attrs.iter().find(|attr| attr.extended_communities().is_some()),
            Some(PathAttribute::ExtendedCommunities(values))
                if values == &[transitive, non_transitive]
        ));
        assert_eq!(
            attrs.iter().any(|attr| matches!(
                attr,
                PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_)
            )),
            keep_rr,
            "remote_asn={remote_asn}, route_server_client={route_server_client}"
        );
    }
}

#[test]
fn ipv6_extended_communities_filter_on_unicast_and_mp_export() {
    let session = make_test_session(65001, 65002);
    let transitive = rustbgpd_wire::Ipv6ExtendedCommunity::from_flowspec_redirect_to_ip(
        "2001:db8::10".parse().unwrap(),
        false,
    );
    let other = rustbgpd_wire::Ipv6ExtendedCommunity::from_flowspec_redirect_to_ip(
        "2001:db8::20".parse().unwrap(),
        true,
    );
    let mut raw = *transitive.as_bytes();
    raw[0] = 0x40;
    let non_transitive = rustbgpd_wire::Ipv6ExtendedCommunity::new(raw);
    for partial in [false, true] {
        let attribute = |values| {
            if partial {
                PathAttribute::Ipv6ExtendedCommunitiesPartial(values)
            } else {
                PathAttribute::Ipv6ExtendedCommunities(values)
            }
        };
        for (values, retained) in [
            (
                vec![transitive, other, transitive],
                vec![transitive, other, transitive],
            ),
            (
                vec![
                    non_transitive,
                    transitive,
                    other,
                    non_transitive,
                    transitive,
                ],
                vec![transitive, other, transitive],
            ),
            (vec![non_transitive, non_transitive], vec![]),
        ] {
            let mut route = make_route(100);
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(attribute(values.clone()));
            });
            let mut flowspec = make_flowspec_route();
            AttrSet::edit(&mut flowspec.attributes, |attrs| {
                attrs.push(attribute(values));
            });
            let expected = (!retained.is_empty()).then(|| attribute(retained));
            for attrs in [
                session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None),
                session.prepare_outbound_attributes_flowspec(&flowspec, true),
            ] {
                assert_eq!(
                    attrs.iter().find(|attr| attr.type_code() == 25),
                    expected.as_ref(),
                    "Partial={partial} must retain only transitive values, in order"
                );
                let mut encoded = Vec::new();
                rustbgpd_wire::attribute::encode_path_attributes(&attrs, &mut encoded, true, false)
                    .unwrap();
                let decoded =
                    rustbgpd_wire::attribute::decode_path_attributes(&encoded, true, &[]).unwrap();
                assert_eq!(
                    decoded.iter().find(|attr| attr.type_code() == 25),
                    expected.as_ref()
                );
            }
        }
    }
}

#[test]
fn ipv6_extended_communities_preserve_on_exempt_or_opted_in_export() {
    let mut raw = [0x5a; 20];
    raw[0] = 0x40;
    let non_transitive = rustbgpd_wire::Ipv6ExtendedCommunity::new(raw);
    for partial in [false, true] {
        let attribute = if partial {
            PathAttribute::Ipv6ExtendedCommunitiesPartial(vec![non_transitive])
        } else {
            PathAttribute::Ipv6ExtendedCommunities(vec![non_transitive])
        };
        let mut route = make_route(100);
        AttrSet::edit(&mut route.attributes, |attrs| attrs.push(attribute.clone()));
        let mut flowspec = make_flowspec_route();
        AttrSet::edit(&mut flowspec.attributes, |attrs| {
            attrs.push(attribute.clone());
        });
        for (local_asn, remote_asn, route_server_client, opted_in) in [
            (65001, 65001, false, false),
            (65001, 65002, true, false),
            (65001, 65002, false, true),
        ] {
            let mut session = make_test_session(local_asn, remote_asn);
            session.config.route_server_client = route_server_client;
            session.config.send_non_transitive_extended_communities = opted_in;
            for attrs in [
                session.prepare_outbound_attributes(
                    &route,
                    local_asn != remote_asn,
                    Ipv4Addr::new(10, 0, 0, 1),
                    None,
                ),
                session.prepare_outbound_attributes_flowspec(&flowspec, local_asn != remote_asn),
            ] {
                assert_eq!(
                    attrs.iter().find(|attr| attr.type_code() == 25),
                    Some(&attribute)
                );
            }
        }
    }
}

/// A fresh (non-LLGR-stale) route toward the same non-LLGR iBGP peer is
/// untouched by the §4.6 rewrite: no `NO_EXPORT`, `LOCAL_PREF` preserved.
#[test]
fn fresh_route_to_non_llgr_ibgp_peer_unmodified() {
    let session = make_test_session(65001, 65001);
    let route = Route {
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::LocalPref(100),
            PathAttribute::Communities(vec![0x0001_0001]),
        ]),
        ..make_route(100)
    };
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(!attrs.iter().any(|a| {
        matches!(
            a,
            PathAttribute::Communities(comms)
                if comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT)
        )
    }));
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(100)))
    );
}

fn offer_llgr(negotiated: &mut NegotiatedSession) {
    negotiated.peer_capabilities = vec![
        Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 120,
            families: vec![],
        },
        Capability::LongLivedGracefulRestart(negotiated.peer_llgr_families.clone()),
    ];
}

#[test]
fn llgr_peer_keeps_llgr_stale_community() {
    for (remote_asn, capable, afi, local_prefs, no_export) in [
        (65001, true, Afi::Ipv4, vec![100], false),
        (65001, true, Afi::Ipv6, vec![100], false),
        (65001, false, Afi::Ipv4, vec![0], true),
        (65002, true, Afi::Ipv4, vec![], false),
    ] {
        let mut session = make_test_session(65001, remote_asn);
        let mut negotiated = negotiated_session(remote_asn, false);
        if capable {
            negotiated.peer_llgr_capable = true;
            negotiated.peer_llgr_families.push(LlgrFamily {
                afi,
                safi: Safi::Unicast,
                stale_time: 3600,
                forwarding_preserved: false,
            });
            offer_llgr(&mut negotiated);
        }
        session.negotiated = Some(Arc::new(negotiated));
        let mut route = make_route(100);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_LLGR_STALE,
            ]));
        });
        let attrs = session.prepare_outbound_attributes(
            &route,
            remote_asn != 65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
        );
        let communities = attrs
            .iter()
            .find_map(PathAttribute::communities)
            .expect("LLGR_STALE community is preserved");
        assert!(communities.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
        assert_eq!(
            communities.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT),
            no_export,
            "remote_asn={remote_asn}, capable={capable}, afi={afi:?}"
        );
        assert_eq!(
            attrs
                .iter()
                .filter_map(|attr| match attr {
                    PathAttribute::LocalPref(value) => Some(*value),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            local_prefs,
            "remote_asn={remote_asn}, capable={capable}, afi={afi:?}"
        );
    }
}

#[test]
fn route_server_client_exports_graceful_shutdown_and_llgr_communities() {
    let marker = rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN;
    let llgr = rustbgpd_wire::COMMUNITY_LLGR_STALE;
    let ordinary = 0x0001_0001;
    for mut route in [
        make_route(100),
        make_v6_unicast_route("2001:db8::2".parse().unwrap()),
    ] {
        let mut session = make_test_session(65001, 65002);
        session.config.route_server_client = true;
        session.advertise_graceful_shutdown = true;
        route.status.set_llgr_stale(true);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![ordinary]));
        });
        let attrs =
            session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
        let communities = attrs
            .iter()
            .find_map(PathAttribute::communities)
            .expect("communities");
        assert!(communities.contains(&ordinary));
        assert!(communities.contains(&marker));
        assert!(communities.contains(&llgr));
        assert!(!communities.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));
        assert!(
            !attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::LocalPref(_)))
        );
    }
}

#[test]
fn graceful_shutdown_preserves_communities_and_adds_marker_once() {
    let community = 0x0001_0001;
    let marker = rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN;
    for enabled in [false, true] {
        for already_present in [false, true] {
            for partial in [false, true] {
                let mut session = make_test_session(65001, 65002);
                session.advertise_graceful_shutdown = enabled;
                let mut route = make_route(100);
                let mut communities = vec![community];
                if already_present {
                    communities.push(marker);
                }
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(if partial {
                        PathAttribute::CommunitiesPartial(communities)
                    } else {
                        PathAttribute::Communities(communities)
                    });
                });
                let attrs = session.prepare_outbound_attributes(
                    &route,
                    true,
                    Ipv4Addr::new(10, 0, 0, 1),
                    None,
                );
                let community_attrs = attrs
                    .iter()
                    .filter(|attr| attr.communities().is_some())
                    .collect::<Vec<_>>();
                assert_eq!(community_attrs.len(), 1);
                assert_eq!(
                    matches!(community_attrs[0], PathAttribute::CommunitiesPartial(_)),
                    partial
                );
                let mut actual = community_attrs[0].communities().unwrap().to_vec();
                let mut expected = if enabled || already_present {
                    vec![community, marker]
                } else {
                    vec![community]
                };
                actual.sort_unstable();
                expected.sort_unstable();
                assert_eq!(
                    actual, expected,
                    "enabled={enabled}, already_present={already_present}, partial={partial}"
                );
            }
        }
    }
}

#[test]
fn route_server_client_still_strips_local_pref() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    let route = make_route(200);
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(
        !attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(_)))
    );
}

#[test]
fn ibgp_default_local_pref_when_missing() {
    let session = make_test_session(65001, 65001);
    let route = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    let lp = attrs.iter().find_map(|a| match a {
        PathAttribute::LocalPref(lp) => Some(*lp),
        _ => None,
    });
    assert_eq!(lp, Some(100));
}

#[test]
fn rr_does_not_add_originator_or_cluster_for_local_route() {
    let mut session = make_test_session(65001, 65001);
    session.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 9));
    let route = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(!attrs.iter().any(|a| matches!(
        a,
        PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_)
    )));
}

#[test]
fn rr_does_not_add_originator_or_cluster_for_ebgp_route() {
    let mut session = make_test_session(65001, 65001);
    session.config.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 9));
    let route = make_route(100);
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(!attrs.iter().any(|a| matches!(
        a,
        PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_)
    )));
}

#[test]
fn rr_adds_originator_and_cluster_for_ibgp_route() {
    let mut session = make_test_session(65001, 65001);
    let cluster_id = Ipv4Addr::new(10, 0, 0, 9);
    let source_id = Ipv4Addr::new(10, 0, 0, 42);
    session.config.cluster_id = Some(cluster_id);
    let mut route = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: source_id,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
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

    // RFC 4456 section 8: preserve the originator and prepend to the ordered path.
    let originator = Ipv4Addr::new(10, 0, 0, 43);
    let previous = [Ipv4Addr::new(10, 0, 0, 7), Ipv4Addr::new(10, 0, 0, 8)];
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.extend([
            PathAttribute::OriginatorId(originator),
            PathAttribute::ClusterList(previous.to_vec()),
        ]);
    });
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::OriginatorId(id) if *id == originator))
    );
    assert!(
        attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::ClusterList(ids)
        if ids.as_slice() == [cluster_id, previous[0], previous[1]]))
    );
}

// --- Private AS removal tests ---
#[test]
fn all_private_path_mode_remove() {
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![64512, 65000])],
    };
    let result = remove_private_asns(&path, RemovePrivateAs::Remove, 100);
    assert_eq!(result.segments.len(), 0);
}

#[test]
fn mixed_path_mode_remove_unchanged() {
    // 100 is public, 64512 is private — not all private, so unchanged
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![100, 64512, 200])],
    };
    let result = remove_private_asns(&path, RemovePrivateAs::Remove, 300);
    assert_eq!(result, path);
}

#[test]
fn mixed_path_mode_all() {
    // 100 and 200 are public, 64512 is private
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![100, 64512, 200])],
    };
    let result = remove_private_asns(&path, RemovePrivateAs::All, 300);
    assert_eq!(
        result.segments,
        vec![AsPathSegment::AsSequence(vec![100, 200])]
    );
}

#[test]
fn replace_mode() {
    // 100 is public, 64512 is private
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![100, 64512])],
    };
    let result = remove_private_asns(&path, RemovePrivateAs::Replace, 300);
    assert_eq!(
        result.segments,
        vec![AsPathSegment::AsSequence(vec![100, 300])]
    );
}

#[test]
fn four_byte_private_range() {
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![4_200_000_001])],
    };
    assert!(path.all_private());
    let result = remove_private_asns(&path, RemovePrivateAs::All, 100);
    assert_eq!(result.segments.len(), 0);
}

#[test]
fn as_set_filtering() {
    // 64512 is private, 100 is public
    let path = AsPath {
        segments: vec![AsPathSegment::AsSet(vec![64512, 100])],
    };
    let result = remove_private_asns(&path, RemovePrivateAs::All, 300);
    assert_eq!(result.segments, vec![AsPathSegment::AsSet(vec![100])]);
}

#[test]
fn empty_segment_dropped() {
    // First segment all-private → dropped; second segment has public ASN 100
    let path = AsPath {
        segments: vec![
            AsPathSegment::AsSequence(vec![64512]),
            AsPathSegment::AsSequence(vec![100]),
        ],
    };
    let result = remove_private_asns(&path, RemovePrivateAs::All, 300);
    assert_eq!(result.segments, vec![AsPathSegment::AsSequence(vec![100])]);
}

#[test]
fn disabled_noop() {
    let path = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![64512, 65000])],
    };
    let result = remove_private_asns(&path, RemovePrivateAs::Disabled, 100);
    assert_eq!(result, path);
}

#[test]
fn ibgp_unaffected() {
    let mut session = make_test_session(65001, 65001);
    session.config.remove_private_as = RemovePrivateAs::All;
    let mut route = make_route(100);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64512])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::LocalPref(100),
    ]);
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    let as_path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    // iBGP: no removal, no prepend — path unchanged
    assert_eq!(
        as_path.segments,
        vec![AsPathSegment::AsSequence(vec![64512])]
    );
}

#[test]
fn route_server_skipped() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    session.config.remove_private_as = RemovePrivateAs::All;
    let mut route = make_route(100);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64512])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ]);
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let as_path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    // Route server client: no removal, no prepend — path unchanged
    assert_eq!(
        as_path.segments,
        vec![AsPathSegment::AsSequence(vec![64512])]
    );
}

#[test]
fn flowspec_route_server_client_does_not_prepend_asn() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    let mut route = make_flowspec_route();
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64512])],
        }));
    });
    let attrs = session.prepare_outbound_attributes_flowspec(&route, true);
    let as_path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        as_path.segments,
        vec![AsPathSegment::AsSequence(vec![64512])]
    );
}

#[test]
fn route_server_client_ipv6_preserves_private_as_and_absent_path() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    session.config.remove_private_as = RemovePrivateAs::All;
    let mut route = make_v6_unicast_route("2001:db8::2".parse().unwrap());
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64512])],
        }),
        PathAttribute::LocalPref(300),
    ]);
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let as_path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        as_path.segments,
        vec![AsPathSegment::AsSequence(vec![64512])]
    );
    assert!(
        !attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(_)))
    );

    let mut bare = route;
    bare.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
    let attrs = session.prepare_outbound_attributes(&bare, true, Ipv4Addr::new(10, 0, 0, 1), None);
    assert!(!attrs.iter().any(|a| matches!(a, PathAttribute::AsPath(_))));
}

#[test]
fn flowspec_route_server_client_does_not_synthesize_as_path() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    let route = make_flowspec_route();
    let attrs = session.prepare_outbound_attributes_flowspec(&route, true);
    assert!(!attrs.iter().any(|a| matches!(a, PathAttribute::AsPath(_))));
}

#[test]
fn ebgp_remove_private_as_all_prepends_after_removal() {
    let mut session = make_test_session(100, 200);
    session.config.remove_private_as = RemovePrivateAs::All;
    let mut route = make_route(100);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64512, 65535])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ]);
    let attrs = session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let as_path = attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    // 64512 removed (private), 65535 kept (not private: 65535 > 65534)
    // Then our ASN 100 prepended
    assert_eq!(
        as_path.segments,
        vec![AsPathSegment::AsSequence(vec![100, 65535])]
    );
}

/// RFC 9252 service TLVs are structurally checked and kept opaque. Pin value
/// preservation through the receive path and normal iBGP/eBGP export.
#[tokio::test]
async fn evpn_srv6_prefix_sid_value_survives_receive_and_export() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel,
        RouteDistinguisher,
    };
    let (mut receiver, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::L2Vpn, Safi::Evpn)];
    receiver.negotiated = Some(Arc::new(negotiated));

    // RFC 9252 sections 3/3.1: structurally valid L2 Service TLV (6).
    let service = srv6_test_service(6);
    let prefix_sid = PathAttribute::Unknown(RawAttribute {
        flags: 0xe0,
        type_code: rustbgpd_wire::constants::attr_type::PREFIX_SID,
        data: Bytes::from(service),
    });
    let route = EvpnRoute::MacIp(EvpnMacIp {
        rd: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 100]),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        mac: MacAddress([0x02, 0, 0, 0, 0, 1]),
        ip: None,
        label1: MplsLabel::new(0x30), // Implicit NULL without SID transposition.
        label2: None,
    });
    let next_hop: IpAddr = "2001:db8::2".parse().unwrap();
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        prefix_sid.clone(),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop,
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![route.clone()],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    ];
    receiver
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::MpReach,
        ))
        .await;
    let RibUpdate::RoutesReceived { evpn_announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected the EVPN announcement to be accepted");
    };
    assert_eq!(evpn_announced.len(), 1);
    assert!(evpn_announced[0].attributes.contains(&prefix_sid));

    for remote_asn in [65001, 65003] {
        let mut exporter = make_test_session(65001, remote_asn);
        exporter.negotiated = Some(Arc::new(negotiated_session(remote_asn, false)));
        let profile = exporter.publish_export_profile();
        let candidate = profile.prepare_evpn_candidate(&evpn_announced[0]);
        let update = profile
            .build_mp_reach(
                candidate.afi,
                candidate.safi,
                candidate.next_hop,
                None,
                &candidate.attrs,
                export::ReachNlri::Evpn(&[candidate.nlri]),
                Ipv4UnicastMode::MpReach,
            )
            .unwrap();
        let parsed = update.parse(true, false, &[]).unwrap();
        assert!(
            parsed.attributes.contains(&prefix_sid),
            "peer ASN {remote_asn}"
        );
        assert!(parsed.attributes.iter().any(|attr| matches!(
            attr, PathAttribute::MpReachNlri(mp)
                if mp.evpn_announced == [route.clone()] && mp.next_hop == next_hop
        )));
    }
}

// Reserved octets, an unknown endpoint behavior, an unknown sub-TLV, and
// an unknown sub-sub-TLV all survive the bounded structural walk.
fn srv6_test_service(kind: u8) -> Vec<u8> {
    let mut value = vec![kind, 0, 40, 0xfe, 1, 0, 33, 0xfd];
    value.extend("2001:db8:100::1".parse::<Ipv6Addr>().unwrap().octets());
    value.extend([0xff, 0xff, 0xff, 0xfc]);
    value.extend([1, 0, 6, 32, 16, 16, 0, 0, 0]);
    value.extend([99, 0, 0]);
    value.extend([99, 0, 0]);
    value
}

#[tokio::test]
async fn vpn_srv6_prefix_sid_value_survives_receive_and_export() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let (mut receiver, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = vec![(afi, Safi::MplsVpn)];
        receiver.negotiated = Some(Arc::new(negotiated));
        let mut route = make_vpn_rib_route(3);
        route.next_hop = "2001:db8::2".parse().unwrap();
        if afi == Afi::Ipv6 {
            route.nlri.prefix = VpnPrefix::v6("2001:db8:100::".parse().unwrap(), 48).unwrap();
        }
        let prefix_sid = PathAttribute::Unknown(RawAttribute {
            flags: 0xe0,
            type_code: 40,
            data: Bytes::from(srv6_test_service(5)),
        });
        let mut attrs = route.attributes.to_vec();
        attrs.push(prefix_sid.clone());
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
                nlri: route.nlri.clone(),
            }],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
        receiver
            .process_update(UpdateMessage::build(
                &[],
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::MpReach,
            ))
            .await;
        let RibUpdate::VpnRoutesReceived {
            announced: vpn_announced,
            ..
        } = rib_rx.try_recv().unwrap()
        else {
            panic!("expected VPN announcement");
        };
        assert_eq!(vpn_announced.len(), 1);
        assert!(vpn_announced[0].attributes.contains(&prefix_sid));
        for remote_asn in [65001, 65003] {
            let mut exporter = make_test_session(65001, remote_asn);
            let mut negotiated = negotiated_session(remote_asn, false);
            negotiated.negotiated_families = vec![(afi, Safi::MplsVpn)];
            if afi == Afi::Ipv4 {
                negotiated
                    .extended_nexthop_families
                    .insert((afi, Safi::MplsVpn), Afi::Ipv6);
            }
            exporter.negotiated = Some(Arc::new(negotiated));
            let profile = exporter.publish_export_profile();
            let candidate = profile.prepare_vpn_candidate(&vpn_announced[0]).unwrap();
            let update = profile
                .build_mp_reach(
                    candidate.afi,
                    candidate.safi,
                    candidate.next_hop,
                    None,
                    &candidate.attrs,
                    export::ReachNlri::Vpn(&[candidate.nlri]),
                    Ipv4UnicastMode::MpReach,
                )
                .unwrap();
            let parsed = update.parse(true, false, &[]).unwrap();
            assert!(
                parsed.attributes.contains(&prefix_sid),
                "peer ASN {remote_asn}"
            );
            assert!(parsed.attributes.iter().any(|attr| matches!(attr,
                PathAttribute::MpReachNlri(mp) if mp.next_hop == route.next_hop
                && mp.vpn_announced.len() == 1 && mp.vpn_announced[0].nlri == route.nlri
            )));
        }
    }
}

fn make_ibgp_llgr_route(prefix: Prefix, next_hop: IpAddr, is_llgr_stale: bool) -> Route {
    Route {
        prefix,
        next_hop,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        status: (is_llgr_stale).into(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

#[test]
fn llgr_stale_flag_without_community_rewrites_for_non_llgr_ibgp() {
    let session = make_test_session(65001, 65001);
    let route = make_ibgp_llgr_route(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        true,
    );
    let attrs =
        session.prepare_outbound_attributes(&route, false, Ipv4Addr::new(10, 0, 0, 1), None);

    let local_prefs: Vec<u32> = attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::LocalPref(lp) => Some(*lp),
            _ => None,
        })
        .collect();
    assert_eq!(
        local_prefs,
        vec![0],
        "non-LLGR iBGP must receive exactly one LOCAL_PREF 0"
    );

    let comm_attrs: Vec<&[u32]> = attrs
        .iter()
        .filter_map(PathAttribute::communities)
        .collect();
    assert_eq!(comm_attrs.len(), 1, "exactly one COMMUNITIES attribute");
    assert!(
        comm_attrs[0].contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "LLGR_STALE must be re-attached: {:?}",
        comm_attrs[0]
    );
    assert!(
        comm_attrs[0].contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT),
        "NO_EXPORT must be attached: {:?}",
        comm_attrs[0]
    );

    // Partial COMMUNITIES attribute is preserved and re-tagged in place (no duplicate).
    let mut partial_route = route;
    partial_route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
        PathAttribute::CommunitiesPartial(vec![0xFDE9_0064]),
    ]);
    let partial_attrs = session.prepare_outbound_attributes(
        &partial_route,
        false,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
    );
    let partial_comms: Vec<&[u32]> = partial_attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::CommunitiesPartial(v) => Some(v.as_slice()),
            _ => None,
        })
        .collect();
    assert_eq!(partial_comms.len(), 1, "must keep CommunitiesPartial");
    assert!(
        !partial_attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::Communities(_))),
        "must not emit duplicate Communities alongside CommunitiesPartial"
    );
    assert!(partial_comms[0].contains(&0xFDE9_0064));
    assert!(partial_comms[0].contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(partial_comms[0].contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));
}

#[test]
fn llgr_stale_flag_mp_ipv6_unicast_and_vpn_for_non_llgr_ibgp() {
    // 1. IPv6 unicast (MP_REACH) to non-LLGR iBGP.
    let session = make_test_session(65001, 65001);
    let v6_route = make_ibgp_llgr_route(
        Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8:1::".parse().unwrap(),
            48,
        )),
        IpAddr::V6("2001:db8::2".parse().unwrap()),
        true,
    );
    let v6_attrs =
        session.prepare_outbound_attributes(&v6_route, false, Ipv4Addr::new(10, 0, 0, 1), None);
    let v6_lps: Vec<u32> = v6_attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::LocalPref(lp) => Some(*lp),
            _ => None,
        })
        .collect();
    assert_eq!(v6_lps, vec![0]);
    let v6_comms = v6_attrs
        .iter()
        .find_map(PathAttribute::communities)
        .expect("IPv6 MP_REACH stale route must carry COMMUNITIES");
    assert!(v6_comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(v6_comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));

    // 2. VPNv4 to non-LLGR iBGP.
    let vpn_route = rustbgpd_rib::VpnRibRoute {
        nlri: rustbgpd_wire::VpnNlri {
            labels: vec![rustbgpd_wire::MplsLabelEntry::try_new(100, 0, true).unwrap()],
            route_distinguisher: rustbgpd_wire::RouteDistinguisher([0, 0, 0xFD, 0xE9, 0, 0, 0, 1]),
            prefix: rustbgpd_wire::VpnPrefix::V4 {
                addr: Ipv4Addr::new(198, 51, 100, 0),
                len: 24,
            },
        },
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: std::time::Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        status: (true).into(),
        path_id: 0,
    };
    let vpn_attrs = session.prepare_outbound_attributes_vpn(&vpn_route, false);
    let vpn_lps: Vec<u32> = vpn_attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::LocalPref(lp) => Some(*lp),
            _ => None,
        })
        .collect();
    assert_eq!(vpn_lps, vec![0]);
    let vpn_comms = vpn_attrs
        .iter()
        .find_map(PathAttribute::communities)
        .expect("VPNv4 stale route must carry COMMUNITIES");
    assert!(vpn_comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(vpn_comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));
}

#[test]
fn llgr_stale_flag_llgr_capable_peers_keep_llgr_stale_without_no_export_or_lp0() {
    // 1. LLGR-capable iBGP peer gets LLGR_STALE without NO_EXPORT or LOCAL_PREF 0.
    let mut internal_session = make_test_session(65001, 65001);
    let mut negotiated = negotiated_session(65001, false);
    negotiated.peer_llgr_capable = true;
    negotiated.peer_llgr_families = vec![
        rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: false,
            stale_time: 3600,
        },
        rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            forwarding_preserved: false,
            stale_time: 3600,
        },
    ];
    offer_llgr(&mut negotiated);
    internal_session.negotiated = Some(Arc::new(negotiated));
    let route = make_ibgp_llgr_route(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        true,
    );
    let attrs = internal_session.prepare_outbound_attributes(
        &route,
        false,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
    );
    let lps: Vec<u32> = attrs
        .iter()
        .filter_map(|a| match a {
            PathAttribute::LocalPref(lp) => Some(*lp),
            _ => None,
        })
        .collect();
    assert_eq!(lps, vec![100], "LLGR-capable iBGP keeps LOCAL_PREF 100");
    let comms = attrs
        .iter()
        .find_map(PathAttribute::communities)
        .expect("LLGR-capable iBGP still receives LLGR_STALE");
    assert!(comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(
        !comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT),
        "LLGR-capable peer must not receive NO_EXPORT: {comms:?}"
    );

    // 2. LLGR-capable eBGP peer gets LLGR_STALE without NO_EXPORT or LOCAL_PREF.
    let mut external_session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_llgr_capable = true;
    negotiated.peer_llgr_families = vec![rustbgpd_wire::LlgrFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: false,
        stale_time: 3600,
    }];
    offer_llgr(&mut negotiated);
    external_session.negotiated = Some(Arc::new(negotiated));
    let attrs = external_session.prepare_outbound_attributes(
        &route,
        true,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
    );
    assert!(
        !attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::LocalPref(_))),
        "eBGP must not receive LOCAL_PREF"
    );
    let comms = attrs
        .iter()
        .find_map(PathAttribute::communities)
        .expect("LLGR-capable eBGP still receives LLGR_STALE");
    assert!(comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(!comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));
}

#[test]
fn prepared_attr_cache_separates_fresh_and_stale_routes_with_equal_post_policy_attrs() {
    let session = make_test_session(65001, 65001);
    let profile = session.publish_export_profile();
    let shared_attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
    ]);
    let mut fresh = make_ibgp_llgr_route(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        false,
    );
    fresh.attributes = Arc::clone(&shared_attrs);
    let mut stale = fresh.clone();
    stale.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 128), 25));
    stale.status.set_llgr_stale(true);

    let mut cache = export::PreparedAttrCache::default();
    let fresh_attrs = profile
        .prepared_unicast_attributes_cached(&mut cache, &fresh, None)
        .with_next_hop();
    let stale_attrs = profile
        .prepared_unicast_attributes_cached(&mut cache, &stale, None)
        .with_next_hop();

    assert!(fresh_attrs.contains(&PathAttribute::LocalPref(100)));
    assert!(
        fresh_attrs
            .iter()
            .find_map(PathAttribute::communities)
            .is_none()
    );

    assert!(
        stale_attrs.contains(&PathAttribute::LocalPref(0)),
        "stale route must not reuse fresh cached attributes: {stale_attrs:?}"
    );
    let stale_comms = stale_attrs
        .iter()
        .find_map(PathAttribute::communities)
        .expect("stale route must carry LLGR_STALE and NO_EXPORT");
    assert!(stale_comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(stale_comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));

    // MpAttrCache must also separate fresh and stale MP routes sharing one AttrSet Arc.
    let mut mp_cache = export::MpAttrCache::default();
    let mp_fresh = profile.prepare_mp_attributes_cached(
        &mut mp_cache,
        &shared_attrs,
        rustbgpd_rib::RouteOrigin::Ibgp,
        Ipv4Addr::new(10, 0, 0, 2),
        (Afi::Ipv4, Safi::MplsVpn),
        false,
    );
    let mp_stale = profile.prepare_mp_attributes_cached(
        &mut mp_cache,
        &shared_attrs,
        rustbgpd_rib::RouteOrigin::Ibgp,
        Ipv4Addr::new(10, 0, 0, 2),
        (Afi::Ipv4, Safi::MplsVpn),
        true,
    );
    assert!(!Arc::ptr_eq(&mp_fresh, &mp_stale));
    assert!(mp_fresh.contains(&PathAttribute::LocalPref(100)));
    assert!(
        mp_fresh
            .iter()
            .find_map(PathAttribute::communities)
            .is_none()
    );
    assert!(mp_stale.contains(&PathAttribute::LocalPref(0)));
    let mp_stale_comms = mp_stale
        .iter()
        .find_map(PathAttribute::communities)
        .expect("stale MP route must carry LLGR_STALE and NO_EXPORT");
    assert!(mp_stale_comms.contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE));
    assert!(mp_stale_comms.contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT));
}

/// The frames a non-LLGR iBGP member sends for `update` through the shared
/// group encoder or its own private one.
async fn llgr_wire_attributes(
    family: (Afi, Safi),
    mut update: OutboundRouteUpdate,
    shared: bool,
) -> Vec<Vec<PathAttribute>> {
    let mut member = make_test_session(65001, 65001);
    let mut negotiated = negotiated_session(65001, false);
    negotiated.negotiated_families = vec![family];
    member.negotiated = Some(Arc::new(negotiated));
    let (bulk, mut frames) = mpsc::channel(4);
    member.writer_bulk_tx = Some(bulk);
    update.exact_export_snapshot = Some(member.publish_export_profile());
    if shared {
        update.shared_group_encode = Some(Arc::new(rustbgpd_rib::SharedGroupEncode::default()));
        assert!(member.prepare_shared_group(&update).await.is_some());
    } else {
        member.test_drain_outbound(update).await;
    }
    let mut sent = Vec::new();
    while let Ok(mut frame) = frames.try_recv() {
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected UPDATE")
        };
        sent.push(message.parse(true, false, &[]).unwrap().attributes);
    }
    sent
}

/// A fresh and a stale route share one post-policy attribute set. Every
/// encoder that memoizes prepared attributes sends them as two UPDATEs, and
/// only the stale one carries the RFC 9494 §4.6 form.
#[tokio::test]
async fn shared_and_private_encoders_send_the_llgr_form_for_stripped_stale_routes() {
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let evpn = (Afi::L2Vpn, Safi::Evpn);
    let labeled = (Afi::Ipv4, Safi::LabeledUnicast);
    let unicast = (Afi::Ipv4, Safi::Unicast);
    for (family, shared) in [
        (unicast, false),
        (unicast, true),
        (vpn, false),
        (vpn, true),
        (evpn, false),
        (evpn, true),
        (labeled, false),
    ] {
        let mut update = OutboundRouteUpdate::default();
        if family == unicast {
            let prefix = |octet| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24));
            let fresh = make_ibgp_llgr_route(prefix(1), "10.0.0.2".parse().unwrap(), false);
            let mut stale = fresh.clone();
            stale.prefix = prefix(2);
            stale.status.set_llgr_stale(true);
            update.announce = vec![fresh, stale].into();
            update.next_hop_override = vec![None, None].into();
        } else if family == vpn {
            let fresh = make_vpn_rib_route(101);
            let mut stale = fresh.clone();
            stale.nlri.route_distinguisher = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 2]);
            stale.status.set_llgr_stale(true);
            update.vpn_announce = vec![fresh, stale].into();
        } else if family == evpn {
            let fresh = make_smet_route(2);
            let mut stale = fresh.clone();
            if let EvpnRoute::Smet(smet) = &mut stale.route {
                smet.ethernet_tag = rustbgpd_wire::EthernetTagId(200);
            }
            stale.is_llgr_stale = true;
            update.evpn_announce = vec![fresh, stale].into();
        } else {
            let fresh = make_labeled_rib_route(101);
            let mut stale = fresh.clone();
            stale.nlri.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24));
            stale.is_llgr_stale = true;
            update.labeled_announce = vec![fresh, stale];
        }
        let mut forms: Vec<(u32, Vec<u32>)> = llgr_wire_attributes(family, update, shared)
            .await
            .iter()
            .map(|attrs| {
                let local_pref = attrs
                    .iter()
                    .find_map(|attr| match attr {
                        PathAttribute::LocalPref(value) => Some(*value),
                        _ => None,
                    })
                    .expect("iBGP carries LOCAL_PREF");
                let communities = attrs.iter().find_map(PathAttribute::communities);
                (local_pref, communities.unwrap_or_default().to_vec())
            })
            .collect();
        forms.sort_unstable();
        let stale_communities = vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
            rustbgpd_wire::COMMUNITY_NO_EXPORT,
        ];
        assert_eq!(
            forms,
            [(0, stale_communities), (100, vec![])],
            "{family:?} shared={shared}"
        );
    }
}

/// Our AS goes in front of the path; an `AS_SET` behind it stays a set, or
/// the receiver would count and order its members as hops.
#[test]
fn prepending_our_as_keeps_an_as_set() {
    let session = make_test_session(65001, 65002);
    let set = AsPathSegment::AsSet(vec![65010, 65020]);
    for (received, sent) in [
        (
            vec![AsPathSegment::AsSequence(vec![65003]), set.clone()],
            vec![AsPathSegment::AsSequence(vec![65001, 65003]), set.clone()],
        ),
        (
            vec![set.clone()],
            vec![AsPathSegment::AsSequence(vec![65001]), set.clone()],
        ),
    ] {
        let attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: received }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ];
        let unicast = replace_route_attrs(&make_route(100), attributes.clone());
        let mut vpn = make_vpn_rib_route(100);
        vpn.attributes = AttrSet::new(attributes);
        let next_hop = Ipv4Addr::new(10, 0, 0, 1);
        for attrs in [
            session.prepare_outbound_attributes(&unicast, true, next_hop, None),
            session.prepare_outbound_attributes_vpn(&vpn, true),
        ] {
            let path = attrs.iter().find_map(|attr| match attr {
                PathAttribute::AsPath(path) => Some(&path.segments),
                _ => None,
            });
            assert_eq!(path, Some(&sent));
        }
    }
}

#[test]
fn remove_private_as_covers_the_members_of_an_as_set() {
    let set = |asns: &[u32]| vec![AsPathSegment::AsSet(asns.to_vec())];
    for (mode, received, sent) in [
        (RemovePrivateAs::Remove, set(&[64512, 65000]), vec![]),
        (
            RemovePrivateAs::Replace,
            set(&[64512, 100]),
            set(&[300, 100]),
        ),
    ] {
        let path = AsPath { segments: received };
        assert_eq!(
            remove_private_asns(&path, mode, 300).segments,
            sent,
            "{mode:?}"
        );
    }
}

/// Every scoped reflected family keeps an inherited `ORIGINATOR_ID` and
/// prepends the local cluster to an inherited `CLUSTER_LIST` toward iBGP, and
/// strips both toward eBGP.
#[test]
fn scoped_mp_reflection_keeps_inherited_originator_and_cluster_list() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, MacAddress, MplsLabel,
    };

    let local_cluster = Ipv4Addr::new(10, 0, 0, 9);
    let upstream_cluster = Ipv4Addr::new(10, 0, 0, 8);
    let source_id = Ipv4Addr::new(10, 0, 0, 42);
    let upstream_id = Ipv4Addr::new(10, 0, 0, 43);
    let mut ibgp_session = make_test_session(65001, 65001);
    ibgp_session.config.cluster_id = Some(local_cluster);
    let ibgp = ibgp_session.publish_export_profile();
    let mut ebgp_session = make_test_session(65001, 65002);
    ebgp_session.config.cluster_id = Some(local_cluster);
    let ebgp = ebgp_session.publish_export_profile();

    let inherited_attrs = || {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(200),
            PathAttribute::OriginatorId(upstream_id),
            PathAttribute::ClusterList(vec![upstream_cluster]),
        ]
    };
    let assert_chain = |label: &str, attrs: &[PathAttribute], reflected: bool| {
        let originator = attrs.iter().find_map(|attr| match attr {
            PathAttribute::OriginatorId(id) => Some(*id),
            _ => None,
        });
        let clusters = attrs.iter().find_map(|attr| match attr {
            PathAttribute::ClusterList(ids) => Some(ids.clone()),
            _ => None,
        });
        if reflected {
            assert_eq!(originator, Some(upstream_id), "{label}");
            assert_eq!(
                clusters,
                Some(vec![local_cluster, upstream_cluster]),
                "{label}"
            );
        } else {
            assert_eq!(originator, None, "{label}");
            assert_eq!(clusters, None, "{label}");
        }
    };

    for family in [
        rustbgpd_rib::BgpLsFamily::LinkState,
        rustbgpd_rib::BgpLsFamily::LinkStateVpn,
    ] {
        let mut route = make_bgpls_route(0xaa);
        route.family = family;
        if family == rustbgpd_rib::BgpLsFamily::LinkStateVpn {
            route.nlri.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
        }
        route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
        route.peer_router_id = source_id;
        route.attributes = AttrSet::new(inherited_attrs());
        let label = format!("BGP-LS {family:?}");
        assert_chain(&label, &ibgp.prepare_bgpls_attributes(&route), true);
        assert_chain(&label, &ebgp.prepare_bgpls_attributes(&route), false);
    }

    for prefix in [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64)),
    ] {
        let mut route = make_labeled_rib_route(100);
        route.nlri.prefix = prefix;
        route.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
        route.peer_router_id = source_id;
        route.attributes = AttrSet::new(inherited_attrs());
        let label = format!("labeled {prefix}");
        assert_chain(&label, &ibgp.prepare_labeled_attributes(&route), true);
        assert_chain(&label, &ebgp.prepare_labeled_attributes(&route), false);
    }

    let mut vpn = make_vpn_rib_route(100);
    vpn.nlri.prefix = VpnPrefix::v6("2001:db8:2::".parse().unwrap(), 64).unwrap();
    vpn.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
    vpn.peer_router_id = source_id;
    vpn.attributes = AttrSet::new(inherited_attrs());
    assert_chain("VPNv6", &ibgp.prepare_vpn_attributes(&vpn), true);
    assert_chain("VPNv6", &ebgp.prepare_vpn_attributes(&vpn), false);

    let mut rtc = make_rtc_rib_route(100);
    rtc.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
    rtc.peer_router_id = source_id;
    rtc.attributes = AttrSet::new(inherited_attrs());
    assert_chain("RTC", &ibgp.prepare_rtc_attributes(&rtc), true);
    assert_chain("RTC", &ebgp.prepare_rtc_attributes(&rtc), false);

    let mut evpn = make_smet_route(0);
    evpn.route = EvpnRoute::MacIp(EvpnMacIp {
        rd: "65000:100".parse().unwrap(),
        esi: EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        ethernet_tag: EthernetTagId(0),
        mac: MacAddress([2, 0, 0, 0, 0, 1]),
        ip: Some("192.0.2.1".parse().unwrap()),
        label1: MplsLabel::new(100),
        label2: None,
    });
    evpn.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
    evpn.peer_router_id = source_id;
    evpn.attributes = AttrSet::new(inherited_attrs());
    assert_chain("EVPN", &ibgp.prepare_evpn_attributes(&evpn), true);
    assert_chain("EVPN", &ebgp.prepare_evpn_attributes(&evpn), false);
}

/// Per-neighbor `local_asn` uses replace behavior: own, iBGP, and eBGP routes
/// prepend only `local_asn` (never `global_asn`), and route-server clients stay
/// transparent.
#[test]
fn local_asn_replace_outbound_as_path_and_rs_client() {
    let mut session = make_test_session(65001, 65002);
    session.config.peer = session.config.peer.clone().with_local_asn(65100);
    for (label, origin_type, input_path, expected_path) in [
        (
            "local",
            rustbgpd_rib::RouteOrigin::Local,
            vec![],
            vec![65100],
        ),
        (
            "ibgp",
            rustbgpd_rib::RouteOrigin::Ibgp,
            vec![65050],
            vec![65100, 65050],
        ),
        (
            "ebgp",
            rustbgpd_rib::RouteOrigin::Ebgp,
            vec![65003, 65004],
            vec![65100, 65003, 65004],
        ),
    ] {
        let mut route = make_route(65003);
        route.origin_type = origin_type;
        route.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: if input_path.is_empty() {
                    vec![]
                } else {
                    vec![AsPathSegment::AsSequence(input_path)]
                },
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ]);
        let attrs =
            session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
        let as_path = attrs
            .iter()
            .find_map(|a| match a {
                PathAttribute::AsPath(p) => Some(p),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            as_path.segments,
            vec![AsPathSegment::AsSequence(expected_path)],
            "{label} route must prepend only local_asn"
        );
    }

    let mut rs_session = make_test_session(65001, 65002);
    rs_session.config.peer = rs_session.config.peer.clone().with_local_asn(65100);
    rs_session.config.route_server_client = true;
    let mut rs_route = make_route(65003);
    rs_route.origin_type = rustbgpd_rib::RouteOrigin::Ebgp;
    rs_route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65003])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 3)),
    ]);
    let rs_attrs =
        rs_session.prepare_outbound_attributes(&rs_route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let rs_path = rs_attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        rs_path.segments,
        vec![AsPathSegment::AsSequence(vec![65003])],
        "route-server client with local_asn must remain AS_PATH-transparent"
    );
}

/// `remove_private_as = Replace` substitutes `local_asn`, and a 2-byte
/// `local_asn` under a 4-byte `global_asn` toward a 2-byte peer emits a pure
/// 2-byte `AS_PATH` with no `AS4_PATH` or `AS_TRANS`.
#[test]
fn local_asn_remove_private_replace_and_two_byte_peer() {
    let mut rpa_session = make_test_session(65001, 65002);
    rpa_session.config.peer = rpa_session.config.peer.clone().with_local_asn(65100);
    rpa_session.config.remove_private_as = RemovePrivateAs::Replace;
    let mut rpa_route = make_route(65003);
    rpa_route.origin_type = rustbgpd_rib::RouteOrigin::Ebgp;
    rpa_route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64512, 65535])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 3)),
    ]);
    let rpa_attrs =
        rpa_session.prepare_outbound_attributes(&rpa_route, true, Ipv4Addr::new(10, 0, 0, 1), None);
    let rpa_path = rpa_attrs
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        rpa_path.segments,
        vec![AsPathSegment::AsSequence(vec![65100, 65100, 65535])],
        "remove_private_as=replace must replace private ASNs with local_asn and prepend local_asn"
    );

    let mut old_peer_session = make_test_session(4_200_000_001, 65002);
    old_peer_session.config.peer = old_peer_session.config.peer.clone().with_local_asn(65100);
    let mut neg = negotiated_session(65002, false);
    neg.four_octet_as = false;
    old_peer_session.negotiated = Some(Arc::new(neg));
    let mut route2 = make_route(65003);
    route2.origin_type = rustbgpd_rib::RouteOrigin::Ebgp;
    route2.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65003])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 3)),
    ]);
    let attrs2 = old_peer_session.prepare_outbound_attributes(
        &route2,
        true,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
    );
    let update = UpdateMessage::build(
        &[rustbgpd_wire::Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        }],
        &[],
        &attrs2,
        false,
        false,
        Ipv4UnicastMode::Body,
    );
    let parsed = update.parse(false, false, &[]).unwrap();
    assert!(
        !parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::Unknown(raw) if raw.type_code == 17)),
        "2-byte local_asn to 2-byte peer must not emit AS4_PATH"
    );
    assert!(
        !update.path_attributes.windows(2).any(|w| w == [0x5b, 0xa0]),
        "2-byte local_asn to 2-byte peer must not emit AS_TRANS in wire attributes"
    );
    let wire_path = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        wire_path.segments,
        vec![AsPathSegment::AsSequence(vec![65100, 65003])]
    );
}

/// `keep-global` and `prepend-both` prepend `[local_asn, global_asn]` on
/// outbound eBGP advertisements (unicast IPv4 and MP IPv6).
#[test]
fn local_asn_mode_keep_global_and_prepend_both_outbound_as_path() {
    for mode in [
        rustbgpd_fsm::LocalAsnMode::KeepGlobal,
        rustbgpd_fsm::LocalAsnMode::PrependBoth,
    ] {
        let mut session = make_test_session(65001, 65002);
        session.config.peer = session
            .config
            .peer
            .clone()
            .with_local_asn(65100)
            .with_local_asn_mode(mode);

        for (label, origin_type, input_path, expected_path) in [
            (
                "local",
                rustbgpd_rib::RouteOrigin::Local,
                vec![],
                vec![65100, 65001],
            ),
            (
                "ibgp",
                rustbgpd_rib::RouteOrigin::Ibgp,
                vec![65050],
                vec![65100, 65001, 65050],
            ),
            (
                "ebgp",
                rustbgpd_rib::RouteOrigin::Ebgp,
                vec![65003, 65004],
                vec![65100, 65001, 65003, 65004],
            ),
        ] {
            let mut route = make_route(65003);
            route.origin_type = origin_type;
            route.attributes = AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: if input_path.is_empty() {
                        vec![]
                    } else {
                        vec![AsPathSegment::AsSequence(input_path)]
                    },
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            ]);
            let attrs =
                session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
            let as_path = attrs
                .iter()
                .find_map(|a| match a {
                    PathAttribute::AsPath(p) => Some(p),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                as_path.segments,
                vec![AsPathSegment::AsSequence(expected_path)],
                "{mode:?} {label} route must prepend [local_asn, global_asn]"
            );
        }
    }
}

/// Rule 5: when `global.asn` is 4-byte and `local_asn` is 2-byte, sending to a
/// 2-byte neighbor under `keep-global` or `prepend-both` must emit `AS_TRANS`
/// in 2-byte `AS_PATH` and carry the 4-byte `global_asn` in `AS4_PATH`.
#[test]
fn local_asn_mode_two_byte_peer_emits_as4_path_for_four_byte_global() {
    for mode in [
        rustbgpd_fsm::LocalAsnMode::KeepGlobal,
        rustbgpd_fsm::LocalAsnMode::PrependBoth,
    ] {
        let mut session = make_test_session(4_200_000_001, 65002);
        session.config.peer = session
            .config
            .peer
            .clone()
            .with_local_asn(65100)
            .with_local_asn_mode(mode);
        let mut neg = negotiated_session(65002, false);
        neg.four_octet_as = false;
        session.negotiated = Some(Arc::new(neg));

        let mut route = make_route(65003);
        route.origin_type = rustbgpd_rib::RouteOrigin::Ebgp;
        route.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65003])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 3)),
        ]);
        let attrs =
            session.prepare_outbound_attributes(&route, true, Ipv4Addr::new(10, 0, 0, 1), None);
        let update = UpdateMessage::build(
            &[rustbgpd_wire::Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            }],
            &[],
            &attrs,
            false,
            false,
            Ipv4UnicastMode::Body,
        );
        let parsed = update.parse(false, false, &[]).unwrap();
        // Raw 2-byte wire attributes contain AS_TRANS (23456 = 0x5ba0) and AS4_PATH (type 17).
        assert!(
            update.path_attributes.windows(2).any(|w| w == [0x5b, 0xa0]),
            "{mode:?}: 2-byte peer wire attributes must encode 4-byte global_asn as AS_TRANS"
        );
        // `UpdateMessage::parse(false, ...)` merges AS4_PATH back into the parsed AS_PATH
        // (RFC 6793 §4.2.3), confirming both AS_PATH and AS4_PATH are well-formed.
        let reconstructed = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::AsPath(p) => Some(p),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            reconstructed.segments,
            vec![AsPathSegment::AsSequence(vec![65100, 4_200_000_001, 65003])],
            "{mode:?}: AS_PATH + AS4_PATH must reconstruct [local_asn, global_asn, 65003]"
        );
    }
}

#[test]
fn local_asn_remove_private_as_omits_private_global_and_keeps_public_global() {
    let mut public_route = make_route(100);
    public_route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![64_496])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ]);

    for mode in [
        rustbgpd_fsm::LocalAsnMode::KeepGlobal,
        rustbgpd_fsm::LocalAsnMode::PrependBoth,
    ] {
        // Private 2-byte and 4-byte global ASNs are omitted whenever any
        // remove_private_as mode is enabled.
        for global_asn in [64_600_u32, 4_200_000_001_u32] {
            for remove_mode in [
                RemovePrivateAs::Remove,
                RemovePrivateAs::All,
                RemovePrivateAs::Replace,
            ] {
                let mut session = make_test_session(global_asn, 64_497);
                session.config.peer = session
                    .config
                    .peer
                    .clone()
                    .with_local_asn(64_499)
                    .with_local_asn_mode(mode);
                session.config.remove_private_as = remove_mode;
                let attrs = session.prepare_outbound_attributes(
                    &public_route,
                    true,
                    Ipv4Addr::new(10, 0, 0, 1),
                    None,
                );
                let as_path = attrs
                    .iter()
                    .find_map(|a| match a {
                        PathAttribute::AsPath(p) => Some(p),
                        _ => None,
                    })
                    .unwrap();
                assert_eq!(
                    as_path.segments,
                    vec![AsPathSegment::AsSequence(vec![64_499, 64_496])],
                    "mode={mode:?}, global={global_asn}, remove={remove_mode:?}: private global AS must be omitted"
                );
            }
        }

        // Public global ASN stays in [local_asn, global_asn, ...] even with remove_private_as = All.
        let mut session = make_test_session(64_500, 64_497);
        session.config.peer = session
            .config
            .peer
            .clone()
            .with_local_asn(64_499)
            .with_local_asn_mode(mode);
        session.config.remove_private_as = RemovePrivateAs::All;
        let attrs = session.prepare_outbound_attributes(
            &public_route,
            true,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
        );
        let as_path = attrs
            .iter()
            .find_map(|a| match a {
                PathAttribute::AsPath(p) => Some(p),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            as_path.segments,
            vec![AsPathSegment::AsSequence(vec![64_499, 64_500, 64_496])],
            "mode={mode:?}: public global AS must stay under remove_private_as = All"
        );
    }
}
