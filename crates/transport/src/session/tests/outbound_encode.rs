use super::*;
use rustbgpd_rib::AttrSet;

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one oracle pins rich IPv6 MP bytes, length, decoding, and attribute order"
)]
fn rich_ipv6_mp_iterator_build_matches_legacy_oracle() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65_001, 65_002);
    let mut negotiated = negotiated_session(65_002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let profile = session.publish_export_profile();
    let entries = [rustbgpd_wire::NlriEntry {
        path_id: 0,
        prefix: Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0x1000, 0, 0, 0, 0, 0),
            64,
        )),
    }];
    let base_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![65_000, 65_001, 65_002]),
                AsPathSegment::AsSequence(vec![65_010, 65_011]),
            ],
        }),
        PathAttribute::Communities((0..32).map(|value| 0xFDE8_0000 + value).collect()),
        PathAttribute::ExtendedCommunities(vec![rustbgpd_wire::ExtendedCommunity::new(
            0x0002_FDE8_0000_0007,
        )]),
        PathAttribute::LargeCommunities(vec![rustbgpd_wire::LargeCommunity::new(65_000, 7, 9)]),
        PathAttribute::ClusterList(vec![
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 11),
        ]),
        PathAttribute::Unknown(RawAttribute {
            flags: 0xE0,
            type_code: 99,
            data: Bytes::from(vec![0x5A; 96]),
        }),
    ];
    let next_hop = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1));
    let actual = profile
        .build_mp_reach(
            Afi::Ipv6,
            Safi::Unicast,
            next_hop,
            None,
            &base_attrs,
            export::ReachNlri::Unicast(&entries),
            rustbgpd_wire::Ipv4UnicastMode::MpReach,
        )
        .unwrap();
    // RFC 7606 §5.1: MP_REACH_NLRI is encoded first.
    let mut legacy_attrs = base_attrs;
    legacy_attrs.insert(
        0,
        PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            next_hop,
            link_local_next_hop: None,
            announced: entries.to_vec(),
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    );
    let expected = rustbgpd_wire::UpdateMessage::try_build(
        &[],
        &[],
        &legacy_attrs,
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::MpReach,
    )
    .unwrap();
    assert_eq!(actual, expected);
    assert_eq!(actual.path_attributes, expected.path_attributes);
    assert_eq!(actual.encoded_len(), expected.encoded_len());
    let mut actual_wire = Vec::new();
    let mut expected_wire = Vec::new();
    actual.encode_with_limit(&mut actual_wire, 65_535).unwrap();
    expected
        .encode_with_limit(&mut expected_wire, 65_535)
        .unwrap();
    assert_eq!(actual_wire, expected_wire);
    let digest = actual_wire
        .iter()
        .fold(0xcbf2_9ce4_8422_2325_u64, |digest, byte| {
            (digest ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    // Re-pinned when MP_REACH_NLRI moved first (RFC 7606 §5.1).
    assert_eq!(
        digest, 0x196b_0fc1_6401_75b3,
        "rich IPv6 MP bytes must match the pinned transport oracle"
    );
    assert_eq!(
        actual_wire.len(),
        354,
        "rich IPv6 MP length must match the pre-change transport oracle"
    );
    let parsed = actual.parse(true, false, &[]).unwrap();
    assert_eq!(parsed.attributes.len(), 8);
    assert!(matches!(
        parsed.attributes.first(),
        Some(PathAttribute::MpReachNlri(mp))
            if mp.afi == Afi::Ipv6 && mp.safi == Safi::Unicast && mp.announced == entries
    ));
}

#[tokio::test]
async fn send_route_update_batches_ipv4_routes_with_identical_attributes() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    let attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ]);
    let route1 = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: Arc::clone(&attrs),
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
    };
    let route2 = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
        ..route1.clone()
    };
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
        announce: vec![route1, route2].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None, None].into(),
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
    });
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    assert_eq!(parsed.announced.len(), 2);
}

fn announce_only(session: &PeerSession, announce: Vec<Route>) -> OutboundRouteUpdate {
    let next_hop_override = vec![None; announce.len()];
    OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce: announce.into(),
        next_hop_override: next_hop_override.into(),
        ..OutboundRouteUpdate::default()
    }
}

/// The same mixed path crosses two eBGP sessions with remove-private-AS all.
/// Only the ordinary peer should see stripping and the local prepend.
#[tokio::test]
async fn private_as_member_and_ebgp_on_the_wire() {
    let mixed = [64496, 64512, 4_200_000_001, 64497];
    for member in [true, false] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, mut wire) = connected_stream_pair().await;
        session.test_install_stream(client);
        install_dual_stack_session(&mut session, false);
        session.config.local_ipv6_nexthop = Some("2001:db8::1".parse().unwrap());
        session.config.route_server_client = member;
        session.config.remove_private_as = RemovePrivateAs::All;
        let expected = [AsPathSegment::AsSequence(if member {
            mixed.to_vec()
        } else {
            vec![65001, 64496, 64497]
        })];
        for mut route in [
            make_route(100),
            make_v6_unicast_route("2001:db8::2".parse().unwrap()),
        ] {
            let prefix = route.prefix;
            AttrSet::edit(&mut route.attributes, |attrs| {
                for attr in attrs {
                    if let PathAttribute::AsPath(path) = attr {
                        path.segments = vec![AsPathSegment::AsSequence(mixed.to_vec())];
                    }
                }
            });
            session.send_route_update(announce_only(&session, vec![route]));
            let Message::Update(msg) =
                tokio::time::timeout(Duration::from_secs(3), read_single_bgp_message(&mut wire))
                    .await
                    .expect("missing announcement")
            else {
                panic!("expected UPDATE");
            };
            let parsed = msg.parse(true, false, &[]).unwrap();
            match prefix {
                Prefix::V4(v4) => assert_eq!(
                    parsed.announced,
                    [Ipv4NlriEntry {
                        path_id: 0,
                        prefix: v4
                    }]
                ),
                Prefix::V6(_) => assert!(parsed.attributes.iter().any(|attr| matches!(
                    attr, PathAttribute::MpReachNlri(mp)
                        if mp.announced == [NlriEntry { path_id: 0, prefix }]
                ))),
            }
            let path = parsed.attributes.iter().find_map(|attr| match attr {
                PathAttribute::AsPath(path) => Some(&path.segments),
                _ => None,
            });
            assert_eq!(
                path.expect("AS_PATH"),
                &expected,
                "member={member}, {prefix}"
            );
        }
    }
}

fn update_messages_sent(session: &PeerSession) -> f64 {
    counter_samples(&session.metrics, "bgp_messages_sent_total")
        .into_iter()
        .find(|(labels, _)| {
            labels.get("peer").map(String::as_str) == Some(session.peer_label.as_str())
                && labels.get("type").map(String::as_str) == Some("update")
        })
        .map_or(0.0, |(_, value)| value)
}

/// A resync replays routes whose post-policy attributes were allocated in
/// many RIB passes: equal values behind distinct `Arc`s. Grouping by pointer
/// emitted one UPDATE per allocation, and 5,000 of them overran the
/// 4,096-frame writer queue in one synchronous envelope, so a healthy peer
/// was torn down with Cease/8. Grouping by value packs them.
#[tokio::test]
async fn send_route_update_packs_equal_attributes_from_distinct_allocations() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let routes: Vec<Route> = (0..5_000u32)
        .map(|i| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | (i << 8)), 24)),
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            attributes: AttrSet::new(attrs.clone()),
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
        })
        .collect();
    let update = announce_only(&session, routes);
    session.send_route_update(update);
    assert!(
        session.writer_bulk_tx.is_some(),
        "writer queue saturated and the session was torn down"
    );
    let sent = update_messages_sent(&session);
    assert!(
        (1.0..=16.0).contains(&sent),
        "5,000 /24s with one attribute value need a handful of UPDATEs, sent {sent}"
    );
    let mut announced = std::collections::HashSet::new();
    while let Ok(message) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_bgp_message(&mut server),
    )
    .await
    {
        let Message::Update(msg) = message else {
            panic!("expected UPDATE");
        };
        let parsed = msg.parse(true, false, &[]).unwrap();
        for entry in parsed.announced {
            assert!(announced.insert(entry.prefix), "duplicate {}", entry.prefix);
        }
    }
    let expected: std::collections::HashSet<Ipv4Prefix> = (0..5_000u32)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | (i << 8)), 24))
        .collect();
    assert_eq!(announced, expected, "every route is announced exactly once");
}

/// The IPv6 `MP_REACH_NLRI` grouping keys on value too.
#[tokio::test]
async fn send_route_update_packs_equal_ipv6_attributes_from_distinct_allocations() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
    ];
    let route1 = Route {
        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64)),
        next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(attrs.clone()),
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
    };
    let route2 = Route {
        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 64)),
        attributes: AttrSet::new(attrs),
        ..route1.clone()
    };
    let update = announce_only(&session, vec![route1, route2]);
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
    assert_eq!(mp.announced.len(), 2);
}

fn v4_route_with(attributes: Arc<AttrSet>, third_octet: u8, next_hop: Ipv4Addr) -> Route {
    Route {
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(20, 0, third_octet, 0), 24)),
        next_hop: IpAddr::V4(next_hop),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes,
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
    }
}

fn plain_attrs() -> Vec<PathAttribute> {
    vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
    ]
}

/// Value grouping must not merge routes whose next hops differ: the
/// route-server passthrough next hop lands in the IPv4 body `NEXT_HOP`, so
/// equal source attributes behind distinct allocations still need one
/// UPDATE per next hop.
#[tokio::test]
async fn value_grouping_keeps_ipv4_body_next_hops_apart() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let first = v4_route_with(AttrSet::new(plain_attrs()), 1, Ipv4Addr::new(10, 0, 0, 2));
    let second = v4_route_with(AttrSet::new(plain_attrs()), 2, Ipv4Addr::new(10, 0, 0, 3));
    session.send_route_update(announce_only(&session, vec![first, second]));
    let mut next_hops = Vec::new();
    for _ in 0..2 {
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected UPDATE");
        };
        let parsed = msg.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), 1);
        next_hops.extend(parsed.attributes.iter().filter_map(|a| match a {
            PathAttribute::NextHop(nh) => Some(*nh),
            _ => None,
        }));
    }
    next_hops.sort_unstable();
    assert_eq!(
        next_hops,
        [Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)]
    );
}

/// IPv4 routes sent as `MP_REACH_NLRI` (scoped link-local Extended Next
/// Hop peer) group by value too: equal attributes behind distinct
/// allocations share one UPDATE, and every prefix is announced.
#[tokio::test]
async fn value_grouping_packs_ipv4_mp_reach_from_distinct_allocations() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    session.config.route_server_client = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    install_test_negotiated_session(&mut session, negotiated_session(65002, true));
    let routes: Vec<Route> = (1..=3u8)
        .map(|octet| {
            let mut route =
                v4_route_with(AttrSet::new(plain_attrs()), octet, Ipv4Addr::UNSPECIFIED);
            route.next_hop = IpAddr::V6("fe80::2".parse().unwrap());
            route.link_local_next_hop = Some("fe80::2".parse().unwrap());
            route.next_hop_scope = session.link_local_next_hop_scope.clone().map(Box::new);
            route.peer = PeerId::from_addr(IpAddr::V6("fe80::2".parse().unwrap()));
            route
        })
        .collect();
    session.send_route_update(announce_only(&session, routes));
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp.clone()),
            _ => None,
        })
        .expect("IPv4 announced as MP_REACH_NLRI");
    assert_eq!(mp.afi, Afi::Ipv4);
    let mut prefixes: Vec<Prefix> = mp.announced.iter().map(|entry| entry.prefix).collect();
    prefixes.sort_unstable();
    let mut expected: Vec<Prefix> = (1..=3u8)
        .map(|octet| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(20, 0, octet, 0), 24)))
        .collect();
    expected.sort_unstable();
    assert_eq!(prefixes, expected, "one UPDATE carries all three prefixes");
}

/// Same guard for the MP key, whose next hop is outside the attributes.
#[tokio::test]
async fn value_grouping_keeps_ipv6_next_hops_apart() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let mut routes = Vec::new();
    for (i, nh) in ["2001:db8::1", "2001:db8::2"].into_iter().enumerate() {
        let mut route = v4_route_with(AttrSet::new(plain_attrs()), 0, Ipv4Addr::UNSPECIFIED);
        route.prefix = Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 1 + u16::try_from(i).unwrap(), 0, 0, 0, 0, 0),
            64,
        ));
        route.next_hop = IpAddr::V6(nh.parse().unwrap());
        routes.push(route);
    }
    session.send_route_update(announce_only(&session, routes));
    let mut next_hops = Vec::new();
    for _ in 0..2 {
        let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
            panic!("expected UPDATE");
        };
        let parsed = msg.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachNlri(mp) => Some(mp.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(mp.announced.len(), 1);
        next_hops.push(mp.next_hop);
    }
    assert_ne!(next_hops[0], next_hops[1]);
}

/// Under Add-Path send, two paths of one prefix with equal attribute values
/// share an UPDATE but keep their own path identifiers.
#[tokio::test]
async fn value_grouping_keeps_add_path_identifiers() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Send);
    session.negotiated = Some(Arc::new(negotiated));
    let mut first = v4_route_with(AttrSet::new(plain_attrs()), 1, Ipv4Addr::new(10, 0, 0, 2));
    first.path_id = 7;
    let mut second = v4_route_with(AttrSet::new(plain_attrs()), 1, Ipv4Addr::new(10, 0, 0, 2));
    second.path_id = 9;
    session.send_route_update(announce_only(&session, vec![first, second]));
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, true, &[]).unwrap();
    let mut path_ids: Vec<u32> = parsed.announced.iter().map(|entry| entry.path_id).collect();
    path_ids.sort_unstable();
    assert_eq!(path_ids, [7, 9]);
}

#[tokio::test]
async fn send_route_update_splits_ipv6_routes_by_next_hop() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
    ]);
    let route1 = Route {
        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64)),
        next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: Arc::clone(&attrs),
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
    };
    let route2 = Route {
        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 64)),
        next_hop: IpAddr::V6("2001:db8::2".parse().unwrap()),
        ..route1.clone()
    };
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
        announce: vec![route1, route2].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![None, None].into(),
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
    });
    let Message::Update(first) = read_single_bgp_message(&mut server).await else {
        panic!("expected first UPDATE");
    };
    let first = first.parse(true, false, &[]).unwrap();
    let first_mp = first
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .unwrap();
    assert_eq!(first_mp.announced.len(), 1);
    let Message::Update(second) = read_single_bgp_message(&mut server).await else {
        panic!("expected second UPDATE");
    };
    let second = second.parse(true, false, &[]).unwrap();
    let second_mp = second
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .unwrap();
    assert_eq!(second_mp.announced.len(), 1);
    assert_ne!(first_mp.next_hop, second_mp.next_hop);
}

/// A single attribute group whose NLRI exceeds one 4096-byte UPDATE must be
/// split across multiple wire UPDATEs with every prefix advertised — not
/// truncated. Before the size-aware chunker, `send_route_update` built one
/// oversized UPDATE per attribute group; `enqueue_bulk` rejected it
/// (`MessageTooLong`) and returned early, silently advertising nothing while
/// the RIB believed the whole group was sent.
#[tokio::test]
async fn send_route_update_splits_oversized_ipv4_group_across_updates() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));

    // One shared attribute set + next hop => one attribute group. 1500 /24s
    // (4 NLRI bytes each = 6000 bytes) cannot fit a single 4096-byte UPDATE.
    let attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
    ]);
    let count: u32 = 1500;
    let route = |i: u32| Route {
        prefix: Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::from(0x1400_0000_u32 | (i << 8)),
            24,
        )),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: Arc::clone(&attrs),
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
    };
    let routes: Vec<Route> = (0..count).map(route).collect();
    let sent_before = session.config.neighbor_counters.updates_sent();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: routes.into(),
        next_hop_override: vec![None; count as usize].into(),
        ..empty_outbound_update()
    });

    // Drain every emitted UPDATE: each must fit the limit, and the union of
    // announced prefixes must cover all 1500 with none dropped or duplicated.
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut updates = 0usize;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(
            raw.len() <= 4096,
            "emitted UPDATE is {} bytes, over the 4096 limit",
            raw.len()
        );
        let mut buf = Bytes::from(raw);
        let Message::Update(u) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = u.parse(true, false, &[]).unwrap();
        for e in &parsed.announced {
            assert!(
                seen.insert(u32::from(e.prefix.addr)),
                "prefix advertised more than once"
            );
        }
        updates += 1;
    }
    assert!(
        updates >= 2,
        "oversized group must split across multiple UPDATEs, got {updates}"
    );
    assert_eq!(
        seen.len(),
        count as usize,
        "every prefix in the oversized group must be advertised"
    );
    assert_eq!(
        session.config.neighbor_counters.updates_sent() - sent_before,
        updates as u64,
        "updates_sent must count exactly the emitted wire UPDATEs"
    );
}

/// The withdrawal path has the same single-UPDATE construction as the
/// announcement path: a large IPv4 withdrawal set must also split across
/// multiple wire UPDATEs, none over 4096 bytes, covering every prefix.
#[tokio::test]
async fn send_route_update_splits_oversized_ipv4_withdrawals_across_updates() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.config.route_server_client = true;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));

    let count: u32 = 2000;
    let withdraw: Vec<(Prefix, u32)> = (0..count)
        .map(|i| {
            (
                Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from(0x1400_0000_u32 | (i << 8)),
                    24,
                )),
                0u32,
            )
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        withdraw,
        ..empty_outbound_update()
    });

    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut updates = 0usize;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(
            raw.len() <= 4096,
            "withdrawal UPDATE is {} bytes",
            raw.len()
        );
        let mut buf = Bytes::from(raw);
        let Message::Update(u) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = u.parse(true, false, &[]).unwrap();
        for e in &parsed.withdrawn {
            assert!(
                seen.insert(u32::from(e.prefix.addr)),
                "prefix withdrawn twice"
            );
        }
        updates += 1;
    }
    assert!(
        updates >= 2,
        "oversized withdrawal must split across multiple UPDATEs, got {updates}"
    );
    assert_eq!(
        seen.len(),
        count as usize,
        "every prefix in the oversized withdrawal must be sent"
    );
}

/// Extended Next Hop carries IPv4 NLRI in `MP_REACH` rather than the UPDATE
/// body. Keep that construction path covered by the same oversized-group
/// regression as ordinary IPv4 announcements.
#[tokio::test]
async fn send_route_update_splits_oversized_ipv4_mp_reach_across_updates() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    session.config.local_ipv6_nexthop = Some("fe80::1".parse().unwrap());
    session.config.route_server_client = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    install_test_negotiated_session(&mut session, negotiated_session(65002, true));

    let attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
    ]);
    let count: u32 = 1500;
    let routes: Vec<Route> = (0..count)
        .map(|i| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(0x1400_0000_u32 | (i << 8)),
                24,
            )),
            next_hop: IpAddr::V6("fe80::2".parse().unwrap()),
            link_local_next_hop: Some("fe80::2".parse().unwrap()),
            next_hop_scope: session.link_local_next_hop_scope.clone().map(Box::new),
            peer: PeerId::from_addr(IpAddr::V6("fe80::2".parse().unwrap())),
            attributes: Arc::clone(&attrs),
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
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: routes.into(),
        next_hop_override: vec![None; count as usize].into(),
        ..empty_outbound_update()
    });

    let mut seen = std::collections::HashSet::new();
    let mut updates = 0usize;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(raw.len() <= 4096, "MP_REACH UPDATE is {} bytes", raw.len());
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("Extended Next Hop announcement must use MP_REACH");
        assert_eq!((mp.afi, mp.safi), (Afi::Ipv4, Safi::Unicast));
        for entry in &mp.announced {
            let Prefix::V4(prefix) = entry.prefix else {
                panic!("IPv4 MP_REACH contained non-IPv4 NLRI");
            };
            assert!(seen.insert(u32::from(prefix.addr)));
        }
        updates += 1;
    }
    assert!(updates >= 2, "oversized MP_REACH group was not split");
    assert_eq!(seen.len(), count as usize);
}

/// Extended Next Hop also moves IPv4 withdrawals into `MP_UNREACH`. Verify an
/// oversized set is split without dropping or duplicating any withdrawn NLRI.
#[tokio::test]
async fn send_route_update_splits_oversized_ipv4_mp_unreach_across_updates() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    configure_scoped_link_local_peer(&mut session);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    install_test_negotiated_session(&mut session, negotiated_session(65002, true));

    let count: u32 = 2000;
    let withdraw = (0..count)
        .map(|i| {
            (
                Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from(0x1400_0000_u32 | (i << 8)),
                    24,
                )),
                0,
            )
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        withdraw,
        ..empty_outbound_update()
    });

    let mut seen = std::collections::HashSet::new();
    let mut updates = 0usize;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(
            raw.len() <= 4096,
            "MP_UNREACH UPDATE is {} bytes",
            raw.len()
        );
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::MpUnreachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("Extended Next Hop withdrawal must use MP_UNREACH");
        assert_eq!((mp.afi, mp.safi), (Afi::Ipv4, Safi::Unicast));
        for entry in &mp.withdrawn {
            let Prefix::V4(prefix) = entry.prefix else {
                panic!("IPv4 MP_UNREACH contained non-IPv4 NLRI");
            };
            assert!(seen.insert(u32::from(prefix.addr)));
        }
        updates += 1;
    }
    assert!(updates >= 2, "oversized MP_UNREACH set was not split");
    assert_eq!(seen.len(), count as usize);
}

/// IPv6 unicast previously bypassed every size-aware sender: one large
/// `MP_REACH/MP_UNREACH` group reached `enqueue_bulk` after the RIB had already
/// committed the complete logical batch. Pin both directions at the standard
/// limit, then prove that the same announcement legitimately stays whole for
/// a peer advertising Extended Messages.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one standard announce/withdraw plus extended-limit parity receipt"
)]
async fn send_route_update_chunks_ipv6_at_negotiated_message_limit() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);

    let attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
    ]);
    let count: u32 = 700;
    let prefix = |i: u32| {
        Ipv6Prefix::new(
            Ipv6Addr::from(0x2001_0db8_0001_0000_0000_0000_0000_0000_u128 + u128::from(i)),
            128,
        )
    };
    let routes: Vec<Route> = (0..count)
        .map(|i| Route {
            prefix: Prefix::V6(prefix(i)),
            next_hop: IpAddr::V6("2001:db8::2".parse().unwrap()),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V6("2001:db8::2".parse().unwrap())),
            attributes: Arc::clone(&attrs),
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
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: routes.clone().into(),
        next_hop_override: vec![None; count as usize].into(),
        ..empty_outbound_update()
    });

    let mut announced = std::collections::HashSet::new();
    let mut announce_updates = 0;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(raw.len() <= 4096, "IPv6 UPDATE is {} bytes", raw.len());
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let mp = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        });
        if let Some(mp) = mp {
            for entry in &mp.announced {
                assert!(announced.insert(entry.prefix));
            }
            announce_updates += 1;
        }
    }
    assert!(announce_updates >= 2);
    assert_eq!(announced.len(), count as usize);

    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        withdraw: (0..count).map(|i| (Prefix::V6(prefix(i)), 0)).collect(),
        ..empty_outbound_update()
    });
    let mut withdrawn = std::collections::HashSet::new();
    let mut withdraw_updates = 0;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(raw.len() <= 4096, "IPv6 withdrawal is {} bytes", raw.len());
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        if let Some(mp) = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpUnreachNlri(mp) => Some(mp),
            _ => None,
        }) {
            for entry in &mp.withdrawn {
                assert!(withdrawn.insert(entry.prefix));
            }
            withdraw_updates += 1;
        }
    }
    assert!(withdraw_updates >= 2);
    assert_eq!(withdrawn.len(), count as usize);

    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated.peer_extended_message = true;
    session.negotiated = Some(Arc::new(negotiated));
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: routes.into(),
        next_hop_override: vec![None; count as usize].into(),
        ..empty_outbound_update()
    });
    let raw = tokio::time::timeout(
        Duration::from_secs(1),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    .unwrap();
    assert!(raw.len() > 4096 && raw.len() <= 65_535);
    let mut buf = Bytes::from(raw);
    let Message::Update(update) =
        rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN).unwrap()
    else {
        panic!("expected Extended Message IPv6 announcement UPDATE");
    };
    let parsed = update.parse(true, false, &[]).unwrap();
    let extended_announced = parsed
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            PathAttribute::MpReachNlri(mp) => Some(&mp.announced),
            _ => None,
        })
        .unwrap();
    assert_eq!(extended_announced.len(), count as usize);
    assert_eq!(
        extended_announced
            .iter()
            .map(|entry| entry.prefix)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        count as usize
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            read_single_raw_bgp_message(&mut server)
        )
        .await
        .is_err(),
        "Extended Message peer should receive this group in one UPDATE"
    );

    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        withdraw: (0..count).map(|i| (Prefix::V6(prefix(i)), 0)).collect(),
        ..empty_outbound_update()
    });
    let raw = tokio::time::timeout(
        Duration::from_secs(1),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    .unwrap();
    assert!(raw.len() > 4096 && raw.len() <= 65_535);
    let mut buf = Bytes::from(raw);
    let Message::Update(update) =
        rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN).unwrap()
    else {
        panic!("expected Extended Message IPv6 withdrawal UPDATE");
    };
    let parsed = update.parse(true, false, &[]).unwrap();
    let extended_withdrawn = parsed
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            PathAttribute::MpUnreachNlri(mp) => Some(&mp.withdrawn),
            _ => None,
        })
        .unwrap();
    assert_eq!(extended_withdrawn.len(), count as usize);
    assert_eq!(
        extended_withdrawn
            .iter()
            .map(|entry| entry.prefix)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        count as usize
    );
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            read_single_raw_bgp_message(&mut server)
        )
        .await
        .is_err(),
        "Extended Message peer should receive this withdrawal in one UPDATE"
    );
}

/// An Extended Message carries as many entries as its bytes hold. A large
/// shared attribute leaves room for 1,733 IPv6 /128s; the sender fills each
/// message but the last and preserves exact order.
#[tokio::test]
async fn extended_ipv6_chunks_fill_the_message_without_reordering() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    negotiated.peer_extended_message = true;
    install_test_negotiated_session(&mut session, negotiated);

    let padding = Bytes::from(vec![0x5a; 36_000]);
    let attrs = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: rustbgpd_wire::constants::attr_flags::OPTIONAL
                | rustbgpd_wire::constants::attr_flags::TRANSITIVE,
            type_code: 99,
            data: padding,
        }),
    ]);
    let count = 3_500_u32;
    let expected: Vec<Prefix> = (0..count)
        .map(|i| {
            Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::from(0x2001_0db8_0003_0000_0000_0000_0000_0000_u128 + u128::from(i)),
                128,
            ))
        })
        .collect();
    let routes: Vec<Route> = expected
        .iter()
        .copied()
        .map(|prefix| Route {
            prefix,
            next_hop: IpAddr::V6("2001:db8::2".parse().unwrap()),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V6("2001:db8::2".parse().unwrap())),
            attributes: Arc::clone(&attrs),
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
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce: routes.into(),
        next_hop_override: vec![None; count as usize].into(),
        ..empty_outbound_update()
    });

    let mut actual = Vec::new();
    let mut chunk_sizes = Vec::new();
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(
            raw.len() <= 65_535,
            "Extended UPDATE is {} bytes",
            raw.len()
        );
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)
                .unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let announced = parsed
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                PathAttribute::MpReachNlri(mp) => Some(&mp.announced),
                _ => None,
            })
            .expect("IPv6 announcement uses MP_REACH");
        chunk_sizes.push(announced.len());
        actual.extend(announced.iter().map(|entry| entry.prefix));
    }
    assert_eq!(
        actual, expected,
        "IPv6 NLRI must be emitted exactly once in order"
    );
    // 17 bytes a /128 beside 36 KB of attributes: 1,733 fill a message.
    assert_eq!(chunk_sizes, [1733, 1733, 34]);
}

/// The same fill for the fallible `FlowSpec` encoder, whose rule sizes are
/// measured from a built message instead of computed.
#[tokio::test]
async fn extended_flowspec_chunks_fill_the_message_and_preserve_exact_order() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::FlowSpec)];
    negotiated.peer_extended_message = true;
    install_test_negotiated_session(&mut session, negotiated);

    let padding = Bytes::from(vec![0xa5; 36_000]);
    let count = 3_500_u32;
    let rules: Vec<FlowSpecRule> = (0..count)
        .map(|i| FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(
                Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new(
                        Ipv6Addr::from(
                            0x2001_0db8_0004_0000_0000_0000_0000_0000_u128 + u128::from(i),
                        ),
                        128,
                    ),
                    offset: 0,
                },
            ))],
        })
        .collect();
    let routes = rules
        .iter()
        .cloned()
        .map(|rule| FlowSpecRoute {
            rule,
            afi: Afi::Ipv6,
            rd: None,
            peer: PeerId::from_addr(IpAddr::V6("2001:db8::2".parse().unwrap())),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
                    flags: rustbgpd_wire::constants::attr_flags::OPTIONAL
                        | rustbgpd_wire::constants::attr_flags::TRANSITIVE,
                    type_code: 99,
                    data: padding.clone(),
                }),
            ]),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
            received_as_path: None,
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        flowspec_announce: routes,
        ..empty_outbound_update()
    });

    let mut actual = Vec::new();
    let mut chunk_sizes = Vec::new();
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(
            raw.len() <= 65_535,
            "Extended UPDATE is {} bytes",
            raw.len()
        );
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)
                .unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let announced = parsed
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                PathAttribute::MpReachNlri(mp) => Some(&mp.flowspec_announced),
                _ => None,
            })
            .expect("FlowSpec announcement uses MP_REACH");
        chunk_sizes.push(announced.len());
        actual.extend(announced.iter().cloned());
    }
    assert_eq!(
        actual, rules,
        "FlowSpec rules must be emitted exactly once in order"
    );
    // 20 bytes a rule beside 36 KB of attributes: 1,474 fill a message.
    assert_eq!(chunk_sizes, [1474, 1474, 552]);
}

/// Rule sizes that change partway through a group: 700 large rules, then
/// small ones. Chunks are sized from the bytes per rule of the last built
/// message, so the count follows the change, without reordering or
/// duplication and without a message over the limit.
#[tokio::test]
async fn flowspec_chunks_follow_a_change_in_rule_size() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::FlowSpec)];
    negotiated.peer_extended_message = true;
    install_test_negotiated_session(&mut session, negotiated);

    let large_rules = 700_u32;
    let rule_count = 12_000_u32;
    let rules: Vec<FlowSpecRule> = (0..rule_count)
        .map(|i| {
            let components = if i < large_rules {
                let prefix =
                    FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(Ipv6PrefixOffset {
                        prefix: Ipv6Prefix::new(
                            Ipv6Addr::from(
                                0x2001_0db8_0005_0000_0000_0000_0000_0000_u128 + u128::from(i),
                            ),
                            128,
                        ),
                        offset: 0,
                    }));
                let mut ports: Vec<NumericMatch> = (0..48)
                    .map(|port| NumericMatch {
                        end_of_list: false,
                        and_bit: port != 0,
                        lt: false,
                        gt: false,
                        eq: true,
                        value: port,
                    })
                    .collect();
                ports.last_mut().unwrap().end_of_list = true;
                vec![prefix, FlowSpecComponent::Port(ports)]
            } else {
                vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: u64::from(i % 200),
                }])]
            };
            FlowSpecRule { components }
        })
        .collect();
    let routes = rules
        .iter()
        .cloned()
        .map(|rule| FlowSpecRoute {
            rule,
            afi: Afi::Ipv6,
            rd: None,
            peer: PeerId::from_addr(IpAddr::V6("2001:db8::2".parse().unwrap())),
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
            received_as_path: None,
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        flowspec_announce: routes,
        ..empty_outbound_update()
    });

    let mut actual = Vec::new();
    let mut chunk_sizes = Vec::new();
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(raw.len() <= usize::from(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN));
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)
                .unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let announced = parsed
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                PathAttribute::MpReachNlri(mp) => Some(&mp.flowspec_announced),
                _ => None,
            })
            .expect("FlowSpec announcement uses MP_REACH");
        chunk_sizes.push(announced.len());
        actual.extend(announced.iter().cloned());
    }

    assert_eq!(actual, rules, "FlowSpec rules must stay exact and ordered");
    // Two messages full of large rules; the second also carries the first
    // small ones, so the third is sized from that mix and is short of full;
    // the rest then fit one message.
    assert_eq!(chunk_sizes, [559, 559, 2014, 8868]);
}

#[tokio::test]
async fn destinationless_flowspec_withdrawal_uses_explicit_afi() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)];
    install_test_negotiated_session(&mut session, negotiated);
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
    let route = |afi| FlowSpecRoute {
        rule: rule.clone(),
        afi,
        rd: None,
        peer: PeerId::from_addr("192.0.2.1".parse().unwrap()),
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        received_as_path: None,
    };
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        flowspec_announce: vec![route(Afi::Ipv4), route(Afi::Ipv6)],
        ..empty_outbound_update()
    });
    for expected_afi in [Afi::Ipv4, Afi::Ipv6] {
        let Message::Update(update) = read_single_bgp_message(&mut server).await else {
            panic!("expected FlowSpec announcement");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .unwrap();
        assert_eq!(mp.afi, expected_afi);
        assert_eq!(mp.flowspec_announced, vec![rule.clone()]);
    }

    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        flowspec_withdraw: vec![
            rustbgpd_rib::FlowSpecKey {
                afi: Afi::Ipv6,
                rd: None,
                rule: rule.clone(),
            },
            rustbgpd_rib::FlowSpecKey {
                afi: Afi::Ipv4,
                rd: None,
                rule: rule.clone(),
            },
        ],
        ..empty_outbound_update()
    });
    for expected_afi in [Afi::Ipv4, Afi::Ipv6] {
        let Message::Update(update) = read_single_bgp_message(&mut server).await else {
            panic!("expected FlowSpec withdrawal");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let mp = parsed
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                PathAttribute::MpUnreachNlri(mp) => Some(mp),
                _ => None,
            })
            .unwrap();
        assert_eq!(mp.afi, expected_afi);
        assert_eq!(mp.flowspec_withdrawn, vec![rule.clone()]);
    }
}

/// `FlowSpec`'s structured NLRI encoder is fallible, so batching must use
/// `try_build` while shrinking both total-message overflow and structured
/// encoding overflow. Cover v4/v6 announcements and withdrawals, plus the
/// Extended Message ceiling, without dropping or duplicating a rule.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "dual-family reach/unreach chunk receipt"
)]
async fn send_route_update_chunks_flowspec_without_infallible_build() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)];
    install_test_negotiated_session(&mut session, negotiated);

    let count: u32 = 500;
    let rule = |afi: Afi, i: u32| FlowSpecRule {
        components: vec![FlowSpecComponent::DestinationPrefix(match afi {
            Afi::Ipv6 => FlowSpecPrefix::V6(Ipv6PrefixOffset {
                prefix: Ipv6Prefix::new(
                    Ipv6Addr::from(0x2001_0db8_0002_0000_0000_0000_0000_0000_u128 + u128::from(i)),
                    128,
                ),
                offset: 0,
            }),
            // The test feeds IPv4 and IPv6 only.
            _ => FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + i), 32)),
        })],
    };
    let routes: Vec<FlowSpecRoute> = [Afi::Ipv4, Afi::Ipv6]
        .into_iter()
        .flat_map(|afi| {
            (0..count).map(move |i| FlowSpecRoute {
                rule: rule(afi, i),
                afi,
                rd: None,
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
                received_at: Instant::now(),
                origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                is_stale: false,
                is_llgr_stale: false,
                path_id: 0,
                received_as_path: None,
            })
        })
        .collect();
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        flowspec_announce: routes.clone(),
        ..empty_outbound_update()
    });
    let mut announced = std::collections::HashSet::new();
    let mut announce_updates = 0;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(raw.len() <= 4096, "FlowSpec UPDATE is {} bytes", raw.len());
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        if let Some(mp) = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        }) {
            for rule in &mp.flowspec_announced {
                assert!(announced.insert(rule.clone()));
            }
            announce_updates += 1;
        }
    }
    assert!(announce_updates >= 3, "both family groups must be emitted");
    assert_eq!(announced.len(), (count * 2) as usize);

    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        flowspec_withdraw: routes.iter().map(FlowSpecRoute::selection_key).collect(),
        ..empty_outbound_update()
    });
    let mut withdrawn = std::collections::HashSet::new();
    let mut withdraw_updates = 0;
    while let Ok(raw) = tokio::time::timeout(
        Duration::from_millis(500),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    {
        assert!(raw.len() <= 4096);
        let mut buf = Bytes::from(raw);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        if let Some(mp) = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpUnreachNlri(mp) => Some(mp),
            _ => None,
        }) {
            for rule in &mp.flowspec_withdrawn {
                assert!(withdrawn.insert(rule.clone()));
            }
            withdraw_updates += 1;
        }
    }
    assert!(withdraw_updates >= 3);
    assert_eq!(withdrawn.len(), (count * 2) as usize);

    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated.peer_extended_message = true;
    session.negotiated = Some(Arc::new(negotiated));
    session.send_route_update(OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        flowspec_announce: routes,
        ..empty_outbound_update()
    });
    let first = tokio::time::timeout(
        Duration::from_secs(1),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    .unwrap();
    let second = tokio::time::timeout(
        Duration::from_secs(1),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    .unwrap();
    assert!(first.len() <= 65_535 && second.len() <= 65_535);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            read_single_raw_bgp_message(&mut server)
        )
        .await
        .is_err(),
        "one Extended Message UPDATE per FlowSpec family expected"
    );
}

#[tokio::test]
async fn send_route_update_uses_ipv6_specific_next_hop_override() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    let route = make_v6_unicast_route("2001:db8::1".parse().unwrap());
    let override_nh =
        rustbgpd_policy::NextHopAction::Specific(IpAddr::V6("2001:db8::42".parse().unwrap()));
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
        announce: vec![route].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![Some(override_nh)].into(),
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
    });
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
    assert_eq!(mp.next_hop, IpAddr::V6("2001:db8::42".parse().unwrap()));
}
