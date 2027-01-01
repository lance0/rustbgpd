use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use bytes::Bytes;
use proptest::prelude::*;
use rustbgpd_evpn::RouteTarget;
use rustbgpd_rib::{AttrSet, PeerId, RouteOrigin, VpnRibRoute};
use rustbgpd_wire::{
    ExtendedCommunity, Ipv4Prefix, Ipv6Prefix, Message, MplsLabelEntry, PathAttribute, Prefix,
    RawAttribute, VpnNlri, VpnPrefix, VpnRouteKey, constants::attr_type::PREFIX_SID,
    decode_message,
};

use crate::config::srv6::{
    ResolvedSrv6, ResolvedSrv6Locator, ResolvedVrf, Srv6Encapsulation, VrfSidBehavior,
};
use crate::config::srv6_import::{
    END_DT4, END_DT4_NEXT_CSID, END_DT6, END_DT6_NEXT_CSID, END_DT46, END_DT46_NEXT_CSID,
    VpnImportRejectReason, canonical_dt_behavior, import_vpn_routes,
};

fn vrf(name: &str, table_id: u32, route_targets: &[&str]) -> ResolvedVrf {
    ResolvedVrf {
        name: name.to_string(),
        device: "lo".to_string(),
        table_id,
        rd: None,
        import_route_targets: route_targets
            .iter()
            .map(|target| target.parse::<RouteTarget>().unwrap())
            .collect(),
        export_route_targets: Vec::new(),
        locator: None,
        sid_behavior: VrfSidBehavior::Dt46,
        functions: crate::config::srv6::VrfSidFunctions::default(),
        sids: crate::config::srv6::VrfSids::default(),
    }
}

fn resolved(vrfs: Vec<ResolvedVrf>, source: Option<&str>) -> ResolvedSrv6 {
    ResolvedSrv6 {
        source_address: source.map(|address| address.parse().unwrap()),
        underlay_device: None,
        encapsulation: Srv6Encapsulation::Reduced,
        locators: Vec::new(),
        vrfs,
    }
}

fn extended_communities(route_targets: &[&str]) -> Vec<ExtendedCommunity> {
    route_targets
        .iter()
        .map(|target| {
            target
                .parse::<RouteTarget>()
                .unwrap()
                .to_extended_community()
        })
        .collect()
}

fn prefix_sid_value(
    sid: Ipv6Addr,
    behavior: u16,
    structures: &[(u8, u8, u8, u8, u8, u8)],
) -> Vec<u8> {
    let mut sid_info = vec![0u8];
    sid_info.extend_from_slice(&sid.octets());
    sid_info.push(0);
    sid_info.extend_from_slice(&behavior.to_be_bytes());
    sid_info.push(0);
    for (block, node, function, argument, length, offset) in structures {
        sid_info.extend_from_slice(&[
            1, 0, 6, *block, *node, *function, *argument, *length, *offset,
        ]);
    }
    let mut service = vec![0u8, 1];
    service.extend_from_slice(&u16::try_from(sid_info.len()).unwrap().to_be_bytes());
    service.extend_from_slice(&sid_info);
    let mut value = vec![5u8];
    value.extend_from_slice(&u16::try_from(service.len()).unwrap().to_be_bytes());
    value.extend_from_slice(&service);
    value
}

fn prefix_sid_attribute(value: Vec<u8>) -> PathAttribute {
    PathAttribute::Unknown(RawAttribute {
        flags: 0xc0,
        type_code: PREFIX_SID,
        data: Bytes::from(value),
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "test route builder spells out every route field explicitly"
)]
fn vpn_route(
    rd: &str,
    prefix: VpnPrefix,
    label: Option<u32>,
    route_targets: &[&str],
    prefix_sid: Option<Vec<u8>>,
    local_pref: u32,
    peer: Ipv4Addr,
    path_id: u32,
) -> VpnRibRoute {
    let mut attributes = vec![
        PathAttribute::LocalPref(local_pref),
        PathAttribute::ExtendedCommunities(extended_communities(route_targets)),
    ];
    if let Some(value) = prefix_sid {
        attributes.push(prefix_sid_attribute(value));
    }
    let labels = label
        .map(|label| vec![MplsLabelEntry::try_new(label, 0, true).unwrap()])
        .unwrap_or_default();
    VpnRibRoute {
        nlri: VpnNlri {
            labels,
            route_distinguisher: rd.parse().unwrap(),
            prefix,
        },
        next_hop: IpAddr::V6("fd00:222::2".parse().unwrap()),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(peer)),
        attributes: AttrSet::new(attributes),
        received_at: Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id,
    }
}

fn standard_structure() -> (u8, u8, u8, u8, u8, u8) {
    (32, 16, 16, 0, 16, 48)
}

fn p4(addr: &str, len: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(addr.parse().unwrap(), len))
}

fn p6(addr: &str, len: u8) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(addr.parse().unwrap(), len))
}

fn valid_route(
    rd: &str,
    prefix: VpnPrefix,
    label: u32,
    behavior: u16,
    sid: &str,
    route_targets: &[&str],
) -> VpnRibRoute {
    vpn_route(
        rd,
        prefix,
        Some(label),
        route_targets,
        Some(prefix_sid_value(
            sid.parse().unwrap(),
            behavior,
            &[standard_structure()],
        )),
        100,
        Ipv4Addr::new(10, 0, 0, 2),
        0,
    )
}

fn routes_from_bgp_payload(hex: &str) -> Vec<VpnRibRoute> {
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let mut buffer = Bytes::from(bytes);
    let mut routes = Vec::new();
    while !buffer.is_empty() {
        let message = decode_message(&mut buffer, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap();
        let Message::Update(update) = message else {
            continue;
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let base_attributes: Vec<PathAttribute> = parsed
            .attributes
            .iter()
            .filter(|attribute| {
                !matches!(
                    attribute,
                    PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_)
                )
            })
            .cloned()
            .collect();
        for attribute in &parsed.attributes {
            let PathAttribute::MpReachNlri(mp_reach) = attribute else {
                continue;
            };
            for entry in &mp_reach.vpn_announced {
                routes.push(VpnRibRoute {
                    nlri: entry.nlri.clone(),
                    next_hop: mp_reach.next_hop,
                    link_local_next_hop: mp_reach.link_local_next_hop,
                    next_hop_scope: None,
                    peer: PeerId::from_addr(mp_reach.next_hop),
                    attributes: AttrSet::new(base_attributes.clone()),
                    received_at: Instant::now(),
                    origin_type: RouteOrigin::Ibgp,
                    peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
                    is_stale: false,
                    status: rustbgpd_rib::route::PathStatus::default(),
                    path_id: entry.path_id,
                });
            }
        }
    }
    routes
}

const FRR_CLASSIC_PE2_UPDATE: &str = "ffffffffffffffffffffffffffffffff00900200000079900e002c000180180000000000000000fd00022200000000000000000000000200700001030000fde90000000a0a020240010100500200008004040000000040050400000064c010080002fde90000000ac028250500220001001e00fd00000200020000000000000000000000001400010006201010001030ffffffffffffffffffffffffffffffff0095020000007e900e0031000280180000000000000000fd00022200000000000000000000000200980001030000fde90000000afd1000020000000040010100500200008004040000000040050400000064c010080002fde90000000ac028250500220001001e00fd00000200020000000000000000000000001400010006201010001030ffffffffffffffffffffffffffffffff001d0200000006800f03000180ffffffffffffffffffffffffffffffff001d0200000006800f03000280";

const FRR_USID_PER_AF_PE2_UPDATE: &str = "ffffffffffffffffffffffffffffffff00900200000079900e002c000180180000000000000000fd00022200000000000000000000000200700001030000fde90000000a0a020240010100500200008004040000000040050400000064c010080002fde90000000ac028250500220001001e00fd00000200020000000000000000000000003f00010006201010001030ffffffffffffffffffffffffffffffff0095020000007e900e0031000280180000000000000000fd00022200000000000000000000000200980002030000fde90000000afd1000020000000040010100500200008004040000000040050400000064c010080002fde90000000ac028250500220001001e00fd00000200020000000000000000000000003e00010006201010001030ffffffffffffffffffffffffffffffff001d0200000006800f03000180ffffffffffffffffffffffffffffffff001d0200000006800f03000280";

#[test]
fn frr_classic_capture_imports_both_families() {
    let routes = routes_from_bgp_payload(FRR_CLASSIC_PE2_UPDATE);
    assert_eq!(routes.len(), 2, "two VPN NLRIs in the capture");
    let vrfs = vec![vrf("red", 10, &["65001:10"])];
    let result = import_vpn_routes(&routes, &resolved(vrfs, Some("fd00:111::1")));
    assert!(result.rejections.is_empty(), "{:?}", result.rejections);
    assert_eq!(result.routes.len(), 2);
    let expected_sid: Ipv6Addr = "fd00:2:2:1::".parse().unwrap();
    for route in &result.routes {
        assert_eq!(route.vrf, "red");
        assert_eq!(route.table_id, 10);
        assert_eq!(route.behavior, END_DT46);
        assert_eq!(route.sid, expected_sid);
    }
    assert_eq!(result.routes[0].prefix, p4("10.2.2.0", 24));
    assert_eq!(result.routes[1].prefix, p6("fd10:2::", 64));
}

#[test]
fn frr_usid_per_af_capture_maps_63_and_62() {
    let routes = routes_from_bgp_payload(FRR_USID_PER_AF_PE2_UPDATE);
    assert_eq!(routes.len(), 2);
    let vrfs = vec![vrf("red", 10, &["65001:10"])];
    let result = import_vpn_routes(&routes, &resolved(vrfs, Some("fd00:111::1")));
    assert!(result.rejections.is_empty(), "{:?}", result.rejections);
    assert_eq!(result.routes.len(), 2);
    assert_eq!(result.routes[0].prefix, p4("10.2.2.0", 24));
    assert_eq!(result.routes[0].behavior, END_DT4);
    assert_eq!(
        result.routes[0].sid,
        "fd00:2:2:1::".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(result.routes[1].prefix, p6("fd10:2::", 64));
    assert_eq!(result.routes[1].behavior, END_DT6);
    assert_eq!(
        result.routes[1].sid,
        "fd00:2:2:2::".parse::<Ipv6Addr>().unwrap()
    );
}

#[test]
fn behavior_aliases_map_to_canonical_dt_behaviors() {
    assert_eq!(canonical_dt_behavior(END_DT6), Some(END_DT6));
    assert_eq!(canonical_dt_behavior(END_DT4), Some(END_DT4));
    assert_eq!(canonical_dt_behavior(END_DT46), Some(END_DT46));
    assert_eq!(canonical_dt_behavior(END_DT6_NEXT_CSID), Some(END_DT6));
    assert_eq!(canonical_dt_behavior(END_DT4_NEXT_CSID), Some(END_DT4));
    assert_eq!(canonical_dt_behavior(END_DT46_NEXT_CSID), Some(END_DT46));
    assert_eq!(canonical_dt_behavior(21), None);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of rejected SID encodings keeps the reasons together"
)]
fn invalid_or_missing_sid_reports_a_reason() {
    let vrfs = vec![vrf("red", 10, &["65001:10"])];
    let config = resolved(vrfs, Some("fd00:111::1"));
    let v4 = || VpnPrefix::v4(Ipv4Addr::new(10, 2, 2, 0), 24).unwrap();
    let structure = (32, 16, 16, 0, 16, 48);
    let good_sid: Ipv6Addr = "fd00:2:2::".parse().unwrap();
    let cases: Vec<(VpnRibRoute, VpnImportRejectReason)> = vec![
        (
            vpn_route(
                "65001:10",
                v4(),
                Some(16),
                &["65001:10"],
                None,
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::MissingPrefixSid,
        ),
        (
            vpn_route(
                "65001:10",
                v4(),
                Some(16),
                &["65001:10"],
                Some(vec![5, 0, 1]),
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::MalformedPrefixSid(
                "SRv6 Service TLV length is less than 1".to_string(),
            ),
        ),
        (
            vpn_route(
                "65001:10",
                v4(),
                Some(16),
                &["65001:10"],
                Some(prefix_sid_value(good_sid, END_DT4, &[])),
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::MissingSidStructure,
        ),
        (
            vpn_route(
                "65001:10",
                v4(),
                Some(16),
                &["65001:10"],
                Some(prefix_sid_value(good_sid, END_DT4, &[structure, structure])),
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::AmbiguousSidStructure,
        ),
        (
            vpn_route(
                "65001:10",
                v4(),
                Some(16),
                &["65001:10"],
                Some(prefix_sid_value(
                    good_sid,
                    END_DT4,
                    &[(32, 16, 16, 8, 16, 48)],
                )),
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::InvalidSidStructure,
        ),
        (
            vpn_route(
                "65001:10",
                v4(),
                None,
                &["65001:10"],
                Some(prefix_sid_value(good_sid, END_DT4, &[structure])),
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::MissingLabel,
        ),
        (
            vpn_route(
                "65001:10",
                v4(),
                Some(16),
                &["65001:10"],
                Some(prefix_sid_value(good_sid, 21, &[structure])),
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::UnsupportedBehavior(21),
        ),
        (
            vpn_route(
                "65001:10",
                v4(),
                Some(16),
                &["65001:10"],
                Some(prefix_sid_value(good_sid, END_DT6, &[structure])),
                100,
                Ipv4Addr::new(10, 0, 0, 2),
                0,
            ),
            VpnImportRejectReason::BehaviorFamilyMismatch {
                behavior: END_DT6,
                ipv6: false,
            },
        ),
    ];
    for (route, expected) in cases {
        let result = import_vpn_routes(std::slice::from_ref(&route), &config);
        assert!(result.routes.is_empty(), "{expected:?}");
        assert_eq!(result.rejections.len(), 1, "{expected:?}");
        match (&result.rejections[0].reason, &expected) {
            (
                VpnImportRejectReason::MalformedPrefixSid(actual),
                VpnImportRejectReason::MalformedPrefixSid(_),
            ) => assert_ne!(actual, ""),
            (actual, expected) => assert_eq!(actual, expected),
        }
    }
}

#[test]
fn missing_l3_service_is_reported() {
    let vrfs = vec![vrf("red", 10, &["65001:10"])];
    let config = resolved(vrfs, Some("fd00:111::1"));
    let mut l2_service = prefix_sid_value(
        "fd00:2:2::".parse().unwrap(),
        END_DT46,
        &[standard_structure()],
    );
    l2_service[0] = 6;
    let route = vpn_route(
        "65001:10",
        VpnPrefix::v4(Ipv4Addr::new(10, 2, 2, 0), 24).unwrap(),
        Some(16),
        &["65001:10"],
        Some(l2_service),
        100,
        Ipv4Addr::new(10, 0, 0, 2),
        0,
    );
    let result = import_vpn_routes(&[route], &config);
    assert_eq!(
        result.rejections[0].reason,
        VpnImportRejectReason::MissingL3Service
    );
}

#[test]
fn own_routes_are_skipped() {
    let vrfs = vec![vrf("red", 10, &["65001:10"])];
    let config = resolved(vrfs, Some("fd00:111::1"));
    let mut local = valid_route(
        "65001:10",
        VpnPrefix::v4(Ipv4Addr::new(10, 2, 2, 0), 24).unwrap(),
        16,
        END_DT46,
        "fd00:2:2::",
        &["65001:10"],
    );
    local.origin_type = RouteOrigin::Local;
    let mut self_next_hop = valid_route(
        "65001:11",
        VpnPrefix::v4(Ipv4Addr::new(10, 2, 3, 0), 24).unwrap(),
        16,
        END_DT46,
        "fd00:2:2::",
        &["65001:10"],
    );
    self_next_hop.next_hop = IpAddr::V6("fd00:111::1".parse().unwrap());
    let result = import_vpn_routes(&[local, self_next_hop], &config);
    assert_eq!(result.routes.len(), 0);
    assert_eq!(result.rejections.len(), 0);
}

#[test]
fn one_winner_per_vrf_and_prefix_uses_best_path_order() {
    let vrfs = vec![vrf("red", 10, &["65001:10"])];
    let config = resolved(vrfs, Some("fd00:111::1"));
    let prefix = VpnPrefix::v4(Ipv4Addr::new(10, 2, 2, 0), 24).unwrap();
    let low = vpn_route(
        "65001:10",
        prefix,
        Some(16),
        &["65001:10"],
        Some(prefix_sid_value(
            "fd00:2:2::".parse().unwrap(),
            END_DT46,
            &[standard_structure()],
        )),
        100,
        Ipv4Addr::new(10, 0, 0, 2),
        0,
    );
    let high = vpn_route(
        "65001:20",
        prefix,
        Some(32),
        &["65001:10"],
        Some(prefix_sid_value(
            "fd00:2:2::".parse().unwrap(),
            END_DT46,
            &[standard_structure()],
        )),
        200,
        Ipv4Addr::new(10, 0, 0, 3),
        0,
    );
    for routes in [
        vec![low.clone(), high.clone()],
        vec![high.clone(), low.clone()],
    ] {
        let result = import_vpn_routes(&routes, &config);
        assert_eq!(result.routes.len(), 1);
        assert_eq!(
            result.routes[0].route,
            VpnRouteKey {
                route_distinguisher: "65001:20".parse().unwrap(),
                prefix,
            }
        );
        assert_eq!(
            result.routes[0].sid,
            "fd00:2:2:2::".parse::<Ipv6Addr>().unwrap()
        );
    }
}

#[test]
fn a_route_can_import_into_multiple_matching_vrfs() {
    let vrfs = vec![
        vrf("red", 10, &["65001:10"]),
        vrf("blue", 20, &["65001:10", "65001:20"]),
    ];
    let config = resolved(vrfs, Some("fd00:111::1"));
    let route = valid_route(
        "65001:10",
        VpnPrefix::v4(Ipv4Addr::new(10, 2, 2, 0), 24).unwrap(),
        16,
        END_DT46,
        "fd00:2:2::",
        &["65001:10"],
    );
    let result = import_vpn_routes(&[route], &config);
    assert_eq!(result.routes.len(), 2);
    assert_eq!(result.routes[0].vrf, "red");
    assert_eq!(result.routes[1].vrf, "blue");
}

#[derive(Debug, Clone)]
struct RouteSpec {
    rd_suffix: u8,
    v4: bool,
    prefix_byte: u8,
    behavior_alias: u8,
    label: u8,
    local_pref: u8,
    path_id: u8,
    peer_last: u8,
}

fn route_spec_strategy() -> impl Strategy<Value = RouteSpec> {
    (
        1u8..=3,
        any::<bool>(),
        0u8..=3,
        0u8..=2,
        1u8..=4,
        0u8..=200,
        0u8..=2,
        1u8..=3,
    )
        .prop_map(
            |(
                rd_suffix,
                v4,
                prefix_byte,
                behavior_alias,
                label,
                local_pref,
                path_id,
                peer_last,
            )| RouteSpec {
                rd_suffix,
                v4,
                prefix_byte,
                behavior_alias,
                label,
                local_pref,
                path_id,
                peer_last,
            },
        )
}

fn build_spec_route(spec: &RouteSpec) -> VpnRibRoute {
    let prefix = if spec.v4 {
        VpnPrefix::v4(Ipv4Addr::new(10, 0, spec.prefix_byte, 0), 24).unwrap()
    } else {
        VpnPrefix::v6(format!("fd10:{}::", spec.prefix_byte).parse().unwrap(), 64).unwrap()
    };
    let behavior = match (spec.behavior_alias, spec.v4) {
        (0, true) => END_DT4_NEXT_CSID,
        (0, false) => END_DT6_NEXT_CSID,
        (1, _) => END_DT46_NEXT_CSID,
        (_, _) => END_DT46,
    };
    let rd = format!("65001:{}", spec.rd_suffix);
    vpn_route(
        &rd,
        prefix,
        Some(u32::from(spec.label)),
        &["65001:10"],
        Some(prefix_sid_value(
            "fd00:2:2::".parse().unwrap(),
            behavior,
            &[standard_structure()],
        )),
        u32::from(spec.local_pref),
        Ipv4Addr::new(10, 0, 0, spec.peer_last),
        u32::from(spec.path_id),
    )
}

proptest! {
    #[test]
    fn import_is_independent_of_input_order(
        specs in prop::collection::vec(route_spec_strategy(), 0..8),
        shuffle_seed in any::<u64>(),
    ) {
        let routes: Vec<VpnRibRoute> = specs.iter().map(build_spec_route).collect();
        let vrfs = vec![
            vrf("red", 10, &["65001:10"]),
            vrf("blue", 20, &["65001:10"]),
        ];
        let config = resolved(vrfs, Some("fd00:111::1"));
        let expected = import_vpn_routes(&routes, &config);
        let reversed: Vec<VpnRibRoute> = routes.iter().rev().cloned().collect();
        prop_assert_eq!(&import_vpn_routes(&reversed, &config), &expected);
        let mut shuffled = routes.clone();
        let mut seed = shuffle_seed;
        for index in (1..shuffled.len()).rev() {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let other = usize::try_from(seed >> 33).unwrap() % (index + 1);
            shuffled.swap(index, other);
        }
        prop_assert_eq!(&import_vpn_routes(&shuffled, &config), &expected);
    }
}

#[test]
fn a_sid_inside_an_own_locator_is_rejected_but_a_shared_block_is_not() {
    let route = valid_route(
        "65001:10",
        VpnPrefix::v4("10.2.0.0".parse().unwrap(), 24).unwrap(),
        160,
        END_DT46,
        "fd00:1:1::",
        &["65001:10"],
    );
    let imported = |prefix: &str, usid: bool| {
        let (addr, len) = prefix.split_once('/').unwrap();
        let mut plan = resolved(vec![vrf("red", 10, &["65001:10"])], None);
        plan.locators.push(ResolvedSrv6Locator {
            name: "own".into(),
            prefix: Ipv6Prefix::new(addr.parse().unwrap(), len.parse().unwrap()),
            block_len: 32,
            node_len: 16,
            usid,
        });
        import_vpn_routes(std::slice::from_ref(&route), &plan)
    };
    for usid in [false, true] {
        let own = imported("fd00:1:1::/48", usid);
        assert_eq!(own.routes, []);
        assert_eq!(own.rejections[0].reason, VpnImportRejectReason::LocalSid);
        // Another node of the same block is a normal remote PE.
        let peer = imported("fd00:1:2::/48", usid);
        assert_eq!((peer.routes.len(), peer.rejections.len()), (1, 0));
    }
}

/// Two RDs carrying one prefix in one VRF: a rank-only change of the
/// preferred route makes the projection select the other RD.
#[test]
fn import_switches_between_two_rds_on_a_rank_only_change() {
    let prefix = VpnPrefix::v4(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap();
    let sid_a: Ipv6Addr = "fd00:2:2::".parse().unwrap();
    let sid_b: Ipv6Addr = "fd00:3:3::".parse().unwrap();
    let mut preferred = vpn_route(
        "65001:10",
        prefix,
        Some(160),
        &["65001:10"],
        Some(prefix_sid_value(sid_a, END_DT46, &[standard_structure()])),
        200,
        Ipv4Addr::new(10, 0, 0, 2),
        0,
    );
    let backup = vpn_route(
        "65001:20",
        prefix,
        Some(260),
        &["65001:10"],
        Some(prefix_sid_value(sid_b, END_DT46, &[standard_structure()])),
        100,
        Ipv4Addr::new(10, 0, 0, 3),
        0,
    );
    let plan = resolved(vec![vrf("red", 10, &["65001:10"])], Some("fd00:111::1"));
    let expected_a = import_vpn_routes(std::slice::from_ref(&preferred), &plan).routes[0].sid;
    let expected_b = import_vpn_routes(std::slice::from_ref(&backup), &plan).routes[0].sid;
    assert_ne!(expected_a, expected_b);
    let routes = [preferred.clone(), backup.clone()];

    let picked = import_vpn_routes(&routes, &plan);
    assert_eq!(picked.routes.len(), 1);
    assert_eq!(picked.routes[0].route, preferred.nlri.key());
    assert_eq!(picked.routes[0].sid, expected_a);

    // Only the reachability rank changes; the route itself is unchanged.
    preferred.status.set_next_hop_down(true);
    let routes = [preferred.clone(), backup.clone()];
    let picked = import_vpn_routes(&routes, &plan);
    assert_eq!(picked.routes.len(), 1);
    assert_eq!(picked.routes[0].route, backup.nlri.key());
    assert_eq!(picked.routes[0].sid, expected_b);

    preferred.status.set_next_hop_down(false);
    let routes = [preferred.clone(), backup];
    let picked = import_vpn_routes(&routes, &plan);
    assert_eq!(picked.routes[0].route, preferred.nlri.key());
}
