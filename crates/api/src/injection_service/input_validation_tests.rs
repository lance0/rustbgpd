use super::vpn_flowspec_validation_tests::{
    reject_add_modes, reject_key_modes, rejected_before_rib,
};
use super::*;
use proto::flow_spec_action::Action;
use proto::injection_service_server::InjectionService as _;

fn make_service() -> InjectionService {
    // The receiver is dropped: an accepted request would fail UNAVAILABLE,
    // so INVALID_ARGUMENT proves the refusal came before the RIB.
    let (tx, _rx) = mpsc::channel(16);
    InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()))
}

fn flowspec_request(actions: Vec<Action>) -> proto::AddFlowSpecRequest {
    proto::AddFlowSpecRequest {
        afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
        components: vec![proto::FlowSpecComponent {
            r#type: 1,
            prefix: "192.0.2.0/24".into(),
            ..Default::default()
        }],
        actions: actions
            .into_iter()
            .map(|action| proto::FlowSpecAction {
                action: Some(action),
            })
            .collect(),
        ..Default::default()
    }
}

fn component_request(
    afi: proto::AddressFamily,
    kind: u32,
    value: &str,
) -> proto::AddFlowSpecRequest {
    proto::AddFlowSpecRequest {
        afi_safi: afi as i32,
        components: vec![proto::FlowSpecComponent {
            r#type: kind,
            value: value.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn path_request() -> proto::AddPathRequest {
    proto::AddPathRequest {
        prefix: "10.0.0.0".into(),
        prefix_length: 24,
        next_hop: "192.0.2.1".into(),
        ..Default::default()
    }
}

fn evpn_request(route_targets: Vec<String>) -> proto::AddEvpnRouteRequest {
    proto::AddEvpnRouteRequest {
        route_type: 2,
        rd: "65000:100".into(),
        mac: "02:00:00:aa:bb:cc".into(),
        label: 100,
        next_hop: "10.0.0.2".into(),
        route_targets,
        ..Default::default()
    }
}

const fn rate(rate: f32) -> Action {
    Action::TrafficRate(proto::FlowSpecTrafficRate { rate })
}

const fn rate_packets(rate: f32) -> Action {
    Action::TrafficRatePackets(proto::FlowSpecTrafficRatePackets { rate })
}

#[tokio::test]
async fn negative_or_nan_flowspec_rates_are_refused() {
    let service = make_service();
    for value in [-1.0, f32::NAN, f32::NEG_INFINITY, -f32::MIN_POSITIVE] {
        for action in [rate(value), rate_packets(value)] {
            reject_add_modes(&service, &flowspec_request(vec![action])).await;
        }
    }
}

#[test]
fn zero_and_positive_flowspec_rates_are_accepted() {
    for value in [0.0, -0.0, 1.5, 1_000_000.0, f32::INFINITY] {
        for (action, subtype) in [(rate(value), 0x06), (rate_packets(value), 0x0c)] {
            let route = build_injected_flowspec(flowspec_request(vec![action]))
                .unwrap_or_else(|error| panic!("rate {value}: {error}"));
            let Some(PathAttribute::ExtendedCommunities(ecs)) = route
                .attributes
                .iter()
                .find(|attr| matches!(attr, PathAttribute::ExtendedCommunities(_)))
            else {
                panic!("rate {value}: no action community");
            };
            let bytes = ecs[0].as_u64().to_be_bytes();
            assert_eq!(bytes[..2], [0x80, subtype]);
            let encoded = f32::from_be_bytes(bytes[4..].try_into().unwrap());
            assert_eq!(encoded.to_bits(), value.abs().to_bits(), "rate {value}");
        }
    }
}

#[tokio::test]
async fn unset_or_unknown_flowspec_action_is_refused_at_its_index() {
    use prost::Message as _;

    let service = make_service();
    let unknown = proto::FlowSpecAction::decode(&[0x98, 0x06, 0x01][..]).unwrap();
    assert!(
        unknown.action.is_none(),
        "unknown oneof field decodes unset"
    );
    let action = |inner: Action| proto::FlowSpecAction {
        action: Some(inner),
    };
    for (index, actions) in [
        (0, vec![proto::FlowSpecAction { action: None }]),
        (
            1,
            vec![action(rate(100.0)), proto::FlowSpecAction { action: None }],
        ),
        (
            2,
            vec![action(rate(100.0)), action(rate_packets(5.0)), unknown],
        ),
    ] {
        let request = proto::AddFlowSpecRequest {
            actions,
            ..flowspec_request(vec![])
        };
        reject_add_modes(&service, &request).await;
        let error = build_injected_flowspec(request).unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
        assert!(
            error.message().contains(&format!("actions[{index}]")),
            "{error}"
        );
    }

    let route = build_injected_flowspec(flowspec_request(vec![])).unwrap();
    assert!(
        !route
            .attributes
            .iter()
            .any(|attr| matches!(attr, PathAttribute::ExtendedCommunities(_))),
        "an empty actions list stays allowed and adds no action community"
    );
}

#[tokio::test]
async fn duplicated_flowspec_action_types_are_refused() {
    let service = make_service();
    let marking = |dscp| Action::TrafficMarking(proto::FlowSpecTrafficMarking { dscp });
    let traffic_action = |terminal| {
        Action::TrafficAction(proto::FlowSpecTrafficAction {
            sample: false,
            terminal,
        })
    };
    let redirect_ip = |address: &str, copy| {
        Action::RedirectIp(proto::FlowSpecRedirectIp {
            address: address.into(),
            copy,
        })
    };
    let redirect = |route_target: &str| {
        Action::Redirect(proto::FlowSpecRedirect {
            route_target: route_target.into(),
        })
    };
    for actions in [
        vec![rate(100.0), rate(200.0)],
        vec![rate_packets(100.0), rate(5.0), rate_packets(100.0)],
        vec![marking(10), marking(46)],
        vec![traffic_action(true), traffic_action(false)],
        // Redirects may repeat, but not as the identical action.
        vec![
            redirect_ip("192.0.2.10", false),
            redirect_ip("192.0.2.10", false),
        ],
        vec![
            redirect_ip("2001:db8::10", true),
            redirect_ip("2001:db8::10", true),
        ],
        vec![
            redirect("65000:1"),
            redirect("65000:2"),
            redirect("65000:1"),
        ],
    ] {
        let request = flowspec_request(actions);
        reject_add_modes(&service, &request).await;
        let error = build_injected_flowspec(request).unwrap_err();
        assert!(error.message().contains("more than once"), "{error}");
    }
}

#[test]
fn one_flowspec_action_of_each_type_is_accepted() {
    let route = build_injected_flowspec(flowspec_request(vec![
        rate(100.0),
        rate_packets(10.0),
        Action::TrafficAction(proto::FlowSpecTrafficAction {
            sample: true,
            terminal: false,
        }),
        Action::TrafficMarking(proto::FlowSpecTrafficMarking { dscp: 46 }),
        // Several distinct redirects of either kind are allowed:
        // RFC 10085 §2.2 load-shares across target-IP actions and picks
        // the highest-valued VRF redirect.
        Action::Redirect(proto::FlowSpecRedirect {
            route_target: "65000:1".into(),
        }),
        Action::Redirect(proto::FlowSpecRedirect {
            route_target: "192.0.2.1:2".into(),
        }),
        Action::RedirectIp(proto::FlowSpecRedirectIp {
            address: "192.0.2.10".into(),
            copy: false,
        }),
        Action::RedirectIp(proto::FlowSpecRedirectIp {
            address: "192.0.2.11".into(),
            copy: false,
        }),
        // The copy bit makes this a different action.
        Action::RedirectIp(proto::FlowSpecRedirectIp {
            address: "192.0.2.10".into(),
            copy: true,
        }),
        Action::RedirectIp(proto::FlowSpecRedirectIp {
            address: "2001:db8::10".into(),
            copy: false,
        }),
        Action::RedirectIp(proto::FlowSpecRedirectIp {
            address: "2001:db8::11".into(),
            copy: false,
        }),
    ]))
    .unwrap();
    let Some(PathAttribute::ExtendedCommunities(ecs)) = route
        .attributes
        .iter()
        .find(|attr| matches!(attr, PathAttribute::ExtendedCommunities(_)))
    else {
        panic!("no action communities");
    };
    assert_eq!(ecs.len(), 9);
    let Some(PathAttribute::Ipv6ExtendedCommunities(ipv6_ecs)) = route
        .attributes
        .iter()
        .find(|attr| matches!(attr, PathAttribute::Ipv6ExtendedCommunities(_)))
    else {
        panic!("no IPv6 target-IP communities");
    };
    assert_eq!(ipv6_ecs.len(), 2);
}

fn raw_rate(subtype: u8, rate: f32) -> u64 {
    let mut bytes = [0x80, subtype, 0, 0, 0, 0, 0, 0];
    bytes[4..].copy_from_slice(&rate.to_be_bytes());
    u64::from_be_bytes(bytes)
}

#[tokio::test]
async fn raw_negative_or_nan_rate_communities_are_refused() {
    let service = make_service();
    for subtype in [0x06, 0x0c] {
        for value in [-1.0, f32::NAN, f32::NEG_INFINITY] {
            let mut request = flowspec_request(vec![]);
            request.extended_communities = vec![raw_rate(subtype, value)];
            reject_add_modes(&service, &request).await;
        }
        for value in [0.0, -0.0, 250.0, f32::INFINITY] {
            let mut request = flowspec_request(vec![]);
            request.extended_communities = vec![raw_rate(subtype, value)];
            build_injected_flowspec(request)
                .unwrap_or_else(|error| panic!("raw {subtype:#x} rate {value}: {error}"));
        }
    }
}

#[tokio::test]
async fn add_path_refuses_as_zero_anywhere_in_as_path() {
    let service = make_service();
    for as_path in [
        vec![0],
        vec![0, 65001],
        vec![65001, 0],
        vec![65001, 0, 65002],
    ] {
        let request = proto::AddPathRequest {
            as_path,
            ..path_request()
        };
        rejected_before_rib(service.add_path(Request::new(request.clone()))).await;
        rejected_before_rib(
            service.add_leased_path(Request::new(proto::AddLeasedPathRequest {
                path: Some(request),
                lease: Some(proto::InjectionLease {
                    owner: "as-zero".into(),
                    lease_seconds: 30,
                }),
            })),
        )
        .await;
    }
    assert!(
        build_injected_route(proto::AddPathRequest {
            as_path: vec![65001, 4_200_000_000],
            ..path_request()
        })
        .is_ok()
    );
}

/// The smallest list of `entry`-octet values that no UPDATE can carry: the
/// fixed attributes of `path_request` plus one extended-length attribute.
#[tokio::test]
async fn add_path_refuses_attribute_lists_no_update_can_carry() {
    let service = make_service();
    // 23 octets of header and length fields, ORIGIN 4, empty AS_PATH 3,
    // NEXT_HOP 7, a 4-octet extended-length attribute header, and the
    // 4-octet NLRI for 10.0.0.0/24.
    let room = usize::from(rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN) - 23 - 4 - 3 - 7 - 4 - 4;
    let fits = |entry: usize| room / entry;
    let cases = [
        proto::AddPathRequest {
            communities: vec![65000 << 16; fits(4) + 1],
            ..path_request()
        },
        proto::AddPathRequest {
            extended_communities: vec![0x0002_fde8_0000_0001; fits(8) + 1],
            ..path_request()
        },
        proto::AddPathRequest {
            large_communities: (0..=fits(12)).map(|i| format!("65000:1:{i}")).collect(),
            ..path_request()
        },
        proto::AddPathRequest {
            // Each 255-ASN segment adds a 2-octet segment header.
            as_path: vec![65001; 16_400],
            ..path_request()
        },
    ];
    for (case, request) in cases.into_iter().enumerate() {
        let error = build_injected_route(request.clone())
            .err()
            .unwrap_or_else(|| panic!("case {case} accepted"));
        assert!(error.message().contains("one UPDATE carries"), "{error}");
        rejected_before_rib(service.add_path(Request::new(request))).await;
    }

    // The largest lists that fit still install, though they exceed 4096 octets.
    for request in [
        proto::AddPathRequest {
            communities: vec![65000 << 16; fits(4)],
            ..path_request()
        },
        proto::AddPathRequest {
            extended_communities: vec![0x0002_fde8_0000_0001; fits(8)],
            ..path_request()
        },
        proto::AddPathRequest {
            large_communities: (0..fits(12)).map(|i| format!("65000:1:{i}")).collect(),
            ..path_request()
        },
        proto::AddPathRequest {
            as_path: vec![65001; 16_000],
            ..path_request()
        },
    ] {
        build_injected_route(request).unwrap();
    }
}

#[tokio::test]
async fn add_evpn_route_refuses_route_targets_no_update_can_carry() {
    let service = make_service();
    let route_targets = vec!["65000:200".to_string(); 8_200];
    rejected_before_rib(service.add_evpn_route(Request::new(evpn_request(route_targets)))).await;
    // A list well past 4096 octets still reaches the RIB (UNAVAILABLE here).
    let error = service
        .add_evpn_route(Request::new(evpn_request(vec![
            "65000:200".to_string();
            2_000
        ])))
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
}

#[tokio::test]
async fn add_flow_spec_refuses_communities_no_update_can_carry() {
    let service = make_service();
    let mut request = flowspec_request(vec![]);
    request.communities = vec![65000 << 16; 16_400];
    reject_add_modes(&service, &request).await;
    request.communities.truncate(16_000);
    build_injected_flowspec(request).unwrap();
}

#[tokio::test]
async fn flowspec_numeric_components_are_bounded_to_their_field_width() {
    use proto::AddressFamily::{Ipv4Flowspec, Ipv6Flowspec};
    let service = make_service();
    for (afi, kind, refused, accepted) in [
        (Ipv4Flowspec, 3, "256", "255"),
        (Ipv4Flowspec, 4, "70000", "65535"),
        (Ipv4Flowspec, 5, "65536", "65535"),
        (Ipv4Flowspec, 6, ">=1 & <=65536", ">=1 & <=65535"),
        (Ipv4Flowspec, 7, "256", "255"),
        (Ipv4Flowspec, 8, "256", "255"),
        (Ipv4Flowspec, 10, "70000", "65535"),
        (Ipv4Flowspec, 11, "64", "63"),
        (Ipv4Flowspec, 11, "300", "0"),
        (Ipv6Flowspec, 13, "1048576", "1048575"),
        (Ipv4Flowspec, 12, "0x0102", "0x0f"),
        (Ipv4Flowspec, 12, "0x10", "0x01"),
    ] {
        reject_key_modes(&service, &component_request(afi, kind, refused)).await;
        build_injected_flowspec(component_request(afi, kind, accepted))
            .unwrap_or_else(|error| panic!("type {kind} {accepted:?}: {error}"));
    }
}

/// The complete UPDATE, NLRI included, is measured to the octet. For a
/// unicast route: 23 octets of header and length fields, ORIGIN 4, empty
/// `AS_PATH` 3, `NEXT_HOP` 7, a 4-octet community attribute header, 4 octets per
/// community, and the NLRI: 2 octets for a /8, 3 for a /16.
#[tokio::test]
async fn add_path_update_size_boundary_is_exact() {
    let service = make_service();
    let request = |prefix_length| proto::AddPathRequest {
        prefix_length,
        communities: (0..16_373).map(|i| (65000 << 16) | i).collect(),
        ..path_request()
    };
    // 41 + 65_492 + 2 = 65_535 octets.
    build_injected_route(request(8)).unwrap();
    // A local path ID is measured without Add-Path framing: a peer that did
    // not negotiate Add-Path receives exactly these 65_535 octets.
    build_injected_route(proto::AddPathRequest {
        path_id: 7,
        ..request(8)
    })
    .unwrap();
    // 41 + 65_492 + 3 = 65_536 octets.
    let error = build_injected_route(request(16)).unwrap_err();
    assert!(error.message().contains("65536-octet UPDATE"), "{error}");
    rejected_before_rib(service.add_path(Request::new(request(16)))).await;
}

/// The same for a `FlowSpec` rule in `MP_REACH_NLRI`: 23 octets of header and
/// length fields, ORIGIN 4, empty `AS_PATH` 3, a community attribute of
/// 4 + 4n octets, and `MP_REACH_NLRI` with a 3-octet header, AFI, SAFI,
/// next-hop length and reserved octet (5), a 1-octet rule length and the
/// destination-prefix component (4 octets for a /16, 5 for a /24).
#[tokio::test]
async fn add_flow_spec_update_size_boundary_is_exact() {
    let service = make_service();
    let request = |prefix: &str| {
        let mut request = flowspec_request(vec![]);
        request.components[0].prefix = prefix.into();
        request.communities = (0..16_372).map(|i| (65000 << 16) | i).collect();
        request
    };
    // 30 + 65_492 + 13 = 65_535 octets.
    build_injected_flowspec(request("192.0.0.0/16")).unwrap();
    // 30 + 65_492 + 14 = 65_536 octets.
    let error = build_injected_flowspec(request("192.0.2.0/24")).unwrap_err();
    assert!(error.message().contains("65536-octet UPDATE"), "{error}");
    reject_add_modes(&service, &request("192.0.2.0/24")).await;
}

/// An IPv6 route travels in `MP_REACH_NLRI`: 23 octets of header and length
/// fields, ORIGIN 4, empty `AS_PATH` 3, a community attribute of 4 + 4n
/// octets, and `MP_REACH_NLRI` with a 3-octet header, AFI, SAFI, next-hop
/// length, a 16-octet next hop and the reserved octet (21), and the NLRI
/// (5 octets for a /32, 6 for a /33). A local path ID adds no octets.
#[tokio::test]
async fn add_path_mp_reach_size_boundary_is_exact() {
    let service = make_service();
    let request = |prefix_length, path_id| proto::AddPathRequest {
        prefix: "2001:db8::".into(),
        prefix_length,
        next_hop: "2001:db8::1".into(),
        communities: (0..16_368).map(|i| (65000 << 16) | i).collect(),
        path_id,
        ..Default::default()
    };
    // 30 + 65_476 + 29 = 65_535 octets, with or without a path ID.
    build_injected_route(request(32, 0)).unwrap();
    build_injected_route(request(32, 7)).unwrap();
    // One more prefix octet: 65_536 octets.
    let error = build_injected_route(request(33, 7)).unwrap_err();
    assert!(error.message().contains("65536-octet UPDATE"), "{error}");
    rejected_before_rib(service.add_path(Request::new(request(33, 0)))).await;
}
