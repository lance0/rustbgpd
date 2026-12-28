use super::*;
use proto::injection_service_server::InjectionService as _;

fn closed_service() -> InjectionService {
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new()))
}

fn open_service() -> (InjectionService, mpsc::Receiver<RibUpdate>) {
    let (tx, rx) = mpsc::channel(1);
    (
        InjectionService::new(tx, AuthTier::OperatorOnly, Arc::new(InjectionLeases::new())),
        rx,
    )
}

fn add_path_request() -> proto::AddPathRequest {
    proto::AddPathRequest {
        prefix: "10.0.0.0".into(),
        prefix_length: 24,
        next_hop: "192.0.2.1".into(),
        ..Default::default()
    }
}

fn flowspec_value_request(kind: u32, value: &str) -> proto::AddFlowSpecRequest {
    proto::AddFlowSpecRequest {
        afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
        components: vec![proto::FlowSpecComponent {
            r#type: kind,
            value: value.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn valid_flowspec_request() -> proto::AddFlowSpecRequest {
    flowspec_value_request(4, "=80")
}

fn type2_request() -> proto::AddEvpnRouteRequest {
    proto::AddEvpnRouteRequest {
        route_type: 2,
        rd: "65000:100".into(),
        mac: "02:00:00:aa:bb:cc".into(),
        label: 100,
        next_hop: "192.0.2.1".into(),
        route_targets: vec!["65000:100".into()],
        disable_vxlan_encap: true,
        ..Default::default()
    }
}

fn type3_request() -> proto::AddEvpnRouteRequest {
    proto::AddEvpnRouteRequest {
        route_type: 3,
        rd: "65000:100".into(),
        ip: "192.0.2.10".into(),
        next_hop: "192.0.2.1".into(),
        disable_vxlan_encap: true,
        ..Default::default()
    }
}

fn type5_request() -> proto::AddEvpnRouteRequest {
    proto::AddEvpnRouteRequest {
        route_type: 5,
        rd: "65000:5000".into(),
        label: 5000,
        next_hop: "192.0.2.10".into(),
        route_targets: vec!["65000:5000".into()],
        disable_vxlan_encap: true,
        prefix: "10.50.0.0".into(),
        prefix_length: 24,
        ..Default::default()
    }
}

macro_rules! assert_rib_transport_fault {
    ($method:ident, $request:expr) => {{
        let proto_request = $request;
        let svc = closed_service();
        let error = svc
            .$method(Request::new(proto_request.clone()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(error.message(), "RIB manager unavailable");

        let (svc, mut rib_rx) = open_service();
        let call = tokio::spawn(async move { svc.$method(Request::new(proto_request)).await });
        let update = rib_rx.recv().await.expect("request reaches the RIB");
        drop(update);
        let error = call.await.expect("RPC task").unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "RIB manager dropped reply");
    }};
}

#[tokio::test]
async fn list_leased_keys_token_binds_watermark_without_a_live_lease() {
    let (tx, mut rx) = mpsc::channel(4);
    let svc = InjectionService::new(
        tx,
        AuthTier::SensitiveRead,
        Arc::new(InjectionLeases::new()),
    );
    let prefix = Prefix::V4(Ipv4Prefix::new("198.51.100.7".parse().unwrap(), 32));
    let row = LeasedKeyRow {
        key: rustbgpd_rib::injection_lease::InjectedKey::Unicast(prefix, 0),
        cursor: InjectedKeyCursor::Unicast(prefix, 0),
        generation: LeaseGeneration {
            incarnation: 3,
            sequence: 1,
        },
        revision: None,
        remaining: std::time::Duration::ZERO,
    };
    let call = tokio::spawn(async move {
        svc.list_leased_keys(Request::new(proto::ListLeasedKeysRequest {
            owner: "ctl".into(),
            page_size: 1,
            page_token: String::new(),
        }))
        .await
    });
    let Some(RibUpdate::QueryLeasedKeys { reply, .. }) = rx.recv().await else {
        panic!("expected QueryLeasedKeys");
    };
    reply
        .send(Some(LeasedKeysPage {
            rows: vec![row],
            more: true,
            incarnation: 3,
            generation: None,
            watermark: 7,
        }))
        .unwrap();
    let response = call.await.unwrap().unwrap().into_inner();
    assert!(response.generation.is_none());
    assert_eq!(response.keys.len(), 1);
    assert_eq!(response.next_page_token, "t1:ctl:3:w7:u:198.51.100.7/32:0");
}

#[tokio::test]
async fn add_path_prefix_and_nexthop_validation_messages() {
    let svc = closed_service();
    let cases = [
        (
            proto::AddPathRequest {
                prefix: "not-an-ip".into(),
                ..add_path_request()
            },
            "invalid prefix address",
        ),
        (
            proto::AddPathRequest {
                next_hop: "not-an-ip".into(),
                ..add_path_request()
            },
            "invalid next_hop",
        ),
        (
            proto::AddPathRequest {
                prefix_length: 33,
                ..add_path_request()
            },
            "prefix_length must be 0..=32",
        ),
        (
            proto::AddPathRequest {
                prefix: "2001:db8::".into(),
                prefix_length: 129,
                next_hop: "2001:db8::1".into(),
                ..Default::default()
            },
            "prefix_length must be 0..=128",
        ),
    ];
    for (request, expected) in cases {
        let error = svc.add_path(Request::new(request)).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains(expected), "{}", error.message());
    }
}

#[tokio::test]
async fn rib_transport_faults_on_unicast_and_flowspec_mutations() {
    assert_rib_transport_fault!(add_path, add_path_request());
    assert_rib_transport_fault!(
        delete_path,
        proto::DeletePathRequest {
            prefix: "203.0.113.7".into(),
            prefix_length: 32,
            path_id: 1,
            ..Default::default()
        }
    );
    assert_rib_transport_fault!(add_flow_spec, valid_flowspec_request());
    assert_rib_transport_fault!(
        delete_flow_spec,
        proto::DeleteFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: valid_flowspec_request().components,
            ..Default::default()
        }
    );
    assert_rib_transport_fault!(
        add_leased_path,
        proto::AddLeasedPathRequest {
            path: Some(add_path_request()),
            lease: Some(proto::InjectionLease {
                owner: "ctl".into(),
                lease_seconds: 30,
            }),
        }
    );
    assert_rib_transport_fault!(
        add_leased_flow_spec,
        proto::AddLeasedFlowSpecRequest {
            rule: Some(valid_flowspec_request()),
            lease: Some(proto::InjectionLease {
                owner: "ctl".into(),
                lease_seconds: 30,
            }),
        }
    );
}

#[tokio::test]
async fn add_evpn_type2_and_type3_reject_cross_type_fields() {
    let svc = closed_service();
    let cases = [
        (
            proto::AddEvpnRouteRequest {
                prefix_length: 24,
                ..type2_request()
            },
            "prefix_length is Type 5 only; must be 0 for Type 2",
        ),
        (
            proto::AddEvpnRouteRequest {
                prefix_length: 24,
                ..type3_request()
            },
            "prefix_length is Type 5 only; must be 0 for Type 3",
        ),
        (
            proto::AddEvpnRouteRequest {
                mac: "02:00:00:aa:bb:cc".into(),
                ..type3_request()
            },
            "mac is Type 2 only; must be empty for Type 3 IMET",
        ),
        (
            proto::AddEvpnRouteRequest {
                label: 100,
                ..type3_request()
            },
            "label is Type 2 only; must be 0 for Type 3 IMET",
        ),
        (
            proto::AddEvpnRouteRequest {
                label2: 100,
                ..type3_request()
            },
            "label2 is Type 2 only; must be 0 for Type 3 IMET",
        ),
        (
            proto::AddEvpnRouteRequest {
                ip: String::new(),
                ..type3_request()
            },
            "ip (originator_ip for Type 3) is required",
        ),
        (
            proto::AddEvpnRouteRequest {
                ip: "not-an-ip".into(),
                ..type3_request()
            },
            "invalid ip (originator_ip for Type 3)",
        ),
    ];
    for (request, expected) in cases {
        let error = svc.add_evpn_route(Request::new(request)).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains(expected), "{}", error.message());
    }
}

#[test]
fn type5_without_vxlan_encap_has_no_router_mac_community() {
    let request = type5_request();
    let rd = parse_rd(&request.rd).unwrap();
    let next_hop: IpAddr = request.next_hop.parse().unwrap();
    let (route, attrs) = build_type5(&request, rd, next_hop).unwrap();
    assert!(matches!(route, EvpnRoute::IpPrefix(_)));
    let ecs = attrs
        .iter()
        .find_map(|attribute| match attribute {
            PathAttribute::ExtendedCommunities(ecs) => Some(ecs),
            _ => None,
        })
        .expect("route target community");
    assert!(
        ecs.iter()
            .any(|ec| *ec == parse_route_target("65000:5000").unwrap())
    );
    assert!(ecs.iter().all(|ec| ec.as_router_mac().is_none()));
}
