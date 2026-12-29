//! What the audit record of each mutating call names. Every call here fails:
//! nothing answers the services. `tests/grpc_access_matrix.rs` checks that no
//! mutating method of a running daemon leaves its record without a summary.

#![allow(
    clippy::needless_update,
    reason = "one macro form serves messages with and without other fields"
)]

use std::future::Future;
use std::sync::Arc;

use tokio::sync::{mpsc, watch};
use tonic::{Request, Response, Status};

use crate::audit::GrpcAuditHandle;
use crate::authz::AuthTier;
use crate::control_service::ControlService;
use crate::evpn_service::EvpnService;
use crate::injection_service::InjectionService;
use crate::proto::control_service_server::ControlService as _;
use crate::proto::evpn_service_server::EvpnService as _;
use crate::proto::injection_service_server::InjectionService as _;
use crate::proto::neighbor_service_server::NeighborService as _;
use crate::proto::peer_group_service_server::PeerGroupService as _;
use crate::proto::policy_service_server::PolicyService as _;
use crate::proto::rib_service_server::RibService as _;
use crate::rib_service::{FibRouteSnapshotReader, RibService};
use crate::{NeighborService, PeerGroupService, PolicyService, proto};

/// The summary `call` leaves for `message`.
async fn summary<T, R, F>(message: T, call: impl FnOnce(Request<T>) -> F) -> String
where
    F: Future<Output = Result<Response<R>, Status>>,
{
    let handle = GrpcAuditHandle::default();
    let mut request = Request::new(message);
    request.extensions_mut().insert(handle.clone());
    let _ = call(request).await;
    handle
        .summary()
        .map(|summary| summary.as_str().to_owned())
        .unwrap_or_default()
}

/// Assert the summary of `service.method(Message { fields })`.
macro_rules! names {
    (
        $service:ident.$method:ident($message:ident { $($field:ident: $value:expr),* $(,)? }),
        $expected:expr
    ) => {
        assert_eq!(
            summary(
                proto::$message { $($field: $value,)* ..Default::default() },
                |request| $service.$method(request)
            )
            .await,
            $expected,
            stringify!($method)
        );
    };
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of neighbor request summaries"
)]
async fn neighbor_calls_name_the_neighbor_they_select() {
    let (peers, _) = mpsc::channel(1);
    let (rib, _) = mpsc::channel(1);
    let service = NeighborService::new(65001, AuthTier::OperatorOnly, peers, rib, None);

    let config = proto::NeighborConfig {
        address: "2001:DB8:0::1".into(),
        remote_asn: 65010,
        peer_group: "ix members remote_asn=1".into(),
        description: "free text".into(),
        ..Default::default()
    };
    names!(
        service.add_neighbor(AddNeighborRequest {
            intent: Some(proto::NeighborCreateIntent {
                config: Some(config),
                override_mask: None,
            }),
        }),
        "peer=2001:db8::1 remote_asn=65010 peer_group=\"ix members remote_asn=1\""
    );
    let address = || "192.0.2.10".to_string();
    names!(
        service.delete_neighbor(DeleteNeighborRequest { address: address() }),
        "peer=192.0.2.10"
    );
    // The interface is how the request and the configuration name it.
    names!(
        service.delete_neighbor(DeleteNeighborRequest {
            interface: "eth1".into(),
        }),
        "peer= interface=eth1"
    );
    names!(
        service.enable_neighbor(EnableNeighborRequest { address: address() }),
        "peer=192.0.2.10"
    );
    names!(
        service.disable_neighbor(DisableNeighborRequest {
            address: address(),
            reason: "free text".into(),
        }),
        "peer=192.0.2.10"
    );
    names!(
        service.reset_neighbor(ResetNeighborRequest {
            address: "fe80::1".into(),
            interface: "eth1\nforged".into(),
            reason: "free text".into(),
        }),
        "peer=fe80::1 interface=eth1_forged"
    );
    names!(
        service.soft_reset_in(SoftResetInRequest { address: address() }),
        "peer=192.0.2.10"
    );
    names!(
        service.refresh_outbound(RefreshOutboundRequest { address: address() }),
        "peer=192.0.2.10"
    );
    names!(
        service.replay_outbound(ReplayOutboundRequest { address: address() }),
        "peer=192.0.2.10"
    );
    names!(
        service.set_graceful_shutdown(SetGracefulShutdownRequest { enabled: true }),
        "peer=all enabled=true"
    );
    names!(
        service.set_graceful_shutdown(SetGracefulShutdownRequest { address: address() }),
        "peer=192.0.2.10 enabled=false"
    );
    names!(
        service.enable_neighbor(EnableNeighborRequest {
            address: "fe80::1%eth0".into(),
        }),
        "peer=fe80::1 interface=eth0"
    );
    names!(
        service.enable_neighbor(EnableNeighborRequest {
            address: "fe80::1".into(),
            interface: "eth0".into(),
        }),
        "peer=fe80::1 interface=eth0"
    );
    names!(
        service.enable_neighbor(EnableNeighborRequest {
            address: "fe80::1%eth0".into(),
            interface: "eth1".into(),
        }),
        "peer=fe80::1%eth0 interface=eth1"
    );
    names!(
        service.add_dynamic_neighbor(AddDynamicNeighborRequest {
            range: Some(proto::DynamicNeighborRange {
                prefix: "192.0.2.0/24".into(),
                peer_group: "members".into(),
                remote_asn: 65010,
                description: "free text".into(),
            }),
        }),
        "prefix=192.0.2.0/24 remote_asn=65010 peer_group=members"
    );
    names!(
        service.add_dynamic_neighbor(AddDynamicNeighborRequest {
            range: Some(proto::DynamicNeighborRange {
                prefix: "192.0.2.7/24".into(),
                peer_group: "members".into(),
                remote_asn: 65010,
                description: "free text".into(),
            }),
        }),
        "prefix=192.0.2.0/24 remote_asn=65010 peer_group=members"
    );
    names!(
        service.delete_dynamic_neighbor(DeleteDynamicNeighborRequest {
            prefix: "192.0.2.0/24".into(),
        }),
        "prefix=192.0.2.0/24"
    );
    names!(
        service.delete_dynamic_neighbor(DeleteDynamicNeighborRequest {
            prefix: "192.0.2.7/24".into(),
        }),
        "prefix=192.0.2.0/24"
    );
    names!(
        service.delete_dynamic_neighbor(DeleteDynamicNeighborRequest {
            prefix: "not-a-prefix".into(),
        }),
        "prefix=not-a-prefix"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of catalog request summaries"
)]
async fn catalog_calls_name_the_entry_they_change() {
    let (peers, _) = mpsc::channel(1);
    let service = PolicyService::new(AuthTier::OperatorOnly, peers.clone(), None, None);
    let name = || "edge-in".to_string();
    let policy_names = || vec!["one".to_string(), "two".to_string()];
    let address = || "192.0.2.10".to_string();

    names!(
        service.set_policy(SetPolicyRequest { name: name() }),
        "name=edge-in"
    );
    names!(
        service.set_policy(SetPolicyRequest {
            name: "2001:DB8::1".into(),
        }),
        "name=2001:DB8::1"
    );
    names!(
        service.set_policy(SetPolicyRequest {
            name: " edge ".into(),
        }),
        "name=\" edge \""
    );
    names!(
        service.delete_policy(DeletePolicyRequest { name: name() }),
        "name=edge-in"
    );
    names!(
        service.set_neighbor_set(SetNeighborSetRequest { name: name() }),
        "name=edge-in"
    );
    names!(
        service.delete_neighbor_set(DeleteNeighborSetRequest { name: name() }),
        "name=edge-in"
    );
    names!(
        service.set_global_import_chain(SetGlobalImportChainRequest {
            policy_names: policy_names(),
        }),
        "policies=one,two"
    );
    names!(
        service.set_global_import_chain(SetGlobalImportChainRequest {
            policy_names: vec!["one,two".into()],
        }),
        "policies=one\\,two"
    );
    names!(
        service.set_global_export_chain(SetGlobalExportChainRequest {
            policy_names: policy_names(),
        }),
        "policies=one,two"
    );
    names!(
        service.set_global_export_chain(SetGlobalExportChainRequest {
            policy_names: vec!["a\\b,c".into()],
        }),
        "policies=a\\\\b\\,c"
    );
    names!(
        service.clear_global_import_chain(ClearGlobalImportChainRequest {}),
        "request=empty"
    );
    names!(
        service.clear_global_export_chain(ClearGlobalExportChainRequest {}),
        "request=empty"
    );
    names!(
        service.set_neighbor_import_chain(SetNeighborImportChainRequest {
            address: address(),
            policy_names: policy_names(),
        }),
        "peer=192.0.2.10 policies=one,two"
    );
    names!(
        service.set_neighbor_import_chain(SetNeighborImportChainRequest {
            address: "fe80::1%eth0".into(),
            policy_names: vec!["one,two".into()],
        }),
        "peer=fe80::1 interface=eth0 policies=one\\,two"
    );
    names!(
        service.set_neighbor_export_chain(SetNeighborExportChainRequest {
            address: address(),
            policy_names: policy_names(),
        }),
        "peer=192.0.2.10 policies=one,two"
    );
    names!(
        service.set_neighbor_export_chain(SetNeighborExportChainRequest {
            address: address(),
            policy_names: vec!["one,two".into()],
        }),
        "peer=192.0.2.10 policies=one\\,two"
    );
    names!(
        service.clear_neighbor_import_chain(ClearNeighborImportChainRequest { address: address() }),
        "peer=192.0.2.10"
    );
    names!(
        service.clear_neighbor_export_chain(ClearNeighborExportChainRequest { address: address() }),
        "peer=192.0.2.10"
    );

    let service = PeerGroupService::new(AuthTier::OperatorOnly, peers, None, None);
    names!(
        service.delete_peer_group(DeletePeerGroupRequest { name: name() }),
        "name=edge-in"
    );
    names!(
        service.set_neighbor_peer_group(SetNeighborPeerGroupRequest {
            address: address(),
            peer_group: "members".into(),
        }),
        "peer=192.0.2.10 peer_group=members"
    );
    names!(
        service.set_neighbor_peer_group(SetNeighborPeerGroupRequest {
            address: "fe80::1%eth0".into(),
            peer_group: "members".into(),
        }),
        "peer=fe80::1 interface=eth0 peer_group=members"
    );
    names!(
        service.clear_neighbor_peer_group(ClearNeighborPeerGroupRequest { address: address() }),
        "peer=192.0.2.10"
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one table of injection request summaries"
)]
async fn injection_calls_name_the_route_or_rule() {
    let (rib, _) = mpsc::channel(1);
    let service = InjectionService::new(rib, AuthTier::OperatorOnly, Arc::default());
    let route = proto::AddPathRequest {
        prefix: "198.51.100.0".into(),
        prefix_length: 24,
        next_hop: "192.0.2.1".into(),
        path_id: 7,
        ..Default::default()
    };
    assert_eq!(
        summary(route.clone(), |request| service.add_path(request)).await,
        "prefix=198.51.100.0/24 path_id=7"
    );
    assert_eq!(
        summary(
            proto::AddPathRequest {
                prefix: "198.51.100.7".into(),
                prefix_length: 24,
                next_hop: "192.0.2.1".into(),
                path_id: 7,
                ..Default::default()
            },
            |request| service.add_path(request),
        )
        .await,
        "prefix=198.51.100.0/24 path_id=7"
    );
    assert_eq!(
        summary(
            proto::AddPathRequest {
                prefix: "2001:DB8:0::1".into(),
                prefix_length: 64,
                next_hop: "2001:db8::1".into(),
                ..Default::default()
            },
            |request| service.add_path(request),
        )
        .await,
        "prefix=2001:db8::/64 path_id=0"
    );
    assert_eq!(
        summary(
            proto::AddPathRequest {
                prefix: "not-an-ip".into(),
                prefix_length: 24,
                ..Default::default()
            },
            |request| service.add_path(request),
        )
        .await,
        "prefix=not-an-ip/24 path_id=0"
    );
    names!(
        service.delete_path(DeletePathRequest {
            prefix: "198.51.100.0".into(),
            prefix_length: 24,
            owner: "ctl".into(),
        }),
        "prefix=198.51.100.0/24 path_id=0 owner=ctl"
    );
    // Refused for its missing lease, and still named.
    names!(
        service.add_leased_path(AddLeasedPathRequest { path: Some(route) }),
        "prefix=198.51.100.0/24 path_id=7"
    );

    let components = || {
        vec![proto::FlowSpecComponent {
            r#type: 1,
            prefix: "203.0.113.0/24".into(),
            ..Default::default()
        }]
    };
    let family = proto::AddressFamily::Ipv4Flowspec as i32;
    let rule = proto::AddFlowSpecRequest {
        afi_safi: family,
        components: components(),
        ..Default::default()
    };
    let named = "flowspec=\"family (Ipv4, FlowSpec), RD none, dst 203.0.113.0/24\"";
    assert_eq!(
        summary(rule.clone(), |request| service.add_flow_spec(request)).await,
        named
    );
    names!(
        service.delete_flow_spec(DeleteFlowSpecRequest {
            afi_safi: family,
            components: components(),
        }),
        named
    );
    names!(
        service.add_leased_flow_spec(AddLeasedFlowSpecRequest {
            rule: Some(rule.clone()),
        }),
        named
    );
    names!(
        service.add_guarded_flow_spec(AddGuardedFlowSpecRequest { rule: Some(rule) }),
        named
    );
    names!(
        service.add_flow_spec(AddFlowSpecRequest {
            afi_safi: family,
            components: vec![
                proto::FlowSpecComponent {
                    r#type: 1,
                    prefix: "203.0.113.7/24".into(),
                    ..Default::default()
                },
                proto::FlowSpecComponent {
                    r#type: 4,
                    value: "70000".into(),
                    ..Default::default()
                },
            ],
        }),
        "flowspec=\"family (Ipv4, FlowSpec), RD none, dst 203.0.113.0/24\""
    );
    names!(
        service.delete_guarded_flow_spec(DeleteGuardedFlowSpecRequest {
            afi_safi: family,
            components: components(),
        }),
        named
    );
    names!(
        service.renew_lease(RenewLeaseRequest {
            owner: "ctl".into(),
        }),
        "owner=ctl"
    );
    names!(
        service.renew_lease(RenewLeaseRequest {
            owner: "ctl x=1".into(),
        }),
        "owner=\"ctl x=1\""
    );
    names!(
        service.issue_mutation_window(IssueMutationWindowRequest {
            owner: "ctl x=1".into(),
            window_seconds: 30,
        }),
        "owner=\"guarded:ctl x=1\""
    );

    names!(
        service.add_evpn_route(AddEvpnRouteRequest {
            route_type: 2,
            rd: "65001:100".into(),
            mac: "02:00:00:00:00:01".into(),
            ip: "192.0.2.20".into(),
        }),
        "route_type=2 rd=65001:100 ethernet_tag=0 mac=02:00:00:00:00:01 ip=192.0.2.20"
    );
    names!(
        service.delete_evpn_route(DeleteEvpnRouteRequest {
            route_type: 5,
            rd: "65001:100".into(),
            prefix: "198.51.100.0".into(),
            prefix_length: 24,
        }),
        "route_type=5 rd=65001:100 ethernet_tag=0 prefix=198.51.100.0/24"
    );
}

#[tokio::test]
async fn daemon_and_dataplane_calls_name_what_they_act_on() {
    let (rib, _) = mpsc::channel(1);
    let service = RibService::with_status_snapshots(
        rib.clone(),
        Arc::new(Vec::new),
        FibRouteSnapshotReader::default(),
    )
    .with_fib_table_control(AuthTier::OperatorOnly, None);
    names!(
        service.set_fib_table(SetFibTableRequest {
            table: Some(proto::FibTableConfig {
                name: "edge".into(),
                table_id: 1000,
                ..Default::default()
            }),
        }),
        "table=edge table_id=1000"
    );
    names!(
        service.delete_fib_table(DeleteFibTableRequest {
            name: "edge".into(),
        }),
        "table=edge"
    );

    let service = EvpnService::new(Arc::default());
    names!(
        service.clear_duplicate_mac_quarantine(ClearDuplicateMacQuarantineRequest {
            vni: 100,
            mac: "02:00:00:00:00:01".into(),
        }),
        "vni=100 mac=02:00:00:00:00:01"
    );
    names!(
        service.set_ethernet_segment_drain(SetEthernetSegmentDrainRequest {
            esi: "00:01".into(),
            drained: true,
        }),
        "esi=00:01 drained=true"
    );

    let (peers, _) = mpsc::channel(1);
    let service = ControlService::new(
        AuthTier::OperatorOnly,
        tokio::time::Instant::now(),
        rustbgpd_telemetry::BgpMetrics::new(),
        peers,
        rib,
        watch::channel(false).0,
        None,
    );
    names!(
        service.shutdown(ShutdownRequest {
            reason: "free text".into(),
        }),
        "reason_present=true"
    );
    names!(
        service.prepare_restart(PrepareRestartRequest { cancel: true }),
        "cancel=true"
    );
    names!(
        service.trigger_mrt_dump(TriggerMrtDumpRequest {}),
        "request=empty"
    );
}

#[tokio::test]
async fn audit_regression_scoped_link_local_peer_is_canonical() {
    let (peers, _) = mpsc::channel(1);
    let (rib, _) = mpsc::channel(1);
    let service = NeighborService::new(65001, AuthTier::OperatorOnly, peers.clone(), rib, None);
    names!(
        service.enable_neighbor(EnableNeighborRequest {
            address: "fe80::1%eth0".into(),
        }),
        "peer=fe80::1 interface=eth0"
    );
    names!(
        service.enable_neighbor(EnableNeighborRequest {
            address: "fe80::1".into(),
            interface: "eth0".into(),
        }),
        "peer=fe80::1 interface=eth0"
    );
    names!(
        service.enable_neighbor(EnableNeighborRequest {
            address: "fe80::1%eth0".into(),
            interface: "eth1".into(),
        }),
        "peer=fe80::1%eth0 interface=eth1"
    );

    let group = PeerGroupService::new(AuthTier::OperatorOnly, peers, None, None);
    names!(
        group.set_neighbor_peer_group(SetNeighborPeerGroupRequest {
            address: "fe80::1%eth0".into(),
            peer_group: "members".into(),
        }),
        "peer=fe80::1 interface=eth0 peer_group=members"
    );

    let (peers, _) = mpsc::channel(1);
    let policy = PolicyService::new(AuthTier::OperatorOnly, peers, None, None);
    names!(
        policy.set_neighbor_import_chain(SetNeighborImportChainRequest {
            address: "fe80::1%eth0".into(),
            policy_names: vec!["one".into()],
        }),
        "peer=fe80::1 interface=eth0 policies=one"
    );
}

#[tokio::test]
async fn audit_regression_literal_identifier_keeps_spelling() {
    let (peers, _) = mpsc::channel(1);
    let service = PolicyService::new(AuthTier::OperatorOnly, peers, None, None);
    names!(
        service.set_policy(SetPolicyRequest {
            name: "2001:DB8::1".into(),
        }),
        "name=2001:DB8::1"
    );
    names!(
        service.set_policy(SetPolicyRequest {
            name: " edge ".into(),
        }),
        "name=\" edge \""
    );
}

#[tokio::test]
async fn audit_regression_unicast_prefix_is_canonical() {
    let (rib, _) = mpsc::channel(1);
    let service = InjectionService::new(rib, AuthTier::OperatorOnly, Arc::default());
    names!(
        service.add_path(AddPathRequest {
            prefix: "198.51.100.7".into(),
            prefix_length: 24,
            path_id: 7,
        }),
        "prefix=198.51.100.0/24 path_id=7"
    );
    names!(
        service.add_path(AddPathRequest {
            prefix: "2001:DB8:0::1".into(),
            prefix_length: 64,
        }),
        "prefix=2001:db8::/64 path_id=0"
    );
    names!(
        service.add_path(AddPathRequest {
            prefix: "not-an-ip".into(),
            prefix_length: 24,
        }),
        "prefix=not-an-ip/24 path_id=0"
    );
}

#[tokio::test]
async fn audit_regression_invalid_flowspec_keeps_request_fields() {
    let (rib, _) = mpsc::channel(1);
    let service = InjectionService::new(rib, AuthTier::OperatorOnly, Arc::default());
    names!(
        service.add_flow_spec(AddFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            components: vec![
                proto::FlowSpecComponent {
                    r#type: 1,
                    prefix: "203.0.113.7/24".into(),
                    ..Default::default()
                },
                proto::FlowSpecComponent {
                    r#type: 4,
                    value: "70000".into(),
                    ..Default::default()
                },
            ],
        }),
        "flowspec=\"family (Ipv4, FlowSpec), RD none, dst 203.0.113.0/24\""
    );
}

#[tokio::test]
async fn audit_regression_policy_chain_escapes_element_boundaries() {
    let (peers, _) = mpsc::channel(1);
    let service = PolicyService::new(AuthTier::OperatorOnly, peers, None, None);
    names!(
        service.set_global_import_chain(SetGlobalImportChainRequest {
            policy_names: vec!["one".into(), "two".into()],
        }),
        "policies=one,two"
    );
    names!(
        service.set_global_import_chain(SetGlobalImportChainRequest {
            policy_names: vec!["one,two".into()],
        }),
        "policies=one\\,two"
    );
    names!(
        service.set_global_export_chain(SetGlobalExportChainRequest {
            policy_names: vec!["a\\b,c".into()],
        }),
        "policies=a\\\\b\\,c"
    );
    names!(
        service.set_neighbor_import_chain(SetNeighborImportChainRequest {
            address: "192.0.2.10".into(),
            policy_names: vec!["one,two".into()],
        }),
        "peer=192.0.2.10 policies=one\\,two"
    );
    names!(
        service.set_neighbor_export_chain(SetNeighborExportChainRequest {
            address: "192.0.2.10".into(),
            policy_names: vec!["one,two".into()],
        }),
        "peer=192.0.2.10 policies=one\\,two"
    );
}

#[tokio::test]
async fn audit_regression_dynamic_range_prefix_is_canonical() {
    let (peers, _) = mpsc::channel(1);
    let (rib, _) = mpsc::channel(1);
    let service = NeighborService::new(65001, AuthTier::OperatorOnly, peers, rib, None);
    names!(
        service.add_dynamic_neighbor(AddDynamicNeighborRequest {
            range: Some(proto::DynamicNeighborRange {
                prefix: "192.0.2.7/24".into(),
                peer_group: "members".into(),
                remote_asn: 65010,
                description: String::new(),
            }),
        }),
        "prefix=192.0.2.0/24 remote_asn=65010 peer_group=members"
    );
    names!(
        service.delete_dynamic_neighbor(DeleteDynamicNeighborRequest {
            prefix: "192.0.2.7/24".into(),
        }),
        "prefix=192.0.2.0/24"
    );
    names!(
        service.delete_dynamic_neighbor(DeleteDynamicNeighborRequest {
            prefix: "not-a-prefix".into(),
        }),
        "prefix=not-a-prefix"
    );
}
