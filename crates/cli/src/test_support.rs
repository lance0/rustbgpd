use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, oneshot};
use tokio_stream::Stream;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::metadata::MetadataValue;
use tonic::service::Interceptor;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;
use tonic::{Code, Request, Response, Status};

use rustbgpd_api::proto as server_proto;
use rustbgpd_api::proto::bfd_service_server::BfdServiceServer;
use rustbgpd_api::proto::bmp_service_server::BmpServiceServer;
use rustbgpd_api::proto::config_service_server::ConfigServiceServer;
use rustbgpd_api::proto::control_service_server::ControlServiceServer;
use rustbgpd_api::proto::event_service_server::EventServiceServer;
use rustbgpd_api::proto::evpn_service_server::EvpnServiceServer;
use rustbgpd_api::proto::global_service_server::GlobalServiceServer;
use rustbgpd_api::proto::injection_service_server::InjectionServiceServer;
use rustbgpd_api::proto::neighbor_service_server::NeighborServiceServer;
use rustbgpd_api::proto::peer_group_service_server::PeerGroupServiceServer;
use rustbgpd_api::proto::policy_service_server::PolicyServiceServer;
use rustbgpd_api::proto::rib_service_server::RibServiceServer;
use rustbgpd_api::proto::vrf_service_server::VrfServiceServer;

/// Production metric emitters and renderer, with 1000 dual-stack peers.
pub(crate) async fn thousand_peer_metrics() -> String {
    let metrics = rustbgpd_telemetry::BgpMetrics::new();
    for index in 0_u32..1000 {
        let peer = std::net::Ipv4Addr::from(0x7f01_0001 + index).to_string();
        metrics.set_peer_info(&peer, "", 65_000 + index, "", "members");
        metrics.set_peer_admin_enabled(&peer, "", true);
        metrics.set_max_prefix_latched(&peer, "", false);
        metrics.set_peer_session_established(&peer, "", true);
        metrics.set_peer_session_state(&peer, "", "established");
        metrics.initialize_update_malformed_series(&peer);
        metrics.initialize_exact_export_rejection_series(&peer, ["ipv4_unicast", "ipv6_unicast"]);
        metrics.initialize_export_family_suppressed_series(
            &peer,
            "ipv6_unicast",
            rustbgpd_telemetry::reason_labels::ExactExportReason::MissingIpv6NextHop,
        );
        for message in [
            "open",
            "keepalive",
            "update",
            "notification",
            "route_refresh",
        ] {
            metrics.record_message_sent(&peer, message);
            metrics.record_message_received(&peer, message);
        }
        for family in ["ipv4_unicast", "ipv6_unicast"] {
            metrics.set_rib_prefixes(&peer, family, 400);
            metrics.set_adj_rib_out_prefixes(&peer, family, 400);
            metrics.set_max_prefix_capacity(&peer, family, "accepted", 400, Some(450));
            metrics.set_max_prefix_capacity(&peer, family, "received", 400, Some(500));
            metrics.set_route_refresh_in_progress(&peer, family, false);
            metrics.set_route_refresh_stale_entries(&peer, family, 0);
        }
        metrics.set_rfc8212_missing_policy(&peer, false, false);
        for direction in ["import", "export"] {
            for action in ["permit", "deny"] {
                metrics.record_policy_routes(&peer, "members", direction, action);
            }
        }
        metrics.set_peer_update_group(&peer, 1);
        metrics.set_peer_outbound_queue_depth(&peer, 0);
        metrics.set_peer_slow(&peer, false);
    }
    rustbgpd_api::metrics_render::render_text(&metrics)
        .await
        .unwrap()
}

fn sample_topology_node() -> server_proto::TopologyNodeEntry {
    server_proto::TopologyNodeEntry {
        key: "02aabb".to_string(),
        asn: 64512,
        bgp_ls_id: 0,
        router_id: "000000000001".to_string(),
        link_count: 2,
    }
}

fn sample_topology_link() -> server_proto::TopologyLinkEntry {
    server_proto::TopologyLinkEntry {
        local_key: "02aabb".to_string(),
        local_router_id: "000000000001".to_string(),
        remote_key: "02ccdd".to_string(),
        remote_router_id: "000000000002".to_string(),
        cost: 10,
        addresses: vec!["10.0.8.1".to_string()],
    }
}

fn sample_bgpls_route(peer_filter: &str) -> server_proto::BgpLsRouteEntry {
    server_proto::BgpLsRouteEntry {
        afi_safi: server_proto::AddressFamily::BgpLs as i32,
        family: "bgp_ls".to_string(),
        nlri_type: 1,
        nlri_type_name: "node".to_string(),
        route_distinguisher: vec![],
        payload: vec![0x01, 0x02, 0x03],
        raw_descriptor: vec![0x04, 0x05],
        next_hop: "192.0.2.1".to_string(),
        peer_address: if peer_filter.is_empty() {
            "198.51.100.1".to_string()
        } else {
            canonical_ip_or_original(peer_filter)
        },
        peer_interface: String::new(),
        as_path: vec![64512],
        communities: vec![],
        extended_communities: vec![],
        stale: false,
        llgr_stale: false,
        path_id: 0,
        bgp_ls_attribute: vec![0xaa, 0xbb],
    }
}

/// `google.rpc.Status` details only, for the mock's gate-fault reply.
#[derive(Clone, PartialEq, prost::Message)]
struct GateRpcStatus {
    #[prost(message, repeated, tag = "3")]
    details: Vec<prost_types::Any>,
}

/// `google.rpc.ErrorInfo` reason and domain.
#[derive(Clone, PartialEq, prost::Message)]
struct GateErrorInfo {
    #[prost(string, tag = "1")]
    reason: String,
    #[prost(string, tag = "2")]
    domain: String,
}

#[derive(Default)]
pub(crate) struct MockState {
    pub(crate) bfd_calls: AtomicUsize,
    pub(crate) bmp_calls: AtomicUsize,
    pub(crate) bmp_collectors: Mutex<Vec<server_proto::BmpCollectorState>>,
    pub(crate) liveness_calls: AtomicUsize,
    pub(crate) health_calls: AtomicUsize,
    pub(crate) health_daemon_version: Mutex<Option<String>>,
    pub(crate) health_uptime_seconds: Mutex<Option<u64>>,
    pub(crate) health_failures_remaining: AtomicUsize,
    /// When set, `GetHealth` fails as a daemon-gate fault: `UNAVAILABLE`
    /// with this `google.rpc.ErrorInfo` reason in the `rustbgpd` domain.
    pub(crate) health_gate_reason: Mutex<Option<&'static str>>,
    pub(crate) metrics_calls: AtomicUsize,
    pub(crate) global_calls: AtomicUsize,
    pub(crate) global_read_stall: AtomicBool,
    pub(crate) health_read_stall: AtomicBool,
    pub(crate) neighbor_read_stall: AtomicBool,
    pub(crate) effective_config_delay_ms: AtomicUsize,
    pub(crate) list_route_continuation_stall: AtomicBool,
    pub(crate) validation_policy_posture_calls: AtomicUsize,
    pub(crate) metrics_failures_remaining: AtomicUsize,
    pub(crate) global_failures_remaining: AtomicUsize,
    pub(crate) list_neighbors_calls: AtomicUsize,
    pub(crate) list_neighbors_failures_remaining: AtomicUsize,
    pub(crate) list_dynamic_neighbors_calls: AtomicUsize,
    pub(crate) watch_events_calls: AtomicUsize,
    pub(crate) watch_events_active: AtomicUsize,
    pub(crate) watch_events_terminations: AtomicUsize,
    pub(crate) watch_events_clean_end: AtomicBool,
    pub(crate) watch_events_admission_error: Mutex<Option<(Code, String)>>,
    pub(crate) watch_events_stream_error: Mutex<Option<(Code, String)>>,
    pub(crate) watch_events_response: Mutex<Vec<server_proto::BgpEvent>>,
    pub(crate) last_watch_events: Mutex<Option<server_proto::WatchEventsRequest>>,
    /// Changes between live subscription and the next history read.
    pub(crate) route_events_after_watch: Mutex<Vec<server_proto::RouteEvent>>,
    pub(crate) list_session_events_calls: AtomicUsize,
    pub(crate) list_policy_events_calls: AtomicUsize,
    pub(crate) config_diff_calls: AtomicUsize,
    pub(crate) config_plan_calls: AtomicUsize,
    pub(crate) config_apply_calls: AtomicUsize,
    pub(crate) config_streaming_enabled: AtomicBool,
    pub(crate) config_stream_plan_calls: AtomicUsize,
    pub(crate) config_stream_apply_calls: AtomicUsize,
    pub(crate) config_stream_plan_pause_after_metadata: AtomicBool,
    pub(crate) config_stream_apply_pause_after_metadata: AtomicBool,
    pub(crate) config_stream_plan_metadata_seen: Notify,
    pub(crate) config_stream_apply_metadata_seen: Notify,
    pub(crate) config_stream_plan_resume: Notify,
    pub(crate) config_stream_apply_resume: Notify,
    pub(crate) config_stream_plan_status: AtomicUsize,
    /// Status served by apply (streamed and unary) and rollback receipts;
    /// 0 serves committable.
    pub(crate) config_apply_status: AtomicUsize,
    /// When set, both streamed and unary apply receipts serve this response.
    pub(crate) config_apply_response: Mutex<Option<server_proto::ConfigTransactionApplyResponse>>,
    pub(crate) config_stream_plan_error: Mutex<Option<(Code, String, Vec<u8>)>>,
    pub(crate) config_stream_apply_error: Mutex<Option<(Code, String, Vec<u8>)>>,
    pub(crate) config_confirm_calls: AtomicUsize,
    pub(crate) config_abort_calls: AtomicUsize,
    pub(crate) add_neighbor_calls: AtomicUsize,
    pub(crate) config_status_calls: AtomicUsize,
    pub(crate) last_sighup_record: Mutex<Option<server_proto::SighupReloadRecord>>,
    pub(crate) last_sighup_read_stall: AtomicBool,
    pub(crate) last_sighup_convergence: Mutex<Option<server_proto::SighupReloadConvergence>>,
    pub(crate) config_snapshot_read_stall: AtomicBool,
    pub(crate) config_history_calls: AtomicUsize,
    pub(crate) config_rollback_calls: AtomicUsize,
    pub(crate) last_config_rollback_preview:
        Mutex<Option<server_proto::PreviewConfigRollbackRequest>>,
    pub(crate) config_rollback_preview_error: Mutex<Option<(Code, String)>>,
    pub(crate) config_rollback_preview_response: Mutex<server_proto::ConfigTransactionPlanResponse>,
    pub(crate) config_rollback_error: Mutex<Option<(Code, String)>>,
    pub(crate) config_rollback_response:
        Mutex<Option<server_proto::ConfigTransactionApplyResponse>>,
    pub(crate) last_config_rollback: Mutex<Option<server_proto::RollbackConfigTransactionRequest>>,
    pub(crate) config_effective_calls: AtomicUsize,
    pub(crate) config_effective_error: Mutex<Option<(Code, String)>>,
    // Doctor-bundle overrides: canned effective-config TOML, metrics,
    // and event histories so redaction/layout tests can seed material
    // through every collection path.
    pub(crate) config_effective_toml: Mutex<Option<String>>,
    pub(crate) metrics_text: Mutex<Option<String>>,
    pub(crate) session_events: Mutex<Vec<server_proto::BgpEvent>>,
    pub(crate) session_events_evicted: Mutex<u64>,
    pub(crate) policy_events: Mutex<Vec<server_proto::BgpEvent>>,
    pub(crate) evpn_events: Mutex<Vec<server_proto::BgpEvent>>,
    pub(crate) evpn_event_page_size: Mutex<Option<usize>>,
    pub(crate) list_evpn_events_calls: AtomicUsize,
    pub(crate) session_events_error: Mutex<Option<(Code, String)>>,
    pub(crate) policy_events_error: Mutex<Option<(Code, String)>>,
    pub(crate) config_confirm_error: Mutex<Option<(Code, String)>>,
    pub(crate) config_abort_error: Mutex<Option<(Code, String)>>,
    pub(crate) config_abort_response: Mutex<Option<server_proto::AbortConfigTransactionResponse>>,
    pub(crate) config_status_error: Mutex<Option<(Code, String)>>,
    /// Doctor pre-upgrade override: serve this confirmation record instead of
    /// the default "nothing pending" answer.
    pub(crate) config_status_confirmation:
        Mutex<Option<server_proto::ConfigTransactionConfirmation>>,
    pub(crate) config_status_response: Mutex<Option<server_proto::ConfigTransactionStatusResponse>>,
    pub(crate) config_diff_error: Mutex<Option<(Code, String)>>,
    pub(crate) config_diff_response: Mutex<Option<server_proto::DiffRuntimeConfigResponse>>,
    // Serve a "candidate matches runtime" diff / noop plan so the CLI
    // detailed exit-code contract (0 = no changes) can be pinned.
    pub(crate) config_diff_no_changes: AtomicBool,
    pub(crate) config_plan_noop: AtomicBool,
    pub(crate) config_plan_response: Mutex<Option<server_proto::ConfigTransactionPlanResponse>>,
    pub(crate) bfd_error: Mutex<Option<(Code, String)>>,
    pub(crate) bfd_sessions: Mutex<Vec<server_proto::BfdSession>>,
    pub(crate) prepared_restart: Mutex<Option<server_proto::PrepareRestartResponse>>,
    pub(crate) last_bfd_request: Mutex<Option<server_proto::GetBfdSessionsRequest>>,
    pub(crate) last_config_diff: Mutex<Option<String>>,
    pub(crate) last_config_plan: Mutex<Option<server_proto::PlanConfigTransactionRequest>>,
    pub(crate) last_config_apply: Mutex<Option<server_proto::ApplyConfigTransactionRequest>>,
    pub(crate) last_stream_plan_candidate: Mutex<Option<Vec<u8>>>,
    pub(crate) last_stream_apply_candidate: Mutex<Option<Vec<u8>>>,
    pub(crate) last_stream_apply_metadata: Mutex<Option<server_proto::StreamApplyConfigMetadata>>,
    pub(crate) last_config_confirm: Mutex<Option<server_proto::ConfirmConfigTransactionRequest>>,
    pub(crate) last_config_abort: Mutex<Option<server_proto::AbortConfigTransactionRequest>>,
    pub(crate) last_add_neighbor: Mutex<Option<server_proto::AddNeighborRequest>>,
    pub(crate) add_neighbor_error: Mutex<Option<(Code, String)>>,
    pub(crate) last_get_neighbor_state: Mutex<Option<server_proto::GetNeighborStateRequest>>,
    pub(crate) neighbor_state_error: Mutex<Option<(tonic::Code, String)>>,
    pub(crate) neighbor_state_response: Mutex<Option<server_proto::NeighborState>>,
    pub(crate) neighbor_rib_status: Mutex<Option<server_proto::NeighborRibStatus>>,
    pub(crate) neighbor_comparison: Mutex<Option<server_proto::UpdateGroupComparison>>,
    pub(crate) neighbor_effective_posture: Mutex<Option<server_proto::EffectiveNeighborPosture>>,
    pub(crate) neighbor_is_dynamic: AtomicBool,
    pub(crate) neighbor_accepted_dynamic_range:
        Mutex<Option<server_proto::AcceptedDynamicNeighborRange>>,
    pub(crate) last_softreset: Mutex<Option<server_proto::SoftResetInRequest>>,
    pub(crate) last_refresh_outbound: Mutex<Option<server_proto::RefreshOutboundRequest>>,
    pub(crate) last_replay_outbound: Mutex<Option<server_proto::ReplayOutboundRequest>>,
    pub(crate) replay_outbound_calls: AtomicUsize,
    pub(crate) replay_outbound_declined: AtomicBool,
    pub(crate) replay_outbound_error: Mutex<Option<(Code, String)>>,
    pub(crate) last_reset_neighbor: Mutex<Option<server_proto::ResetNeighborRequest>>,
    pub(crate) last_delete_neighbor: Mutex<Option<server_proto::DeleteNeighborRequest>>,
    pub(crate) last_enable_neighbor: Mutex<Option<server_proto::EnableNeighborRequest>>,
    pub(crate) last_disable_neighbor: Mutex<Option<server_proto::DisableNeighborRequest>>,
    pub(crate) refresh_outbound_calls: AtomicUsize,
    pub(crate) refresh_outbound_declined: AtomicBool,
    pub(crate) last_explain_advertised: Mutex<Option<server_proto::ExplainAdvertisedRouteRequest>>,
    pub(crate) explain_advertised_response:
        Mutex<Option<server_proto::ExplainAdvertisedRouteResponse>>,
    pub(crate) last_explain_best_path: Mutex<Option<server_proto::ExplainBestPathRequest>>,
    pub(crate) explain_best_path_response: Mutex<Option<server_proto::ExplainBestPathResponse>>,
    pub(crate) last_lookup_best_path: Mutex<Option<server_proto::LookupBestPathRequest>>,
    pub(crate) lookup_best_path_calls: AtomicUsize,
    pub(crate) lookup_best_path_error: Mutex<Option<(Code, String)>>,
    pub(crate) lookup_best_path_response: Mutex<Option<server_proto::ExplainBestPathResponse>>,
    // Canned pages served in order by the unicast route-listing RPCs
    // (received/best/advertised) — drives the CLI pagination loop.
    // Empty = every call returns an empty final page.
    pub(crate) list_route_pages: Mutex<Vec<server_proto::ListRoutesResponse>>,
    pub(crate) list_route_continuation_error: Mutex<Option<(Code, String)>>,
    // The table changed after the walk's first page: like the daemon, a
    // fenced continuation is ABORTED and a `live_paging` one is served.
    pub(crate) list_route_table_changed: AtomicBool,
    pub(crate) list_route_requests: Mutex<Vec<server_proto::ListRoutesRequest>>,
    pub(crate) list_best_route_calls: AtomicUsize,
    pub(crate) list_received_route_calls: AtomicUsize,
    pub(crate) list_advertised_route_calls: AtomicUsize,
    pub(crate) list_best_route_error: Mutex<Option<(Code, String)>>,
    pub(crate) explain_advertised_error: Mutex<Option<(Code, String)>>,
    pub(crate) rib_query_pause: AtomicBool,
    pub(crate) rib_query_active: AtomicUsize,
    pub(crate) rib_query_max_active: AtomicUsize,
    pub(crate) rib_query_cancellations: AtomicUsize,
    pub(crate) rib_query_started: Notify,
    pub(crate) rib_query_resume: Notify,
    pub(crate) add_path_calls: AtomicUsize,
    pub(crate) delete_path_calls: AtomicUsize,
    pub(crate) list_rejected_route_calls: AtomicUsize,
    // Canned ListNeighbors response — drives `rbgp diff` peer-availability
    // gating. Empty = no neighbors configured on the daemon.
    pub(crate) list_neighbors_response: Mutex<Vec<server_proto::NeighborState>>,
    pub(crate) list_neighbors_page_size: Mutex<Option<usize>>,
    pub(crate) list_neighbors_pages:
        Mutex<std::collections::VecDeque<server_proto::ListNeighborsResponse>>,
    pub(crate) list_dynamic_neighbors_response: Mutex<Vec<server_proto::DynamicNeighborRange>>,
    pub(crate) list_dynamic_neighbors_page_size: Mutex<Option<usize>>,
    pub(crate) list_dynamic_neighbors_error: Mutex<Option<(Code, String)>>,
    pub(crate) list_peer_groups_response: Mutex<Vec<server_proto::NamedPeerGroup>>,
    pub(crate) list_peer_groups_page_size: Mutex<Option<usize>>,
    pub(crate) list_peer_groups_calls: AtomicUsize,
    pub(crate) list_rejected_routes_response: Mutex<Vec<server_proto::RejectedRoute>>,
    pub(crate) list_rejected_routes_page_size: Mutex<Option<usize>>,
    // Every ListPrePolicyRoutes request; canned pages are served by request
    // index.
    pub(crate) pre_policy_requests: Mutex<Vec<server_proto::ListPrePolicyRoutesRequest>>,
    pub(crate) pre_policy_pages: Mutex<Vec<server_proto::ListPrePolicyRoutesResponse>>,
    pub(crate) list_rejected_routes_evictions: Mutex<std::collections::VecDeque<Option<u64>>>,
    pub(crate) fib_tables_error: Mutex<String>,
    pub(crate) last_list_fib: Mutex<Option<server_proto::ListFibRoutesRequest>>,
    /// Rows `ListFibRoutes` filters by state and reason, as the daemon does.
    pub(crate) fib_routes: Mutex<Vec<server_proto::FibRouteStatus>>,
    /// `ListFibRoutes` fails for this reason filter.
    pub(crate) fib_routes_fail_reason: Mutex<Option<String>>,
    // Every ListBgpLsRibRoutes request, in order; canned pages are served by
    // request index, and an empty list serves one sample row.
    pub(crate) bgpls_page_requests: Mutex<Vec<server_proto::ListBgpLsRibRoutesRequest>>,
    pub(crate) bgpls_pages: Mutex<Vec<server_proto::ListBgpLsRibRoutesResponse>>,
    pub(crate) list_conditional_response:
        Mutex<Option<server_proto::ListConditionalAdvertisementsResponse>>,
    pub(crate) family_page_error: Mutex<Option<(Code, String)>>,
    // Canned best tables for the plain `rib vpn|labeled|rtc` and `evpn`
    // listings. A non-empty table is paged by its bounded RPC, at most
    // `FAMILY_TABLE_PAGE_ROWS` rows per page, with every request logged. The
    // whole-table RPC serves the same rows in one response, so a CLI that
    // still calls it can be compared with one that walks the pages.
    pub(crate) vpn_table: Mutex<Vec<server_proto::VpnRouteEntry>>,
    pub(crate) vpn_page_requests: Mutex<Vec<server_proto::ListVpnRibRoutesRequest>>,
    pub(crate) labeled_table: Mutex<Vec<server_proto::LabeledRouteEntry>>,
    pub(crate) labeled_page_requests: Mutex<Vec<server_proto::ListLabeledRibRoutesRequest>>,
    pub(crate) rtc_table: Mutex<Vec<server_proto::RtcRouteEntry>>,
    pub(crate) rtc_page_requests: Mutex<Vec<server_proto::ListRtcRibRoutesRequest>>,
    pub(crate) evpn_table: Mutex<Vec<server_proto::EvpnRouteEntry>>,
    pub(crate) evpn_page_requests: Mutex<Vec<server_proto::ListBestEvpnRoutesRequest>>,
    // Fail every continuation of a canned-table walk with the daemon's
    // ABORTED, as when the table changes between two pages.
    pub(crate) family_table_changes_mid_walk: AtomicBool,
    pub(crate) last_list_vpn_page: Mutex<Option<server_proto::ListVpnRibRoutesRequest>>,
    pub(crate) list_vpn_page_response: Mutex<server_proto::ListVpnRibRoutesResponse>,
    pub(crate) last_list_labeled_page: Mutex<Option<server_proto::ListLabeledRibRoutesRequest>>,
    pub(crate) list_labeled_page_response: Mutex<server_proto::ListLabeledRibRoutesResponse>,
    pub(crate) last_list_rtc_page: Mutex<Option<server_proto::ListRtcRibRoutesRequest>>,
    pub(crate) list_rtc_page_response: Mutex<server_proto::ListRtcRibRoutesResponse>,
    pub(crate) last_list_evpn_page: Mutex<Option<server_proto::ListBestEvpnRoutesRequest>>,
    pub(crate) list_evpn_page_response: Mutex<server_proto::ListBestEvpnRoutesResponse>,
    pub(crate) list_flowspec_response: Mutex<server_proto::ListFlowSpecResponse>,
    pub(crate) last_batch_flow_spec_export:
        Mutex<Option<server_proto::BatchListFlowSpecExportDispositionsRequest>>,
    pub(crate) batch_flow_spec_export_response:
        Mutex<Option<server_proto::BatchListFlowSpecExportDispositionsResponse>>,
    // Later FlowSpec pages, served by the request's page_token.
    pub(crate) list_flowspec_continuations:
        Mutex<HashMap<String, server_proto::ListFlowSpecResponse>>,
    pub(crate) list_flowspec_requests: Mutex<Vec<server_proto::ListFlowSpecRequest>>,
    // Continuation requests still to answer with ABORTED, as a rule change
    // between pages does.
    pub(crate) list_flowspec_aborts: Mutex<usize>,
    pub(crate) add_flowspec_response: Mutex<server_proto::AddFlowSpecResponse>,
    pub(crate) add_path_response: Mutex<server_proto::AddPathResponse>,
    // Whether the next DeletePath finds no local route; a miss follows the
    // daemon: NOT_FOUND unless the request sets `allow_missing`.
    pub(crate) delete_path_missing: Mutex<bool>,
    // Answer a DeletePath that removed a route with no outcome.
    pub(crate) delete_path_no_outcome: Mutex<bool>,
    // Whether a local rule matches the next DeleteFlowSpec; a miss follows
    // the daemon: NOT_FOUND unless the request sets `allow_missing`.
    pub(crate) delete_flowspec_matches: Mutex<bool>,
    // Answer a DeleteFlowSpec that removed a rule with no outcome.
    pub(crate) delete_flowspec_no_outcome: Mutex<bool>,
    // ADR-0141: the lease owner of the injected entry a delete targets ("" =
    // unowned). A delete naming another owner without `override_owner` gets
    // the daemon's FAILED_PRECONDITION.
    pub(crate) injected_entry_owner: Mutex<String>,
    pub(crate) last_delete_path: Mutex<Option<server_proto::DeletePathRequest>>,
    pub(crate) last_add_flowspec: Mutex<Option<server_proto::AddFlowSpecRequest>>,
    pub(crate) last_delete_flowspec: Mutex<Option<server_proto::DeleteFlowSpecRequest>>,
    pub(crate) last_list_flowspec: Mutex<Option<server_proto::ListFlowSpecRequest>>,
    pub(crate) last_list_received_evpn: Mutex<Option<server_proto::ListPeerEvpnRoutesRequest>>,
    pub(crate) last_list_advertised_evpn: Mutex<Option<server_proto::ListPeerEvpnRoutesRequest>>,
    pub(crate) list_peer_evpn_response: Mutex<server_proto::ListPeerEvpnRoutesResponse>,
    pub(crate) list_peer_evpn_error: Mutex<Option<(Code, String)>>,
    pub(crate) list_peer_evpn_filters_legacy: AtomicBool,
    pub(crate) last_explain_evpn: Mutex<Option<server_proto::ExplainEvpnRouteRequest>>,
    pub(crate) explain_evpn_response: Mutex<server_proto::ExplainEvpnRouteResponse>,
    pub(crate) explain_evpn_error: Mutex<Option<(Code, String)>>,
    pub(crate) explain_evpn_read_stall: AtomicBool,
    // Overrides for the configuration-sized EVPN listings; `None` serves the
    // small default fixture.
    pub(crate) list_evpn_instances_response: Mutex<Option<server_proto::ListEvpnInstancesResponse>>,
    pub(crate) list_ethernet_segments_response:
        Mutex<Option<server_proto::ListEthernetSegmentsResponse>>,
    pub(crate) list_ip_vrfs_response: Mutex<Option<server_proto::ListIpVrfsResponse>>,
    pub(crate) list_vrfs_response: Mutex<Option<server_proto::ListVrfsResponse>>,
    pub(crate) list_managed_netdevs_response:
        Mutex<Option<server_proto::ListManagedNetdevsResponse>>,
    pub(crate) list_evpn_nexthops_response: Mutex<Option<server_proto::ListEvpnNexthopsResponse>>,
    pub(crate) last_list_rejected: Mutex<Option<server_proto::ListRejectedRoutesRequest>>,
    // Paged topology requests in order; canned pages are served by request
    // index, and an empty list serves the sample row as one page.
    pub(crate) orr_node_page_requests: Mutex<Vec<server_proto::ListOrrTopologyNodesRequest>>,
    pub(crate) orr_node_pages: Mutex<Vec<server_proto::ListOrrTopologyNodesResponse>>,
    pub(crate) orr_link_page_requests: Mutex<Vec<server_proto::ListOrrTopologyLinksRequest>>,
    pub(crate) orr_link_pages: Mutex<Vec<server_proto::ListOrrTopologyLinksResponse>>,
    pub(crate) last_list_orr_status: Mutex<Option<server_proto::ListOrrStatusRequest>>,
    pub(crate) next_hop_requests: Mutex<Vec<server_proto::ListNextHopsRequest>>,
    pub(crate) next_hop_pages: Mutex<Vec<server_proto::ListNextHopsResponse>>,
    // Policy / neighbor-set / chain captures used by the policy.rs +
    // neighbor_set.rs CLI tests.
    pub(crate) last_set_policy: Mutex<Option<server_proto::SetPolicyRequest>>,
    pub(crate) policy_definition: Mutex<server_proto::PolicyDefinition>,
    pub(crate) list_policies_response: Mutex<Option<server_proto::ListPoliciesResponse>>,
    pub(crate) last_delete_policy: Mutex<Option<server_proto::DeletePolicyRequest>>,
    pub(crate) last_explain_import: Mutex<Option<server_proto::ExplainImportPolicyRequest>>,
    // LAN-320: when set, `explain_import_policy` answers with one
    // synthetic match carrying this outcome (empty decision fields)
    // instead of the canned permit/deny fixtures — drives the
    // not_seen / cache_disabled / no_session CLI pins.
    pub(crate) explain_import_synthetic_outcome: Mutex<Option<server_proto::ImportExplainOutcome>>,
    pub(crate) explain_import_response: Mutex<Option<server_proto::ExplainImportPolicyResponse>>,
    pub(crate) last_test_policy: Mutex<Option<server_proto::TestPolicyRequest>>,
    pub(crate) test_policy_response: Mutex<Option<server_proto::TestPolicyResponse>>,
    pub(crate) last_compare_policy: Mutex<Option<server_proto::ComparePolicyRequest>>,
    pub(crate) compare_policy_response: Mutex<Option<server_proto::ComparePolicyResponse>>,
    pub(crate) last_get_policy_stats: Mutex<Option<server_proto::GetPolicyStatsRequest>>,
    pub(crate) get_policy_stats_response: Mutex<Option<server_proto::GetPolicyStatsResponse>>,
    pub(crate) last_set_neighbor_set: Mutex<Option<server_proto::SetNeighborSetRequest>>,
    pub(crate) neighbor_set_definition: Mutex<Option<server_proto::NeighborSetDefinition>>,
    pub(crate) list_neighbor_sets_response: Mutex<Option<server_proto::ListNeighborSetsResponse>>,
    pub(crate) last_delete_neighbor_set: Mutex<Option<server_proto::DeleteNeighborSetRequest>>,
    pub(crate) last_add_dynamic_neighbor: Mutex<Option<server_proto::AddDynamicNeighborRequest>>,
    pub(crate) last_delete_dynamic_neighbor:
        Mutex<Option<server_proto::DeleteDynamicNeighborRequest>>,
    pub(crate) last_set_fib_table: Mutex<Option<server_proto::SetFibTableRequest>>,
    pub(crate) last_delete_fib_table: Mutex<Option<server_proto::DeleteFibTableRequest>>,
    pub(crate) fib_table_response: Mutex<Option<server_proto::ListFibTablesResponse>>,
    pub(crate) last_set_global_import_chain:
        Mutex<Option<server_proto::SetGlobalImportChainRequest>>,
    pub(crate) last_set_global_export_chain:
        Mutex<Option<server_proto::SetGlobalExportChainRequest>>,
    pub(crate) last_get_neighbor_policy_chains:
        Mutex<Option<server_proto::GetNeighborPolicyChainsRequest>>,
    pub(crate) global_policy_chains_response: Mutex<Option<server_proto::GlobalPolicyChains>>,
    pub(crate) neighbor_policy_chains_response: Mutex<Option<server_proto::NeighborPolicyChains>>,
    pub(crate) last_set_neighbor_import_chain:
        Mutex<Option<server_proto::SetNeighborImportChainRequest>>,
    pub(crate) last_set_neighbor_export_chain:
        Mutex<Option<server_proto::SetNeighborExportChainRequest>>,
    pub(crate) last_clear_global_import_chain:
        Mutex<Option<server_proto::ClearGlobalImportChainRequest>>,
    pub(crate) last_clear_global_export_chain:
        Mutex<Option<server_proto::ClearGlobalExportChainRequest>>,
    pub(crate) last_clear_neighbor_import_chain:
        Mutex<Option<server_proto::ClearNeighborImportChainRequest>>,
    pub(crate) last_clear_neighbor_export_chain:
        Mutex<Option<server_proto::ClearNeighborExportChainRequest>>,
    // Peer-group captures used by the peer_group.rs CLI tests.
    pub(crate) last_set_peer_group: Mutex<Option<server_proto::SetPeerGroupRequest>>,
    pub(crate) last_delete_peer_group: Mutex<Option<server_proto::DeletePeerGroupRequest>>,
    pub(crate) get_peer_group_response: Mutex<Option<server_proto::GetPeerGroupResponse>>,
    pub(crate) last_set_neighbor_peer_group:
        Mutex<Option<server_proto::SetNeighborPeerGroupRequest>>,
    pub(crate) last_clear_neighbor_peer_group:
        Mutex<Option<server_proto::ClearNeighborPeerGroupRequest>>,
}

fn consume_failure(counter: &AtomicUsize) -> bool {
    counter
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
            remaining.checked_sub(1)
        })
        .is_ok()
}

/// Rows per page of a canned family table: small, so a fixture of a few rows
/// spans several pages whatever page size the CLI asks for.
pub(crate) const FAMILY_TABLE_PAGE_ROWS: usize = 2;

/// One page of a canned family table and its continuation token, which names
/// the offset of the next row.
fn family_table_page<T: Clone>(
    state: &MockState,
    rows: &[T],
    page_size: u32,
    page_token: &str,
) -> Result<(Vec<T>, String), Status> {
    let start = if page_token.is_empty() {
        0
    } else if state.family_table_changes_mid_walk.load(Ordering::SeqCst) {
        return Err(Status::aborted(
            "route table changed during pagination; restart with an empty page_token",
        ));
    } else {
        page_token
            .strip_prefix("after-")
            .and_then(|offset| offset.parse::<usize>().ok())
            .filter(|offset| *offset < rows.len())
            .ok_or_else(|| Status::invalid_argument("invalid family page_token"))?
    };
    let size = match page_size {
        0 => FAMILY_TABLE_PAGE_ROWS,
        size => (size as usize).min(FAMILY_TABLE_PAGE_ROWS),
    };
    let end = rows.len().min(start + size);
    let next = if end < rows.len() {
        format!("after-{end}")
    } else {
        String::new()
    };
    Ok((rows[start..end].to_vec(), next))
}

fn canonical_ip_or_original(address: &str) -> String {
    address
        .parse::<std::net::IpAddr>()
        .map_or_else(|_| address.to_string(), |address| address.to_string())
}

/// The daemon's echo of a neighbor selector: a bare canonical address plus
/// the interface of a scoped `fe80::1%eth0` selector.
fn daemon_peer(selector: &str) -> (String, String) {
    match selector.split_once('%') {
        Some((address, interface)) => (canonical_ip_or_original(address), interface.to_string()),
        None => (canonical_ip_or_original(selector), String::new()),
    }
}

pub(crate) struct MockServerHandle {
    pub(crate) addr: String,
    pub(crate) state: Arc<MockState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    uds_path: Option<PathBuf>,
}

impl Drop for MockServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(path) = self.uds_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[derive(Clone)]
struct AuthInterceptor {
    expected: Option<MetadataValue<tonic::metadata::Ascii>>,
}

impl Interceptor for AuthInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let Some(expected) = self.expected.as_ref() else {
            return Ok(request);
        };
        let actual = request
            .metadata()
            .get("authorization")
            .ok_or_else(|| Status::unauthenticated("missing authorization metadata"))?;
        if actual == expected {
            Ok(request)
        } else {
            Err(Status::unauthenticated("invalid bearer token"))
        }
    }
}

impl MockState {
    fn apply_receipt_status(&self) -> i32 {
        match self.config_apply_status.load(Ordering::SeqCst) {
            0 => server_proto::ConfigTransactionPlanStatus::Committable as i32,
            status => status as i32,
        }
    }
}

pub(crate) async fn spawn_mock_server(auth_token: Option<&str>) -> MockServerHandle {
    let state = Arc::new(MockState::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // As the daemon does. Without it a reply after a PONG waits for a delayed
    // ACK in real time, and a paused clock jumps ahead meanwhile.
    let incoming = TcpIncoming::from(listener).with_nodelay(Some(true));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let interceptor = AuthInterceptor {
        expected: auth_token
            .map(|token| MetadataValue::try_from(format!("Bearer {token}")).unwrap()),
    };

    let global = MockGlobalService {
        state: Arc::clone(&state),
    };
    let config = MockConfigService {
        state: Arc::clone(&state),
    };
    let control = MockControlService {
        state: Arc::clone(&state),
    };
    let bfd = MockBfdService {
        state: Arc::clone(&state),
    };
    let bmp = MockBmpService {
        state: Arc::clone(&state),
    };
    let neighbor = MockNeighborService {
        state: Arc::clone(&state),
    };
    let rib = MockRibService {
        state: Arc::clone(&state),
    };
    let injection = MockInjectionService {
        state: Arc::clone(&state),
    };
    let evpn = MockEvpnService {
        state: Arc::clone(&state),
    };
    let vrf = MockVrfService {
        state: Arc::clone(&state),
    };
    let event = MockEventService {
        state: Arc::clone(&state),
    };
    let policy = MockPolicyService {
        state: Arc::clone(&state),
    };
    let peer_group = MockPeerGroupService {
        state: Arc::clone(&state),
    };

    tokio::spawn(async move {
        Server::builder()
            .add_service(GlobalServiceServer::with_interceptor(
                global,
                interceptor.clone(),
            ))
            .add_service(ConfigServiceServer::with_interceptor(
                config,
                interceptor.clone(),
            ))
            .add_service(ControlServiceServer::with_interceptor(
                control,
                interceptor.clone(),
            ))
            .add_service(BfdServiceServer::with_interceptor(bfd, interceptor.clone()))
            .add_service(BmpServiceServer::with_interceptor(bmp, interceptor.clone()))
            .add_service(NeighborServiceServer::with_interceptor(
                neighbor,
                interceptor.clone(),
            ))
            .add_service(RibServiceServer::with_interceptor(rib, interceptor.clone()))
            .add_service(InjectionServiceServer::with_interceptor(
                injection,
                interceptor.clone(),
            ))
            .add_service(EvpnServiceServer::with_interceptor(
                evpn,
                interceptor.clone(),
            ))
            .add_service(VrfServiceServer::with_interceptor(vrf, interceptor.clone()))
            .add_service(EventServiceServer::with_interceptor(
                event,
                interceptor.clone(),
            ))
            .add_service(PolicyServiceServer::with_interceptor(
                policy,
                interceptor.clone(),
            ))
            .add_service(PeerGroupServiceServer::with_interceptor(
                peer_group,
                interceptor.clone(),
            ))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    MockServerHandle {
        addr: addr.to_string(),
        state,
        shutdown_tx: Some(shutdown_tx),
        uds_path: None,
    }
}

pub(crate) async fn spawn_mock_uds_server(
    path: &Path,
    auth_token: Option<&str>,
) -> MockServerHandle {
    let state = Arc::new(MockState::default());
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let interceptor = AuthInterceptor {
        expected: auth_token
            .map(|token| MetadataValue::try_from(format!("Bearer {token}")).unwrap()),
    };

    let global = MockGlobalService {
        state: Arc::clone(&state),
    };
    let config = MockConfigService {
        state: Arc::clone(&state),
    };
    let control = MockControlService {
        state: Arc::clone(&state),
    };
    let bfd = MockBfdService {
        state: Arc::clone(&state),
    };
    let bmp = MockBmpService {
        state: Arc::clone(&state),
    };
    let neighbor = MockNeighborService {
        state: Arc::clone(&state),
    };
    let rib = MockRibService {
        state: Arc::clone(&state),
    };
    let injection = MockInjectionService {
        state: Arc::clone(&state),
    };
    let evpn = MockEvpnService {
        state: Arc::clone(&state),
    };
    let vrf = MockVrfService {
        state: Arc::clone(&state),
    };
    let event = MockEventService {
        state: Arc::clone(&state),
    };
    let policy = MockPolicyService {
        state: Arc::clone(&state),
    };
    let peer_group = MockPeerGroupService {
        state: Arc::clone(&state),
    };

    tokio::spawn(async move {
        Server::builder()
            .add_service(GlobalServiceServer::with_interceptor(
                global,
                interceptor.clone(),
            ))
            .add_service(ConfigServiceServer::with_interceptor(
                config,
                interceptor.clone(),
            ))
            .add_service(ControlServiceServer::with_interceptor(
                control,
                interceptor.clone(),
            ))
            .add_service(BfdServiceServer::with_interceptor(bfd, interceptor.clone()))
            .add_service(BmpServiceServer::with_interceptor(bmp, interceptor.clone()))
            .add_service(NeighborServiceServer::with_interceptor(
                neighbor,
                interceptor.clone(),
            ))
            .add_service(RibServiceServer::with_interceptor(rib, interceptor.clone()))
            .add_service(InjectionServiceServer::with_interceptor(
                injection,
                interceptor.clone(),
            ))
            .add_service(EvpnServiceServer::with_interceptor(
                evpn,
                interceptor.clone(),
            ))
            .add_service(VrfServiceServer::with_interceptor(vrf, interceptor.clone()))
            .add_service(EventServiceServer::with_interceptor(
                event,
                interceptor.clone(),
            ))
            .add_service(PolicyServiceServer::with_interceptor(
                policy,
                interceptor.clone(),
            ))
            .add_service(PeerGroupServiceServer::with_interceptor(
                peer_group,
                interceptor.clone(),
            ))
            .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    MockServerHandle {
        addr: format!("unix://{}", path.display()),
        state,
        shutdown_tx: Some(shutdown_tx),
        uds_path: Some(path.to_path_buf()),
    }
}

struct MockGlobalService {
    state: Arc<MockState>,
}

struct MockConfigService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::config_service_server::ConfigService for MockConfigService {
    async fn stream_plan_config_transaction(
        &self,
        request: Request<tonic::Streaming<server_proto::StreamPlanConfigTransactionRequest>>,
    ) -> Result<Response<server_proto::StreamPlanConfigTransactionResponse>, Status> {
        if let Some((code, message, details)) =
            self.state.config_stream_plan_error.lock().await.clone()
        {
            return Err(Status::with_details(code, message, details.into()));
        }
        if !self.state.config_streaming_enabled.load(Ordering::SeqCst) {
            return Err(Status::new(Code::Unimplemented, ""));
        }
        self.state
            .config_stream_plan_calls
            .fetch_add(1, Ordering::SeqCst);
        let mut stream = request.into_inner();
        let mut candidate = Vec::new();
        while let Some(frame) = stream.message().await? {
            if matches!(
                frame.frame.as_ref(),
                Some(server_proto::stream_plan_config_transaction_request::Frame::Metadata(_))
            ) && self
                .state
                .config_stream_plan_pause_after_metadata
                .load(Ordering::SeqCst)
            {
                self.state.config_stream_plan_metadata_seen.notify_one();
                self.state.config_stream_plan_resume.notified().await;
            }
            if let Some(
                server_proto::stream_plan_config_transaction_request::Frame::CandidateChunk(chunk),
            ) = frame.frame
            {
                candidate.extend_from_slice(&chunk);
            }
        }
        *self.state.last_stream_plan_candidate.lock().await = Some(candidate);
        let configured_status = self.state.config_stream_plan_status.load(Ordering::SeqCst);
        let status = if configured_status == 0 {
            server_proto::ConfigTransactionPlanStatus::Committable as i32
        } else {
            configured_status as i32
        };
        let plan = self
            .state
            .config_plan_response
            .lock()
            .await
            .clone()
            .unwrap_or(server_proto::ConfigTransactionPlanResponse {
                status,
                runtime_snapshot_token: "kv1:planned:1".to_string(),
                diff: None,
                supported_sections: vec!["[[fib_tables]]".to_string()],
                unsupported_sections: Vec::new(),
                restart_required_sections: Vec::new(),
                human_text: "Config transaction is committable by v1.\n".to_string(),
                update_group_impact: None,
            });
        let plan_token = (plan.status
            == server_proto::ConfigTransactionPlanStatus::Committable as i32)
            .then(|| "stream-plan-token".to_string());
        Ok(Response::new(
            server_proto::StreamPlanConfigTransactionResponse {
                plan: Some(plan),
                plan_token,
            },
        ))
    }

    async fn stream_apply_config_transaction(
        &self,
        request: Request<tonic::Streaming<server_proto::StreamApplyConfigTransactionRequest>>,
    ) -> Result<Response<server_proto::ConfigTransactionApplyResponse>, Status> {
        if let Some((code, message, details)) =
            self.state.config_stream_apply_error.lock().await.clone()
        {
            return Err(Status::with_details(code, message, details.into()));
        }
        if !self.state.config_streaming_enabled.load(Ordering::SeqCst) {
            return Err(Status::new(Code::Unimplemented, ""));
        }
        self.state
            .config_stream_apply_calls
            .fetch_add(1, Ordering::SeqCst);
        let mut stream = request.into_inner();
        let mut candidate = Vec::new();
        while let Some(frame) = stream.message().await? {
            match frame.frame {
                Some(server_proto::stream_apply_config_transaction_request::Frame::Metadata(
                    metadata,
                )) => {
                    *self.state.last_stream_apply_metadata.lock().await = Some(metadata);
                    if self
                        .state
                        .config_stream_apply_pause_after_metadata
                        .load(Ordering::SeqCst)
                    {
                        self.state.config_stream_apply_metadata_seen.notify_one();
                        self.state.config_stream_apply_resume.notified().await;
                    }
                }
                Some(
                    server_proto::stream_apply_config_transaction_request::Frame::CandidateChunk(
                        chunk,
                    ),
                ) => candidate.extend_from_slice(&chunk),
                _ => {}
            }
        }
        *self.state.last_stream_apply_candidate.lock().await = Some(candidate);
        if let Some(response) = self.state.config_apply_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(
            server_proto::ConfigTransactionApplyResponse {
                status: self.state.apply_receipt_status(),
                runtime_snapshot_token: "kv1:committed:2".to_string(),
                committed_sections: vec!["[[fib_tables]]".to_string()],
                human_text: "Committed [[fib_tables]] transaction.\n".to_string(),
                confirmation: None,
                update_group_impact: None,
            },
        ))
    }

    async fn diff_runtime_config(
        &self,
        request: Request<server_proto::DiffRuntimeConfigRequest>,
    ) -> Result<Response<server_proto::DiffRuntimeConfigResponse>, Status> {
        self.state.config_diff_calls.fetch_add(1, Ordering::SeqCst);
        *self.state.last_config_diff.lock().await = Some(request.into_inner().candidate_toml);
        if let Some((code, message)) = self.state.config_diff_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        if let Some(response) = self.state.config_diff_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        if self.state.config_diff_no_changes.load(Ordering::SeqCst) {
            return Ok(Response::new(server_proto::DiffRuntimeConfigResponse {
                has_actionable_changes: false,
                has_reload_applied_changes: false,
                has_restart_required_changes: false,
                has_informational_changes: false,
                has_any_changes: false,
                human_text: "No changes.\n".to_string(),
                diff_json: "{\"has_any_changes\":false}".to_string(),
            }));
        }
        Ok(Response::new(server_proto::DiffRuntimeConfigResponse {
            has_actionable_changes: true,
            has_reload_applied_changes: false,
            has_restart_required_changes: true,
            has_informational_changes: false,
            has_any_changes: true,
            human_text: "Restart-required changes:\n".to_string(),
            diff_json: "{\"has_any_changes\":true}".to_string(),
        }))
    }

    async fn plan_config_transaction(
        &self,
        request: Request<server_proto::PlanConfigTransactionRequest>,
    ) -> Result<Response<server_proto::ConfigTransactionPlanResponse>, Status> {
        self.state.config_plan_calls.fetch_add(1, Ordering::SeqCst);
        *self.state.last_config_plan.lock().await = Some(request.into_inner());
        if let Some(response) = self.state.config_plan_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        if self.state.config_plan_noop.load(Ordering::SeqCst) {
            return Ok(Response::new(server_proto::ConfigTransactionPlanResponse {
                status: server_proto::ConfigTransactionPlanStatus::Noop as i32,
                runtime_snapshot_token: "kv1:planned:1".to_string(),
                diff: None,
                supported_sections: Vec::new(),
                unsupported_sections: Vec::new(),
                restart_required_sections: Vec::new(),
                human_text: "Config transaction is a noop.\n".to_string(),
                update_group_impact: None,
            }));
        }
        Ok(Response::new(server_proto::ConfigTransactionPlanResponse {
            status: server_proto::ConfigTransactionPlanStatus::Committable as i32,
            runtime_snapshot_token: "kv1:planned:1".to_string(),
            diff: Some(server_proto::DiffRuntimeConfigResponse {
                has_actionable_changes: true,
                has_reload_applied_changes: true,
                has_restart_required_changes: false,
                has_informational_changes: false,
                has_any_changes: true,
                human_text: "Reload-applied changes:\n".to_string(),
                diff_json: "{\"has_any_changes\":true}".to_string(),
            }),
            supported_sections: vec!["[[fib_tables]]".to_string()],
            unsupported_sections: Vec::new(),
            restart_required_sections: Vec::new(),
            human_text: "Config transaction is committable by v1.\n".to_string(),
            update_group_impact: None,
        }))
    }

    async fn apply_config_transaction(
        &self,
        request: Request<server_proto::ApplyConfigTransactionRequest>,
    ) -> Result<Response<server_proto::ConfigTransactionApplyResponse>, Status> {
        self.state.config_apply_calls.fetch_add(1, Ordering::SeqCst);
        *self.state.last_config_apply.lock().await = Some(request.into_inner());
        if let Some(response) = self.state.config_apply_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(
            server_proto::ConfigTransactionApplyResponse {
                status: self.state.apply_receipt_status(),
                runtime_snapshot_token: "kv1:committed:2".to_string(),
                committed_sections: vec!["[[fib_tables]]".to_string()],
                human_text: "Committed [[fib_tables]] transaction.\n".to_string(),
                confirmation: None,
                update_group_impact: None,
            },
        ))
    }

    async fn confirm_config_transaction(
        &self,
        request: Request<server_proto::ConfirmConfigTransactionRequest>,
    ) -> Result<Response<server_proto::ConfirmConfigTransactionResponse>, Status> {
        self.state
            .config_confirm_calls
            .fetch_add(1, Ordering::SeqCst);
        let request = request.into_inner();
        *self.state.last_config_confirm.lock().await = Some(request.clone());
        if let Some((code, message)) = self.state.config_confirm_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        Ok(Response::new(
            server_proto::ConfirmConfigTransactionResponse {
                confirmation: Some(server_proto::ConfigTransactionConfirmation {
                    status: server_proto::ConfigTransactionConfirmationStatus::Confirmed as i32,
                    confirm_id: request.confirm_id,
                    timeout_seconds: 120,
                    deadline_unix_seconds: 0,
                    committed_sections: vec!["[[fib_tables]]".to_string()],
                    runtime_snapshot_token: "kv1:committed:2".to_string(),
                    human_text: "Confirmed config transaction committed permanently.".to_string(),
                }),
                human_text: "Confirmed config transaction committed permanently.\n".to_string(),
            },
        ))
    }

    async fn abort_config_transaction(
        &self,
        request: Request<server_proto::AbortConfigTransactionRequest>,
    ) -> Result<Response<server_proto::AbortConfigTransactionResponse>, Status> {
        self.state.config_abort_calls.fetch_add(1, Ordering::SeqCst);
        let request = request.into_inner();
        *self.state.last_config_abort.lock().await = Some(request.clone());
        if let Some((code, message)) = self.state.config_abort_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        if let Some(response) = self.state.config_abort_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(
            server_proto::AbortConfigTransactionResponse {
                confirmation: Some(server_proto::ConfigTransactionConfirmation {
                    status: server_proto::ConfigTransactionConfirmationStatus::Aborted as i32,
                    confirm_id: request.confirm_id,
                    timeout_seconds: 120,
                    deadline_unix_seconds: 0,
                    committed_sections: vec!["[[fib_tables]]".to_string()],
                    runtime_snapshot_token: "kv1:rollback:3".to_string(),
                    human_text: "Aborted confirmed config transaction.".to_string(),
                }),
                runtime_snapshot_token: "kv1:rollback:3".to_string(),
                human_text: "Aborted confirmed config transaction.\n".to_string(),
            },
        ))
    }

    async fn get_config_transaction_status(
        &self,
        _request: Request<server_proto::GetConfigTransactionStatusRequest>,
    ) -> Result<Response<server_proto::ConfigTransactionStatusResponse>, Status> {
        self.state
            .config_status_calls
            .fetch_add(1, Ordering::SeqCst);
        if self.state.config_snapshot_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some((code, message)) = self.state.config_status_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        if let Some(response) = self.state.config_status_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        if let Some(confirmation) = self.state.config_status_confirmation.lock().await.clone() {
            return Ok(Response::new(
                server_proto::ConfigTransactionStatusResponse {
                    human_text: format!("{}\n", confirmation.human_text),
                    confirmation: Some(confirmation),
                },
            ));
        }
        Ok(Response::new(
            server_proto::ConfigTransactionStatusResponse {
                confirmation: Some(server_proto::ConfigTransactionConfirmation {
                    status: server_proto::ConfigTransactionConfirmationStatus::None as i32,
                    confirm_id: String::new(),
                    timeout_seconds: 0,
                    deadline_unix_seconds: 0,
                    committed_sections: Vec::new(),
                    runtime_snapshot_token: String::new(),
                    human_text: "No confirmed config transaction is pending.".to_string(),
                }),
                human_text: "No confirmed config transaction is pending.\n".to_string(),
            },
        ))
    }

    async fn get_last_sighup_reload(
        &self,
        _request: Request<server_proto::GetLastSighupReloadRequest>,
    ) -> Result<Response<server_proto::GetLastSighupReloadResponse>, Status> {
        if self.state.last_sighup_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(Response::new(server_proto::GetLastSighupReloadResponse {
            record: self.state.last_sighup_record.lock().await.clone(),
            convergence: self.state.last_sighup_convergence.lock().await.clone(),
        }))
    }

    async fn preview_config_rollback(
        &self,
        request: Request<server_proto::PreviewConfigRollbackRequest>,
    ) -> Result<Response<server_proto::ConfigTransactionPlanResponse>, Status> {
        *self.state.last_config_rollback_preview.lock().await = Some(request.into_inner());
        if let Some((code, message)) = self
            .state
            .config_rollback_preview_error
            .lock()
            .await
            .clone()
        {
            return Err(Status::new(code, message));
        }
        Ok(Response::new(
            self.state
                .config_rollback_preview_response
                .lock()
                .await
                .clone(),
        ))
    }

    async fn list_config_history(
        &self,
        _request: Request<server_proto::ListConfigHistoryRequest>,
    ) -> Result<Response<server_proto::ListConfigHistoryResponse>, Status> {
        self.state
            .config_history_calls
            .fetch_add(1, Ordering::SeqCst);
        if self.state.config_snapshot_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(Response::new(server_proto::ListConfigHistoryResponse {
            entries: vec![
                server_proto::ConfigHistoryEntry {
                    index: 0,
                    timestamp_unix_seconds: 1_787_000_000,
                    sha256: "aa".repeat(32),
                    summary: "asn 65001, router-id 10.0.0.1, 2 neighbor(s)".to_string(),
                    source_sha256: String::new(),
                    normalized_toml_bytes: 0,
                    metadata_only_reason: String::new(),
                    provenance_status: server_proto::ConfigHistoryProvenanceStatus::Recorded.into(),
                    principal: Some("ops@example".to_string()),
                },
                server_proto::ConfigHistoryEntry {
                    index: 1,
                    timestamp_unix_seconds: 1_786_000_000,
                    sha256: "bb".repeat(32),
                    summary: "asn 65001, router-id 10.0.0.1, 1 neighbor(s)".to_string(),
                    source_sha256: String::new(),
                    normalized_toml_bytes: 0,
                    metadata_only_reason: String::new(),
                    provenance_status: server_proto::ConfigHistoryProvenanceStatus::Recorded.into(),
                    // A row recorded before principals were stored has no field.
                    principal: None,
                },
            ],
            human_text: "2 applied config(s) retained.\n".to_string(),
        }))
    }

    async fn rollback_config_transaction(
        &self,
        request: Request<server_proto::RollbackConfigTransactionRequest>,
    ) -> Result<Response<server_proto::ConfigTransactionApplyResponse>, Status> {
        self.state
            .config_rollback_calls
            .fetch_add(1, Ordering::SeqCst);
        *self.state.last_config_rollback.lock().await = Some(request.into_inner());
        if let Some((code, message)) = self.state.config_rollback_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        if let Some(response) = self.state.config_rollback_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(
            server_proto::ConfigTransactionApplyResponse {
                status: self.state.apply_receipt_status(),
                runtime_snapshot_token: "kv1:rolledback:3".to_string(),
                committed_sections: vec!["[[neighbors]] modify".to_string()],
                human_text: "Rolled back to applied config 1.\n".to_string(),
                confirmation: None,
                update_group_impact: None,
            },
        ))
    }

    async fn get_effective_config(
        &self,
        _request: Request<server_proto::GetEffectiveConfigRequest>,
    ) -> Result<Response<server_proto::GetEffectiveConfigResponse>, Status> {
        self.state
            .config_effective_calls
            .fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(
            self.state.effective_config_delay_ms.load(Ordering::SeqCst) as u64,
        ))
        .await;
        if let Some((code, message)) = self.state.config_effective_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let toml = self.state.config_effective_toml.lock().await.clone().unwrap_or_else(|| {
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\n\n[[neighbors]]\naddress = \"192.0.2.2\"\nhold_time = 90\nremote_asn = 65000\n".to_string()
        });
        Ok(Response::new(server_proto::GetEffectiveConfigResponse {
            toml,
        }))
    }
}

#[tonic::async_trait]
impl rustbgpd_api::proto::global_service_server::GlobalService for MockGlobalService {
    async fn get_global(
        &self,
        _request: Request<server_proto::GetGlobalRequest>,
    ) -> Result<Response<server_proto::GlobalState>, Status> {
        self.state.global_calls.fetch_add(1, Ordering::SeqCst);
        if self.state.global_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self
            .state
            .global_failures_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(Status::unavailable("transient global failure"));
        }
        Ok(Response::new(server_proto::GlobalState {
            asn: 65001,
            router_id: "10.0.0.1".to_string(),
            listen_port: 179,
            tcp_ao_support: server_proto::TcpAoSupport::Supported as i32,
            tcp_ao_detail: String::new(),
            policy_generation_loaded_timestamp_seconds: 1_700_000_000,
            bound_listeners: Vec::new(),
        }))
    }
}

struct MockBmpService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::bmp_service_server::BmpService for MockBmpService {
    async fn list_collectors(
        &self,
        _request: Request<server_proto::ListBmpCollectorsRequest>,
    ) -> Result<Response<server_proto::ListBmpCollectorsResponse>, Status> {
        self.state.bmp_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(server_proto::ListBmpCollectorsResponse {
            collectors: self.state.bmp_collectors.lock().await.clone(),
        }))
    }
}

struct MockControlService {
    state: Arc<MockState>,
}

struct MockBfdService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::bfd_service_server::BfdService for MockBfdService {
    async fn get_bfd_sessions(
        &self,
        request: Request<server_proto::GetBfdSessionsRequest>,
    ) -> Result<Response<server_proto::GetBfdSessionsResponse>, Status> {
        self.state.bfd_calls.fetch_add(1, Ordering::SeqCst);
        let request = request.into_inner();
        *self.state.last_bfd_request.lock().await = Some(request.clone());
        if let Some((code, message)) = self.state.bfd_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let mut sessions = self.state.bfd_sessions.lock().await.clone();
        if !request.peer_address.is_empty() {
            sessions.retain(|session| session.peer_address == request.peer_address);
        }
        Ok(Response::new(server_proto::GetBfdSessionsResponse {
            sessions,
        }))
    }
}

#[tonic::async_trait]
impl rustbgpd_api::proto::control_service_server::ControlService for MockControlService {
    async fn check_liveness(
        &self,
        _request: Request<server_proto::CheckLivenessRequest>,
    ) -> Result<Response<server_proto::CheckLivenessResponse>, Status> {
        self.state.liveness_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(server_proto::CheckLivenessResponse::default()))
    }

    async fn get_health(
        &self,
        _request: Request<server_proto::HealthRequest>,
    ) -> Result<Response<server_proto::HealthResponse>, Status> {
        self.state.health_calls.fetch_add(1, Ordering::SeqCst);
        if self.state.health_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if consume_failure(&self.state.health_failures_remaining) {
            return Err(Status::unavailable("transient health failure"));
        }
        if let Some(reason) = *self.state.health_gate_reason.lock().await {
            use prost::Message as _;
            let info = GateErrorInfo {
                reason: reason.to_string(),
                domain: "rustbgpd".to_string(),
            };
            let details = GateRpcStatus {
                details: vec![prost_types::Any {
                    type_url: "type.googleapis.com/google.rpc.ErrorInfo".to_string(),
                    value: info.encode_to_vec(),
                }],
            };
            return Err(Status::with_details(
                tonic::Code::Unavailable,
                "daemon is shutting down",
                details.encode_to_vec().into(),
            ));
        }
        Ok(Response::new(server_proto::HealthResponse {
            healthy: true,
            uptime_seconds: self.state.health_uptime_seconds.lock().await.unwrap_or(42),
            active_peers: 2,
            total_routes: 10,
            daemon_version: self
                .state
                .health_daemon_version
                .lock()
                .await
                .clone()
                .unwrap_or_else(|| "0.0.0-mock".to_string()),
            vrf_routes: Vec::new(),
            fib_tables_error: self.state.fib_tables_error.lock().await.clone(),
        }))
    }

    async fn get_metrics(
        &self,
        _request: Request<server_proto::MetricsRequest>,
    ) -> Result<Response<server_proto::MetricsResponse>, Status> {
        self.state.metrics_calls.fetch_add(1, Ordering::SeqCst);
        if self
            .state
            .metrics_failures_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            return Err(Status::unavailable("transient metrics failure"));
        }
        let prometheus_text = self
            .state
            .metrics_text
            .lock()
            .await
            .clone()
            .unwrap_or_else(|| {
                r#"# HELP test 1
evpn_local_originations_total{action="inject"} 1
evpn_duplicate_mac_moves_total{vni="100",mac="02:aa:bb:cc:dd:01"} 2
"#
                .to_string()
            });
        Ok(Response::new(server_proto::MetricsResponse {
            prometheus_text,
        }))
    }

    async fn shutdown(
        &self,
        _request: Request<server_proto::ShutdownRequest>,
    ) -> Result<Response<server_proto::ShutdownResponse>, Status> {
        Ok(Response::new(server_proto::ShutdownResponse {}))
    }

    async fn prepare_restart(
        &self,
        request: Request<server_proto::PrepareRestartRequest>,
    ) -> Result<Response<server_proto::PrepareRestartResponse>, Status> {
        if request.into_inner().cancel {
            return Ok(Response::new(
                server_proto::PrepareRestartResponse::default(),
            ));
        }
        if let Some(reply) = self.state.prepared_restart.lock().await.take() {
            return Ok(Response::new(reply));
        }
        Err(Status::failed_precondition(
            "the last start is not finished",
        ))
    }

    async fn trigger_mrt_dump(
        &self,
        _request: Request<server_proto::TriggerMrtDumpRequest>,
    ) -> Result<Response<server_proto::TriggerMrtDumpResponse>, Status> {
        Ok(Response::new(server_proto::TriggerMrtDumpResponse {
            file_path: "/tmp/test.mrt".to_string(),
        }))
    }
}

struct MockNeighborService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::neighbor_service_server::NeighborService for MockNeighborService {
    async fn add_neighbor(
        &self,
        request: Request<server_proto::AddNeighborRequest>,
    ) -> Result<Response<server_proto::AddNeighborResponse>, Status> {
        let request = request.into_inner();
        self.state.add_neighbor_calls.fetch_add(1, Ordering::SeqCst);
        *self.state.last_add_neighbor.lock().await = Some(request);
        if let Some((code, message)) = self.state.add_neighbor_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        Ok(Response::new(server_proto::AddNeighborResponse {}))
    }

    async fn delete_neighbor(
        &self,
        request: Request<server_proto::DeleteNeighborRequest>,
    ) -> Result<Response<server_proto::DeleteNeighborResponse>, Status> {
        *self.state.last_delete_neighbor.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::DeleteNeighborResponse {}))
    }

    async fn list_neighbors(
        &self,
        request: Request<server_proto::ListNeighborsRequest>,
    ) -> Result<Response<server_proto::ListNeighborsResponse>, Status> {
        self.state
            .list_neighbors_calls
            .fetch_add(1, Ordering::SeqCst);
        if self.state.neighbor_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if consume_failure(&self.state.list_neighbors_failures_remaining) {
            return Err(Status::unavailable("transient neighbor-list failure"));
        }
        let req = request.into_inner();
        if let Some(page) = self.state.list_neighbors_pages.lock().await.pop_front() {
            return Ok(Response::new(page));
        }
        let all = self.state.list_neighbors_response.lock().await.clone();
        let cap = *self.state.list_neighbors_page_size.lock().await;
        let (neighbors, next_page_token, total_count) =
            slice_mock_page(&all, req.page_size, &req.page_token, cap)?;
        Ok(Response::new(server_proto::ListNeighborsResponse {
            neighbors,
            next_page_token,
            total_count,
            rib_status: server_proto::NeighborRibStatus::Available.into(),
        }))
    }

    async fn get_neighbor_state(
        &self,
        request: Request<server_proto::GetNeighborStateRequest>,
    ) -> Result<Response<server_proto::NeighborState>, Status> {
        *self.state.last_get_neighbor_state.lock().await = Some(request.into_inner());
        if self.state.neighbor_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some((code, message)) = self.state.neighbor_state_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        if let Some(response) = self.state.neighbor_state_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        let mut response = server_proto::NeighborState {
            learned_peer_address: String::new(),
            discovery_state: 0,
            config: Some(server_proto::NeighborConfig {
                vrf: None,
                remote_asn_mode: 0,
                min_hold_time: None,
                address: "10.0.0.2".to_string(),
                interface: String::new(),
                local_address: None,
                local_asn: None,
                local_asn_mode: None,
                allow_own_as: None,
                as_override: None,
                remote_port: None,
                passive: None,
                connect_retry_time: None,
                remote_asn: 65002,
                description: "peer-2".to_string(),
                hold_time: 90,
                send_hold_time: Some(480),
                per_client_best: false,
                max_prefixes: None,
                families: vec!["ipv4_unicast".to_string()],
                required_families: Vec::new(),
                remove_private_as: String::new(),
                discard_path_attributes: Vec::new(),
                peer_group: String::new(),
                route_server_client: true,
                role: "route_server".to_string(),
                strict_role: true,
                add_path_receive: true,
                add_path_send: true,
                add_path_send_max: 4,
                paths_limit_receive_max: 0,
                max_prefix_restart_seconds: None,
            }),
            state: server_proto::SessionState::Established as i32,
            uptime_seconds: 30,
            reconnect_in_seconds: Some(0),
            prefixes_received: 1,
            rejected_routes_retained: None,
            prefixes_sent: Some(1),
            rib_status: self
                .state
                .neighbor_rib_status
                .lock()
                .await
                .unwrap_or(server_proto::NeighborRibStatus::Available)
                .into(),
            prefixes_sent_pending: Some(false),
            prefixes_sent_by_family: Vec::new(),
            rtc_memberships_received: None,
            outbound_resync_pending: Some(false),
            outbound_dirty_seconds: None,
            update_group_recovery_fallback: String::new(),
            updates_received: 0,
            updates_sent: 0,
            notifications_received: 0,
            notifications_sent: 0,
            flap_count: 0,
            last_error_unix_ms: 0,
            last_error: String::new(),
            authentication: server_proto::AuthenticationMode::TcpAo.into(),
            tcp_ao_health: server_proto::TcpAoHealth::Unavailable.into(),
            tcp_ao: None,
            is_dynamic: self.state.neighbor_is_dynamic.load(Ordering::SeqCst),
            accepted_dynamic_range: self
                .state
                .neighbor_accepted_dynamic_range
                .lock()
                .await
                .clone(),
            stale: false,
            local_role: "route_server".to_string(),
            remote_role: "route_server_client".to_string(),
            role_negotiated: true,
            otc_routes_blocked: 0,
            import_policy_routes_permitted: 0,
            import_policy_routes_denied: 0,
            export_policy_routes_permitted: 0,
            export_policy_routes_denied: 0,
            update_group: "group:0".to_string(),
            messages_received: 9,
            messages_sent: 8,
            route_reflector_client: false,
            paths_limits: Vec::new(),
            effective_distribution_mode: server_proto::EffectiveDistributionMode::AddPath.into(),
            selection_deferral: Vec::new(),
            tcp_ao_desired_generation: 1,
            tcp_ao_applied_generation: 1,
            tcp_ao_rotation_phase: "idle".to_string(),
            tcp_ao_rotation_error: String::new(),
            slow_peer: false,
            bmp_identity_excluded: false,
            admin_state: server_proto::NeighborAdminState::Enabled.into(),
            rfc8212_import_policy: crate::proto::Rfc8212PolicyStatus::NotRequired.into(),
            rfc8212_export_policy: crate::proto::Rfc8212PolicyStatus::NotRequired.into(),
            graceful_shutdown_advertise_intent: Some(true),
            max_prefix_action: "shutdown".to_string(),
            max_prefix_restart_remaining_millis: None,
            update_group_comparison: None,
            prefixes_received_ipv4: 0,
            prefixes_received_ipv6: 0,
            negotiation_available: Some(true),
            negotiated_session: Some(server_proto::NegotiatedSessionState {
                remote_asn: Some(65002),
                local_address: Some("127.0.0.1".to_string()),
                hold_time_seconds: Some(87),
                keepalive_interval_seconds: Some(29),
                remote_router_id: Some("192.0.2.7".to_string()),
                four_octet_as: Some(true),
                families: vec!["ipv4_unicast".to_string()],
                peer_route_refresh: Some(true),
                peer_enhanced_route_refresh: Some(true),
                peer_extended_message: Some(true),
                outbound_max_message_bytes: Some(65_535),
                notification_graceful_restart: Some(true),
                ipv6_unicast_withheld: None,
                graceful_restart: Some(server_proto::NegotiatedGracefulRestartState {
                    peer_families: vec!["ipv4_unicast".to_string()],
                    peer_restart_time_seconds: Some(777),
                    effective_retention_time_seconds: Some(300),
                }),
            }),
            outbound_prefix_limits: vec![
                server_proto::OutboundPrefixLimitState {
                    family: "ipv4_unicast".to_string(),
                    usage: 2,
                    limit: Some(4),
                    headroom: Some(2),
                    blocking: false,
                    reason: None,
                },
                server_proto::OutboundPrefixLimitState {
                    family: "ipv6_unicast".to_string(),
                    usage: 0,
                    limit: None,
                    headroom: None,
                    blocking: false,
                    reason: None,
                },
            ],
            inbound_prefix_limits: vec![],
            gr_retention: vec![],
            gr_retention_available: Some(true),
            retention_only: None,
            effective_posture: self.state.neighbor_effective_posture.lock().await.clone(),
        };
        response.update_group_comparison = self.state.neighbor_comparison.lock().await.clone();
        Ok(Response::new(response))
    }

    async fn enable_neighbor(
        &self,
        request: Request<server_proto::EnableNeighborRequest>,
    ) -> Result<Response<server_proto::EnableNeighborResponse>, Status> {
        *self.state.last_enable_neighbor.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::EnableNeighborResponse {}))
    }

    async fn disable_neighbor(
        &self,
        request: Request<server_proto::DisableNeighborRequest>,
    ) -> Result<Response<server_proto::DisableNeighborResponse>, Status> {
        *self.state.last_disable_neighbor.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::DisableNeighborResponse {}))
    }

    async fn reset_neighbor(
        &self,
        request: Request<server_proto::ResetNeighborRequest>,
    ) -> Result<Response<server_proto::ResetNeighborResponse>, Status> {
        *self.state.last_reset_neighbor.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::ResetNeighborResponse {}))
    }

    async fn soft_reset_in(
        &self,
        request: Request<server_proto::SoftResetInRequest>,
    ) -> Result<Response<server_proto::SoftResetInResponse>, Status> {
        *self.state.last_softreset.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::SoftResetInResponse {}))
    }

    async fn refresh_outbound(
        &self,
        request: Request<server_proto::RefreshOutboundRequest>,
    ) -> Result<Response<server_proto::RefreshOutboundResponse>, Status> {
        self.state
            .refresh_outbound_calls
            .fetch_add(1, Ordering::SeqCst);
        *self.state.last_refresh_outbound.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::RefreshOutboundResponse {
            scheduled: !self.state.refresh_outbound_declined.load(Ordering::SeqCst),
        }))
    }

    async fn replay_outbound(
        &self,
        request: Request<server_proto::ReplayOutboundRequest>,
    ) -> Result<Response<server_proto::ReplayOutboundResponse>, Status> {
        self.state
            .replay_outbound_calls
            .fetch_add(1, Ordering::SeqCst);
        *self.state.last_replay_outbound.lock().await = Some(request.into_inner());
        if let Some((code, message)) = self.state.replay_outbound_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        Ok(Response::new(server_proto::ReplayOutboundResponse {
            scheduled: !self.state.replay_outbound_declined.load(Ordering::SeqCst),
        }))
    }

    async fn list_dynamic_neighbors(
        &self,
        request: Request<server_proto::ListDynamicNeighborsRequest>,
    ) -> Result<Response<server_proto::ListDynamicNeighborsResponse>, Status> {
        self.state
            .list_dynamic_neighbors_calls
            .fetch_add(1, Ordering::SeqCst);
        if let Some((code, message)) = self.state.list_dynamic_neighbors_error.lock().await.clone()
        {
            return Err(Status::new(code, message));
        }
        let req = request.into_inner();
        let all = self
            .state
            .list_dynamic_neighbors_response
            .lock()
            .await
            .clone();
        let cap = *self.state.list_dynamic_neighbors_page_size.lock().await;
        let (ranges, next_page_token, total_count) =
            slice_mock_page(&all, req.page_size, &req.page_token, cap)?;
        Ok(Response::new(server_proto::ListDynamicNeighborsResponse {
            ranges,
            next_page_token,
            total_count,
        }))
    }

    async fn add_dynamic_neighbor(
        &self,
        request: Request<server_proto::AddDynamicNeighborRequest>,
    ) -> Result<Response<server_proto::AddDynamicNeighborResponse>, Status> {
        *self.state.last_add_dynamic_neighbor.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::AddDynamicNeighborResponse {}))
    }

    async fn delete_dynamic_neighbor(
        &self,
        request: Request<server_proto::DeleteDynamicNeighborRequest>,
    ) -> Result<Response<server_proto::DeleteDynamicNeighborResponse>, Status> {
        *self.state.last_delete_dynamic_neighbor.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::DeleteDynamicNeighborResponse {},
        ))
    }

    async fn set_graceful_shutdown(
        &self,
        _request: Request<server_proto::SetGracefulShutdownRequest>,
    ) -> Result<Response<server_proto::SetGracefulShutdownResponse>, Status> {
        Ok(Response::new(
            server_proto::SetGracefulShutdownResponse::default(),
        ))
    }
}

struct MockRibService {
    state: Arc<MockState>,
}

struct ActiveRibQuery<'a> {
    state: &'a MockState,
    completed: bool,
}

impl<'a> ActiveRibQuery<'a> {
    fn start(state: &'a MockState) -> Self {
        let active = state.rib_query_active.fetch_add(1, Ordering::SeqCst) + 1;
        state
            .rib_query_max_active
            .fetch_max(active, Ordering::SeqCst);
        state.rib_query_started.notify_waiters();
        Self {
            state,
            completed: false,
        }
    }

    fn complete(mut self) {
        self.completed = true;
    }
}

impl Drop for ActiveRibQuery<'_> {
    fn drop(&mut self) {
        self.state.rib_query_active.fetch_sub(1, Ordering::SeqCst);
        if !self.completed {
            self.state
                .rib_query_cancellations
                .fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn pause_rib_query_if_requested(state: &MockState) {
    if state.rib_query_pause.load(Ordering::SeqCst) {
        state.rib_query_resume.notified().await;
    }
}

struct MockInjectionService {
    state: Arc<MockState>,
}

impl MockInjectionService {
    /// The daemon's ADR-0141 owner check on a delete.
    async fn check_injected_owner(&self, owner: &str, override_owner: bool) -> Result<(), Status> {
        let holder = self.state.injected_entry_owner.lock().await.clone();
        if override_owner || holder == owner {
            Ok(())
        } else if holder.is_empty() {
            Err(Status::failed_precondition(format!(
                "key is held by no owner, not {owner:?}"
            )))
        } else {
            Err(Status::failed_precondition(format!(
                "key is held by owner {holder:?}"
            )))
        }
    }
}

#[tonic::async_trait]
impl rustbgpd_api::proto::injection_service_server::InjectionService for MockInjectionService {
    async fn add_path(
        &self,
        _request: Request<server_proto::AddPathRequest>,
    ) -> Result<Response<server_proto::AddPathResponse>, Status> {
        self.state.add_path_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(*self.state.add_path_response.lock().await))
    }

    async fn delete_path(
        &self,
        request: Request<server_proto::DeletePathRequest>,
    ) -> Result<Response<server_proto::DeletePathResponse>, Status> {
        self.state.delete_path_calls.fetch_add(1, Ordering::SeqCst);
        let request = request.into_inner();
        *self.state.last_delete_path.lock().await = Some(request.clone());
        let missing = *self.state.delete_path_missing.lock().await;
        // Like the daemon, check the owner only of a route that is present.
        if !missing {
            self.check_injected_owner(&request.owner, request.override_owner)
                .await?;
        }
        let no_outcome = *self.state.delete_path_no_outcome.lock().await;
        let outcome = match (missing, no_outcome) {
            (false, true) => server_proto::PathDeleteOutcome::Unspecified,
            (false, false) => server_proto::PathDeleteOutcome::Deleted,
            (true, false) if request.allow_missing => server_proto::PathDeleteOutcome::NotPresent,
            (true, _) => return Err(Status::not_found("route not found")),
        };
        Ok(Response::new(server_proto::DeletePathResponse {
            outcome: outcome as i32,
        }))
    }

    async fn add_flow_spec(
        &self,
        request: Request<server_proto::AddFlowSpecRequest>,
    ) -> Result<Response<server_proto::AddFlowSpecResponse>, Status> {
        *self.state.last_add_flowspec.lock().await = Some(request.into_inner());
        Ok(Response::new(
            *self.state.add_flowspec_response.lock().await,
        ))
    }

    async fn delete_flow_spec(
        &self,
        request: Request<server_proto::DeleteFlowSpecRequest>,
    ) -> Result<Response<server_proto::DeleteFlowSpecResponse>, Status> {
        *self.state.last_delete_flowspec.lock().await = Some(request.get_ref().clone());
        let matches = *self.state.delete_flowspec_matches.lock().await;
        // Like the daemon, check the owner only of a rule that is present.
        if matches {
            self.check_injected_owner(&request.get_ref().owner, request.get_ref().override_owner)
                .await?;
        }
        let no_outcome = *self.state.delete_flowspec_no_outcome.lock().await;
        let outcome = match (matches, no_outcome) {
            (true, true) => server_proto::FlowSpecDeleteOutcome::Unspecified,
            (true, false) => server_proto::FlowSpecDeleteOutcome::Deleted,
            (false, false) if request.get_ref().allow_missing => {
                server_proto::FlowSpecDeleteOutcome::NotPresent
            }
            (false, _) => return Err(Status::not_found("FlowSpec rule not found")),
        };
        Ok(Response::new(server_proto::DeleteFlowSpecResponse {
            outcome: outcome as i32,
        }))
    }

    async fn add_leased_path(
        &self,
        _request: Request<server_proto::AddLeasedPathRequest>,
    ) -> Result<Response<server_proto::AddLeasedPathResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn add_leased_flow_spec(
        &self,
        _request: Request<server_proto::AddLeasedFlowSpecRequest>,
    ) -> Result<Response<server_proto::AddLeasedFlowSpecResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn renew_lease(
        &self,
        _request: Request<server_proto::RenewLeaseRequest>,
    ) -> Result<Response<server_proto::RenewLeaseResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn issue_mutation_window(
        &self,
        _request: Request<server_proto::IssueMutationWindowRequest>,
    ) -> Result<Response<server_proto::IssueMutationWindowResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn add_guarded_flow_spec(
        &self,
        _request: Request<server_proto::AddGuardedFlowSpecRequest>,
    ) -> Result<Response<server_proto::AddGuardedFlowSpecResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn delete_guarded_flow_spec(
        &self,
        _request: Request<server_proto::DeleteGuardedFlowSpecRequest>,
    ) -> Result<Response<server_proto::DeleteGuardedFlowSpecResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn renew_guarded_lease(
        &self,
        _request: Request<server_proto::RenewGuardedLeaseRequest>,
    ) -> Result<Response<server_proto::RenewGuardedLeaseResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn list_path_export_dispositions(
        &self,
        _request: Request<server_proto::ListPathExportDispositionsRequest>,
    ) -> Result<Response<server_proto::ListPathExportDispositionsResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn batch_list_path_export_dispositions(
        &self,
        _request: Request<server_proto::BatchListPathExportDispositionsRequest>,
    ) -> Result<Response<server_proto::BatchListPathExportDispositionsResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn list_flow_spec_export_dispositions(
        &self,
        _request: Request<server_proto::ListFlowSpecExportDispositionsRequest>,
    ) -> Result<Response<server_proto::ListPathExportDispositionsResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn batch_list_flow_spec_export_dispositions(
        &self,
        request: Request<server_proto::BatchListFlowSpecExportDispositionsRequest>,
    ) -> Result<Response<server_proto::BatchListFlowSpecExportDispositionsResponse>, Status> {
        *self.state.last_batch_flow_spec_export.lock().await = Some(request.into_inner());
        match self
            .state
            .batch_flow_spec_export_response
            .lock()
            .await
            .clone()
        {
            Some(response) => Ok(Response::new(response)),
            None => Err(Status::unimplemented("not mocked")),
        }
    }

    async fn list_leased_keys(
        &self,
        _request: Request<server_proto::ListLeasedKeysRequest>,
    ) -> Result<Response<server_proto::ListLeasedKeysResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn mark_replay_complete(
        &self,
        _request: Request<server_proto::MarkReplayCompleteRequest>,
    ) -> Result<Response<server_proto::MarkReplayCompleteResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn list_injection_leases(
        &self,
        _request: Request<server_proto::ListInjectionLeasesRequest>,
    ) -> Result<Response<server_proto::ListInjectionLeasesResponse>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn add_evpn_route(
        &self,
        _request: Request<server_proto::AddEvpnRouteRequest>,
    ) -> Result<Response<server_proto::AddEvpnRouteResponse>, Status> {
        Ok(Response::new(server_proto::AddEvpnRouteResponse::default()))
    }

    async fn delete_evpn_route(
        &self,
        _request: Request<server_proto::DeleteEvpnRouteRequest>,
    ) -> Result<Response<server_proto::DeleteEvpnRouteResponse>, Status> {
        Ok(Response::new(
            server_proto::DeleteEvpnRouteResponse::default(),
        ))
    }
}

struct MockWatchEventsStream {
    state: Arc<MockState>,
    events: std::collections::VecDeque<Result<server_proto::BgpEvent, Status>>,
    clean_end: bool,
}

impl Stream for MockWatchEventsStream {
    type Item = Result<server_proto::BgpEvent, Status>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.events.pop_front() {
            Some(event) => Poll::Ready(Some(event)),
            None if self.clean_end => Poll::Ready(None),
            None => Poll::Pending,
        }
    }
}

impl Drop for MockWatchEventsStream {
    fn drop(&mut self) {
        self.state
            .watch_events_active
            .fetch_sub(1, Ordering::SeqCst);
        self.state
            .watch_events_terminations
            .fetch_add(1, Ordering::SeqCst);
    }
}

impl MockRibService {
    /// Record the request and serve the next canned route page (an
    /// empty final page when none are queued).
    async fn next_route_page(
        &self,
        request: server_proto::ListRoutesRequest,
    ) -> Result<server_proto::ListRoutesResponse, Status> {
        let continuation = !request.page_token.is_empty();
        let fenced = !request.live_paging;
        self.state.list_route_requests.lock().await.push(request);
        if continuation && fenced && self.state.list_route_table_changed.load(Ordering::SeqCst) {
            return Err(Status::aborted(
                "route table changed during pagination; restart with an empty page_token",
            ));
        }
        if continuation
            && let Some((code, message)) = self
                .state
                .list_route_continuation_error
                .lock()
                .await
                .clone()
        {
            return Err(Status::new(code, message));
        }
        if continuation
            && self
                .state
                .list_route_continuation_stall
                .load(Ordering::SeqCst)
        {
            std::future::pending::<()>().await;
        }
        let mut pages = self.state.list_route_pages.lock().await;
        Ok(if pages.is_empty() {
            server_proto::ListRoutesResponse {
                selection_release: None,
                routes: vec![],
                next_page_token: String::new(),
                total_count: 0,
                page_version: None,
            }
        } else {
            pages.remove(0)
        })
    }
}

struct MockVrfService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::vrf_service_server::VrfService for MockVrfService {
    async fn list_vrfs(
        &self,
        _request: Request<server_proto::ListVrfsRequest>,
    ) -> Result<Response<server_proto::ListVrfsResponse>, Status> {
        Ok(Response::new(
            self.state
                .list_vrfs_response
                .lock()
                .await
                .clone()
                .unwrap_or_default(),
        ))
    }
}

struct MockEvpnService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::evpn_service_server::EvpnService for MockEvpnService {
    async fn list_duplicate_mac_quarantines(
        &self,
        _request: Request<server_proto::ListDuplicateMacQuarantinesRequest>,
    ) -> Result<Response<server_proto::ListDuplicateMacQuarantinesResponse>, Status> {
        Ok(Response::new(
            server_proto::ListDuplicateMacQuarantinesResponse {
                quarantines: vec![server_proto::DuplicateMacQuarantine {
                    vni: 100,
                    mac: "aa:bb:cc:dd:ee:ff".into(),
                }],
                omitted: 0,
                complete: true,
            },
        ))
    }

    async fn get_evpn_runtime(
        &self,
        _request: Request<server_proto::GetEvpnRuntimeRequest>,
    ) -> Result<Response<server_proto::EvpnRuntimeState>, Status> {
        Ok(Response::new(server_proto::EvpnRuntimeState {
            generation: 1,
            lifecycle: server_proto::EvpnRuntimeLifecycle::Active as i32,
            mutation_state: server_proto::EvpnRuntimeMutationState::EvpnRuntimeMutationDisabled
                as i32,
            evpn_instances_count: 1,
            evpn_ip_vrfs_count: 0,
            ethernet_segments_count: 0,
            ethernet_segment_member_vnis_count: 0,
            message: "startup snapshot active; runtime EVPN mutation disabled".to_string(),
        }))
    }

    async fn list_evpn_instances(
        &self,
        _request: Request<server_proto::ListEvpnInstancesRequest>,
    ) -> Result<Response<server_proto::ListEvpnInstancesResponse>, Status> {
        if let Some(response) = self.state.list_evpn_instances_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::ListEvpnInstancesResponse {
            instances: vec![server_proto::EvpnInstanceState {
                vni: 100,
                rd: "65000:100".to_string(),
                route_targets: vec!["65000:100".to_string()],
                local_vtep_ip: "10.0.0.1".to_string(),
                bridge: "br100".to_string(),
                bridge_vlan: Some(10),
                remote_route_drop_counts: vec![],
                advertise_svi_mac: false,
                originated_local_macs_count: 2,
                service_interface: "vlan_based".to_string(),
                ethernet_tag: 0,
                readiness_state:
                    server_proto::EvpnInstanceReadinessState::EvpnInstanceReadinessReady as i32,
                not_ready_reason: String::new(),
                current_apply_failure_count: 0,
                latest_permanent_apply_error: String::new(),
            }],
            unscoped_apply_failure_count: 0,
            latest_unscoped_permanent_apply_error: String::new(),
        }))
    }

    async fn list_managed_netdevs(
        &self,
        _request: Request<server_proto::ListManagedNetdevsRequest>,
    ) -> Result<Response<server_proto::ListManagedNetdevsResponse>, Status> {
        if let Some(response) = self
            .state
            .list_managed_netdevs_response
            .lock()
            .await
            .clone()
        {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::ListManagedNetdevsResponse {
            netdevs: vec![server_proto::ManagedNetdevState {
                class: server_proto::ManagedNetdevClass::Bridge as i32,
                name: "br100".to_string(),
                desired: true,
                ownership_stamp: "rustbgpd:bridge:leaf-1:br100".to_string(),
                state: server_proto::ManagedNetdevLifecycleState::ManagedNetdevStateOwnedSafe
                    as i32,
                reason: String::new(),
                ifindex: Some(10),
                observed_vlan_filtering: Some(true),
                observed_stamps: vec!["rustbgpd:bridge:leaf-1:br100".to_string()],
                observed_vni: None,
                observed_vlan: None,
                observed_local: None,
                observed_dstport: None,
                observed_learning_disabled: None,
                observed_collect_metadata: None,
                observed_vnifilter: None,
                observed_bridge: None,
                observed_table_id: None,
                observed_up: None,
                observed_master: None,
                observed_router_mac: None,
            }],
        }))
    }

    async fn list_evpn_nexthops(
        &self,
        _request: Request<server_proto::ListEvpnNexthopsRequest>,
    ) -> Result<Response<server_proto::ListEvpnNexthopsResponse>, Status> {
        if let Some(response) = self.state.list_evpn_nexthops_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::ListEvpnNexthopsResponse {
            groups: vec![server_proto::EvpnFdbNexthopGroup {
                vni: 100,
                esi: "03:00:00:00:00:00:00:00:00:07".to_string(),
                ethernet_tag: "0".to_string(),
                group_id: 0x4000_0001,
                members: vec![
                    server_proto::EvpnFdbNexthopMember {
                        gateway: "10.0.0.2".to_string(),
                        nexthop_id: 0x3000_0001,
                    },
                    server_proto::EvpnFdbNexthopMember {
                        gateway: "10.0.0.3".to_string(),
                        nexthop_id: 0x3000_0002,
                    },
                ],
                ref_macs: vec!["02:aa:bb:cc:dd:01".to_string()],
            }],
            orphan_nexthops_count: 1,
            pending_delete_count: 0,
            l3_orphan_nexthops_count: 0,
            l3_pending_delete_count: 0,
            drift_recovery_disabled: false,
        }))
    }

    async fn list_ethernet_segments(
        &self,
        request: Request<server_proto::ListEthernetSegmentsRequest>,
    ) -> Result<Response<server_proto::ListEthernetSegmentsResponse>, Status> {
        if let Some(response) = self
            .state
            .list_ethernet_segments_response
            .lock()
            .await
            .clone()
        {
            return Ok(Response::new(response));
        }
        let filter = request.into_inner().esi;
        let esi = "03:00:00:00:00:00:00:00:00:07";
        let segments = if filter.is_empty() || filter == esi {
            vec![server_proto::EthernetSegmentState {
                esi: esi.to_string(),
                member_vnis: vec![100],
                redundancy_mode: "single-active".to_string(),
                df_algorithm: "highest-preference".to_string(),
                df_preference: 500,
                df_dont_preempt: true,
                originator_ip: "10.0.0.1".to_string(),
                drained: true,
                drain_reasons: vec!["operator".to_string()],
                members: vec![server_proto::EthernetSegmentMemberState {
                    vni: 100,
                    df_role: "nondf".to_string(),
                    bum_forwarding_action: "suppress".to_string(),
                    bridge: "br100".to_string(),
                    same_esi_bias_eligible: false,
                }],
                ac_gate_state: "blocked".to_string(),
                ac_gate_interface: "eth1".to_string(),
                fdb_nexthop_groups_count: 1,
                fdb_nexthop_ref_macs_count: 1,
                advertised_df_preference: 200,
                advertised_df_dont_preempt: false,
                df_recovery_pending: true,
                df_recovery_remaining_ms: 1500,
            }]
        } else {
            Vec::new()
        };
        Ok(Response::new(server_proto::ListEthernetSegmentsResponse {
            segments,
        }))
    }

    async fn list_ip_vrfs(
        &self,
        _request: Request<server_proto::ListIpVrfsRequest>,
    ) -> Result<Response<server_proto::ListIpVrfsResponse>, Status> {
        if let Some(response) = self.state.list_ip_vrfs_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::ListIpVrfsResponse {
            ip_vrfs: Vec::new(),
        }))
    }

    async fn get_ip_vrf(
        &self,
        request: Request<server_proto::GetIpVrfRequest>,
    ) -> Result<Response<server_proto::IpVrfState>, Status> {
        let name = request.into_inner().name;
        if let Some(vrf) = self
            .state
            .list_ip_vrfs_response
            .lock()
            .await
            .as_ref()
            .and_then(|list| list.ip_vrfs.iter().find(|vrf| vrf.name == name))
        {
            return Ok(Response::new(vrf.clone()));
        }
        Err(Status::not_found(format!("no IP-VRF named {name:?}")))
    }

    async fn clear_duplicate_mac_quarantine(
        &self,
        _request: Request<server_proto::ClearDuplicateMacQuarantineRequest>,
    ) -> Result<Response<server_proto::ClearDuplicateMacQuarantineResponse>, Status> {
        Ok(Response::new(
            server_proto::ClearDuplicateMacQuarantineResponse {
                cleared: true,
                message: "duplicate-MAC quarantine cleared".to_string(),
            },
        ))
    }

    async fn set_ethernet_segment_drain(
        &self,
        request: Request<server_proto::SetEthernetSegmentDrainRequest>,
    ) -> Result<Response<server_proto::SetEthernetSegmentDrainResponse>, Status> {
        let req = request.into_inner();
        Ok(Response::new(
            server_proto::SetEthernetSegmentDrainResponse {
                drained: req.drained,
                changed: true,
                member_vni_count: 1,
                message: if req.drained {
                    format!("Ethernet Segment {} drained", req.esi)
                } else {
                    format!("Ethernet Segment {} undrained", req.esi)
                },
                reasons: if req.drained {
                    vec!["operator".to_string()]
                } else {
                    Vec::new()
                },
            },
        ))
    }

    async fn apply_evpn_runtime(
        &self,
        _request: Request<server_proto::ApplyEvpnRuntimeRequest>,
    ) -> Result<Response<server_proto::ApplyEvpnRuntimeResponse>, Status> {
        Err(Status::unimplemented("not in mock"))
    }
}

struct MockEventService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::event_service_server::EventService for MockEventService {
    type WatchEventsStream =
        std::pin::Pin<Box<dyn Stream<Item = Result<server_proto::BgpEvent, Status>> + Send>>;

    async fn watch_events(
        &self,
        request: Request<server_proto::WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        self.state.watch_events_calls.fetch_add(1, Ordering::SeqCst);
        *self.state.last_watch_events.lock().await = Some(request.into_inner());
        if let Some((code, message)) = self.state.watch_events_admission_error.lock().await.clone()
        {
            return Err(Status::new(code, message));
        }

        let mut events = self
            .state
            .watch_events_response
            .lock()
            .await
            .drain(..)
            .map(Ok)
            .collect::<std::collections::VecDeque<_>>();
        if let Some((code, message)) = self.state.watch_events_stream_error.lock().await.take() {
            events.push_back(Err(Status::new(code, message)));
        }
        self.state
            .watch_events_active
            .fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(Box::pin(MockWatchEventsStream {
            state: Arc::clone(&self.state),
            events,
            clean_end: self.state.watch_events_clean_end.load(Ordering::SeqCst),
        })))
    }

    async fn list_evpn_events(
        &self,
        request: Request<server_proto::ListEvpnEventsRequest>,
    ) -> Result<Response<server_proto::ListEvpnEventsResponse>, Status> {
        self.state
            .list_evpn_events_calls
            .fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        let all = self.state.evpn_events.lock().await.clone();
        let Some(page_size) = *self.state.evpn_event_page_size.lock().await else {
            return Ok(Response::new(server_proto::ListEvpnEventsResponse {
                events: all,
                next_page_token: String::new(),
            }));
        };
        let page_size = if req.limit == 0 {
            page_size
        } else {
            (req.limit as usize).min(page_size)
        }
        .max(1);
        let end = if req.page_token.is_empty() {
            all.len()
        } else {
            req.page_token
                .strip_prefix("before:")
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| Status::invalid_argument("invalid page_token"))?
                .min(all.len())
        };
        const MAX_BYTES: usize = 3 * 1024 * 1024;
        let mut kept = Vec::new();
        let mut bytes = 0usize;
        let mut start = end;
        while start > 0 && kept.len() < page_size {
            let candidate = &all[start - 1];
            let sz = prost::Message::encoded_len(candidate) + 8;
            if !kept.is_empty() && bytes.saturating_add(sz) > MAX_BYTES {
                break;
            }
            bytes = bytes.saturating_add(sz);
            start -= 1;
            kept.push(candidate.clone());
        }
        kept.reverse();
        let next_page_token = if start > 0 {
            format!("before:{start}")
        } else {
            String::new()
        };
        Ok(Response::new(server_proto::ListEvpnEventsResponse {
            events: kept,
            next_page_token,
        }))
    }

    async fn list_session_events(
        &self,
        _request: Request<server_proto::ListSessionEventsRequest>,
    ) -> Result<Response<server_proto::ListSessionEventsResponse>, Status> {
        self.state
            .list_session_events_calls
            .fetch_add(1, Ordering::SeqCst);
        if let Some((code, message)) = self.state.session_events_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        Ok(Response::new(server_proto::ListSessionEventsResponse {
            events: self.state.session_events.lock().await.clone(),
            evicted_total: *self.state.session_events_evicted.lock().await,
            oldest_retained_unix_ms: 0,
        }))
    }

    async fn list_policy_events(
        &self,
        _request: Request<server_proto::ListPolicyEventsRequest>,
    ) -> Result<Response<server_proto::ListPolicyEventsResponse>, Status> {
        self.state
            .list_policy_events_calls
            .fetch_add(1, Ordering::SeqCst);
        if let Some((code, message)) = self.state.policy_events_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        Ok(Response::new(server_proto::ListPolicyEventsResponse {
            events: self.state.policy_events.lock().await.clone(),
        }))
    }
}

#[tonic::async_trait]
impl rustbgpd_api::proto::rib_service_server::RibService for MockRibService {
    async fn list_received_routes(
        &self,
        request: Request<server_proto::ListRoutesRequest>,
    ) -> Result<Response<server_proto::ListRoutesResponse>, Status> {
        self.state
            .list_received_route_calls
            .fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(
            self.next_route_page(request.into_inner()).await?,
        ))
    }

    async fn list_best_routes(
        &self,
        request: Request<server_proto::ListRoutesRequest>,
    ) -> Result<Response<server_proto::ListRoutesResponse>, Status> {
        self.state
            .list_best_route_calls
            .fetch_add(1, Ordering::SeqCst);
        let active = ActiveRibQuery::start(&self.state);
        pause_rib_query_if_requested(&self.state).await;
        if let Some((code, message)) = self.state.list_best_route_error.lock().await.clone() {
            active.complete();
            return Err(Status::new(code, message));
        }
        let response = self.next_route_page(request.into_inner()).await;
        active.complete();
        response.map(Response::new)
    }

    async fn list_advertised_routes(
        &self,
        request: Request<server_proto::ListRoutesRequest>,
    ) -> Result<Response<server_proto::ListRoutesResponse>, Status> {
        self.state
            .list_advertised_route_calls
            .fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(
            self.next_route_page(request.into_inner()).await?,
        ))
    }

    async fn explain_best_path(
        &self,
        request: Request<server_proto::ExplainBestPathRequest>,
    ) -> Result<Response<server_proto::ExplainBestPathResponse>, Status> {
        let req = request.into_inner();
        *self.state.last_explain_best_path.lock().await = Some(req.clone());
        if let Some(response) = self.state.explain_best_path_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        let (response_peer, response_interface) = daemon_peer(&req.peer_address);
        Ok(Response::new(server_proto::ExplainBestPathResponse {
            rank_by_validation: None,
            best_aspa_invalid_hop: None,
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            best_route: Some(server_proto::Route {
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
                next_hop: "198.51.100.1".to_string(),
                peer_address: "198.51.100.1".to_string(),
                ..Default::default()
            }),
            candidates: vec![server_proto::BestPathCandidate {
                aspa_invalid_hop: None,
                route: Some(server_proto::Route {
                    prefix: "203.0.113.0".to_string(),
                    prefix_length: 24,
                    next_hop: "198.51.100.2".to_string(),
                    peer_address: "198.51.100.2".to_string(),
                    ..Default::default()
                }),
                vs_best_reason: "higher_local_pref".to_string(),
                vs_best_ordering: "worse".to_string(),
                advertised_path_id: 0,
                vs_best_detail: "local_pref 100 < 200".to_string(),
                multipath: "none".to_string(),
            }],
            peer_address: response_peer,
            peer_interface: response_interface,
            add_path_send_max: 0,
            orr_vantage: String::new(),
            best_reason: "higher_local_pref".to_string(),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            route_distinguisher: String::new(),
        }))
    }

    async fn lookup_best_path(
        &self,
        request: Request<server_proto::LookupBestPathRequest>,
    ) -> Result<Response<server_proto::ExplainBestPathResponse>, Status> {
        self.state
            .lookup_best_path_calls
            .fetch_add(1, Ordering::SeqCst);
        *self.state.last_lookup_best_path.lock().await = Some(request.into_inner());
        if let Some((code, message)) = self.state.lookup_best_path_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let response = self
            .state
            .lookup_best_path_response
            .lock()
            .await
            .take()
            .unwrap_or_else(|| server_proto::ExplainBestPathResponse {
                rank_by_validation: None,
                best_aspa_invalid_hop: None,
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
                best_route: Some(server_proto::Route {
                    prefix: "203.0.113.0".to_string(),
                    prefix_length: 24,
                    next_hop: "198.51.100.1".to_string(),
                    peer_address: "198.51.100.1".to_string(),
                    ..Default::default()
                }),
                candidates: vec![server_proto::BestPathCandidate {
                    aspa_invalid_hop: None,
                    route: Some(server_proto::Route {
                        prefix: "203.0.113.0".to_string(),
                        prefix_length: 24,
                        next_hop: "198.51.100.2".to_string(),
                        peer_address: "198.51.100.2".to_string(),
                        ..Default::default()
                    }),
                    vs_best_reason: "higher_local_pref".to_string(),
                    vs_best_ordering: "worse".to_string(),
                    advertised_path_id: 0,
                    vs_best_detail: "local_pref 100 < 200".to_string(),
                    multipath: "none".to_string(),
                }],
                peer_address: String::new(),
                peer_interface: String::new(),
                add_path_send_max: 0,
                orr_vantage: String::new(),
                best_reason: "higher_local_pref".to_string(),
                best_reason_detail: "local_pref 200 > 100".to_string(),
                route_distinguisher: String::new(),
            });
        Ok(Response::new(response))
    }

    async fn explain_advertised_route(
        &self,
        request: Request<server_proto::ExplainAdvertisedRouteRequest>,
    ) -> Result<Response<server_proto::ExplainAdvertisedRouteResponse>, Status> {
        let active = ActiveRibQuery::start(&self.state);
        pause_rib_query_if_requested(&self.state).await;
        if let Some((code, message)) = self.state.explain_advertised_error.lock().await.clone() {
            active.complete();
            return Err(Status::new(code, message));
        }
        let req = request.into_inner();
        *self.state.last_explain_advertised.lock().await = Some(req.clone());
        if let Some(response) = self.state.explain_advertised_response.lock().await.clone() {
            active.complete();
            return Ok(Response::new(response));
        }
        let (response_peer, response_interface) = daemon_peer(&req.peer_address);
        let response_source = req.source.as_ref().map(|source| {
            let (peer_address, scope) = daemon_peer(&source.peer_address);
            server_proto::RouteSourceIdentity {
                peer_address,
                path_id: source.path_id,
                peer_interface: if scope.is_empty() {
                    source.peer_interface.clone()
                } else {
                    scope
                },
            }
        });
        let (route_peer_address, route_peer_interface) = response_source.as_ref().map_or_else(
            || ("198.51.100.2".to_string(), String::new()),
            |source| (source.peer_address.clone(), source.peer_interface.clone()),
        );
        let response = Response::new(server_proto::ExplainAdvertisedRouteResponse {
            decision: server_proto::ExplainDecision::Advertise as i32,
            peer_address: response_peer,
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            next_hop: "198.51.100.1".to_string(),
            path_id: 0,
            add_path_send_max: 0,
            prefix_admission: None,
            route_peer_address,
            route_type: "external".to_string(),
            reasons: vec![server_proto::ExplainReason {
                code: "policy_permitted".to_string(),
                message: "export policy permitted this route".to_string(),
            }],
            modifications: Some(server_proto::ExplainModifications {
                set_local_pref: Some(200),
                set_med: None,
                set_next_hop: String::new(),
                communities_add: vec![],
                communities_remove: vec![],
                extended_communities_add: vec![],
                extended_communities_remove: vec![],
                large_communities_add: vec![],
                large_communities_remove: vec![],
                as_path_prepend: vec![],
            }),
            orr_vantage: String::new(),
            orr_candidates: vec![],
            gates: vec![
                server_proto::ExportGateStep {
                    gate: "best_route".to_string(),
                    code: "ebgp_route".to_string(),
                    verdict: server_proto::ExportGateVerdict::Pass as i32,
                    detail: "best route was learned from an eBGP peer (Loc-RIB best \
                                 from 198.51.100.2)"
                        .to_string(),
                },
                server_proto::ExportGateStep {
                    gate: "export_policy".to_string(),
                    code: "policy_permitted".to_string(),
                    verdict: server_proto::ExportGateVerdict::Pass as i32,
                    detail: "export policy \"lp200\" permitted this route".to_string(),
                },
                server_proto::ExportGateStep {
                    gate: "adj_rib_out".to_string(),
                    code: "already_advertised".to_string(),
                    verdict: server_proto::ExportGateVerdict::Pass as i32,
                    detail: "identical route already advertised — Adj-RIB-Out in sync, no \
                                 re-announcement; remote acceptance is not observable"
                        .to_string(),
                },
            ],
            update_group_id: Some(1),
            already_advertised: true,
            rd: String::new(),
            source: response_source,
            peer_interface: response_interface,
            route_peer_interface,
            deny_validation: vec![],
            statements: vec![],
        });
        active.complete();
        Ok(response)
    }

    async fn list_blackhole_discards(
        &self,
        _request: Request<server_proto::ListBlackholeDiscardsRequest>,
    ) -> Result<Response<server_proto::ListBlackholeDiscardsResponse>, Status> {
        Ok(Response::new(server_proto::ListBlackholeDiscardsResponse {
            discards: vec![],
        }))
    }

    async fn list_fib_routes(
        &self,
        request: Request<server_proto::ListFibRoutesRequest>,
    ) -> Result<Response<server_proto::ListFibRoutesResponse>, Status> {
        let request = request.into_inner();
        *self.state.last_list_fib.lock().await = Some(request.clone());
        if self.state.fib_routes_fail_reason.lock().await.as_ref() == Some(&request.reason) {
            return Err(Status::unavailable("mock ListFibRoutes failure"));
        }
        let routes = if request.peer_address.is_empty() {
            let mut rows = self.state.fib_routes.lock().await.clone();
            rows.retain(|row| {
                (request.state == 0 || request.state == row.state)
                    && (request.reason.is_empty() || request.reason == row.reason)
            });
            rows
        } else {
            vec![server_proto::FibRouteStatus {
                peer_address: canonical_ip_or_original(&request.peer_address),
                ..Default::default()
            }]
        };
        let total_count = routes.len() as u64;
        Ok(Response::new(server_proto::ListFibRoutesResponse {
            vrf: None,
            routes,
            next_page_token: String::new(),
            total_count,
        }))
    }

    async fn list_bgp_ls_rib_routes(
        &self,
        request: Request<server_proto::ListBgpLsRibRoutesRequest>,
    ) -> Result<Response<server_proto::ListBgpLsRibRoutesResponse>, Status> {
        let request = request.into_inner();
        let mut requests = self.state.bgpls_page_requests.lock().await;
        requests.push(request.clone());
        let pages = self.state.bgpls_pages.lock().await;
        if pages.is_empty() {
            return Ok(Response::new(server_proto::ListBgpLsRibRoutesResponse {
                routes: vec![sample_bgpls_route(&request.source_peer_filter)],
                total_count: 1,
                ..Default::default()
            }));
        }
        pages
            .get(requests.len() - 1)
            .cloned()
            .map(Response::new)
            .ok_or_else(|| Status::invalid_argument("unexpected BGP-LS page request"))
    }

    async fn list_vpn_rib_routes(
        &self,
        request: Request<server_proto::ListVpnRibRoutesRequest>,
    ) -> Result<Response<server_proto::ListVpnRibRoutesResponse>, Status> {
        let request = request.into_inner();
        *self.state.last_list_vpn_page.lock().await = Some(request.clone());
        if let Some((code, message)) = self.state.family_page_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let table = self.state.vpn_table.lock().await.clone();
        if !table.is_empty() {
            self.state
                .vpn_page_requests
                .lock()
                .await
                .push(request.clone());
            let (routes, next_page_token) =
                family_table_page(&self.state, &table, request.page_size, &request.page_token)?;
            return Ok(Response::new(server_proto::ListVpnRibRoutesResponse {
                routes,
                next_page_token,
                total_count: table.len() as u64,
                page_version: None,
            }));
        }
        Ok(Response::new(
            self.state.list_vpn_page_response.lock().await.clone(),
        ))
    }

    async fn list_labeled_rib_routes(
        &self,
        request: Request<server_proto::ListLabeledRibRoutesRequest>,
    ) -> Result<Response<server_proto::ListLabeledRibRoutesResponse>, Status> {
        let request = request.into_inner();
        *self.state.last_list_labeled_page.lock().await = Some(request.clone());
        if let Some((code, message)) = self.state.family_page_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let table = self.state.labeled_table.lock().await.clone();
        if !table.is_empty() {
            self.state
                .labeled_page_requests
                .lock()
                .await
                .push(request.clone());
            let (routes, next_page_token) =
                family_table_page(&self.state, &table, request.page_size, &request.page_token)?;
            return Ok(Response::new(server_proto::ListLabeledRibRoutesResponse {
                routes,
                next_page_token,
                total_count: table.len() as u64,
                page_version: None,
            }));
        }
        Ok(Response::new(
            self.state.list_labeled_page_response.lock().await.clone(),
        ))
    }

    async fn list_rtc_rib_routes(
        &self,
        request: Request<server_proto::ListRtcRibRoutesRequest>,
    ) -> Result<Response<server_proto::ListRtcRibRoutesResponse>, Status> {
        let request = request.into_inner();
        *self.state.last_list_rtc_page.lock().await = Some(request.clone());
        if let Some((code, message)) = self.state.family_page_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let table = self.state.rtc_table.lock().await.clone();
        if !table.is_empty() {
            self.state
                .rtc_page_requests
                .lock()
                .await
                .push(request.clone());
            let (routes, next_page_token) =
                family_table_page(&self.state, &table, request.page_size, &request.page_token)?;
            return Ok(Response::new(server_proto::ListRtcRibRoutesResponse {
                routes,
                next_page_token,
                total_count: table.len() as u64,
                page_version: None,
            }));
        }
        Ok(Response::new(
            self.state.list_rtc_page_response.lock().await.clone(),
        ))
    }

    async fn list_best_evpn_routes(
        &self,
        request: Request<server_proto::ListBestEvpnRoutesRequest>,
    ) -> Result<Response<server_proto::ListBestEvpnRoutesResponse>, Status> {
        let request = request.into_inner();
        *self.state.last_list_evpn_page.lock().await = Some(request.clone());
        if let Some((code, message)) = self.state.family_page_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let mut table = self.state.evpn_table.lock().await.clone();
        if !table.is_empty() {
            self.state
                .evpn_page_requests
                .lock()
                .await
                .push(request.clone());
            let filter = request.route_type_filter;
            table.retain(|route| filter == 0 || route.route_type == filter);
            let (routes, next_page_token) =
                family_table_page(&self.state, &table, request.page_size, &request.page_token)?;
            return Ok(Response::new(server_proto::ListBestEvpnRoutesResponse {
                routes,
                next_page_token,
                total_count: table.len() as u64,
                page_version: None,
            }));
        }
        Ok(Response::new(
            self.state.list_evpn_page_response.lock().await.clone(),
        ))
    }

    async fn list_orr_topology_nodes(
        &self,
        request: Request<server_proto::ListOrrTopologyNodesRequest>,
    ) -> Result<Response<server_proto::ListOrrTopologyNodesResponse>, Status> {
        let mut requests = self.state.orr_node_page_requests.lock().await;
        requests.push(request.into_inner());
        let pages = self.state.orr_node_pages.lock().await;
        if pages.is_empty() {
            return Ok(Response::new(server_proto::ListOrrTopologyNodesResponse {
                nodes: vec![sample_topology_node()],
                total_count: 1,
                ..Default::default()
            }));
        }
        pages
            .get(requests.len() - 1)
            .cloned()
            .map(Response::new)
            .ok_or_else(|| Status::invalid_argument("unexpected topology node page request"))
    }

    async fn list_orr_topology_links(
        &self,
        request: Request<server_proto::ListOrrTopologyLinksRequest>,
    ) -> Result<Response<server_proto::ListOrrTopologyLinksResponse>, Status> {
        let mut requests = self.state.orr_link_page_requests.lock().await;
        requests.push(request.into_inner());
        let pages = self.state.orr_link_pages.lock().await;
        if pages.is_empty() {
            return Ok(Response::new(server_proto::ListOrrTopologyLinksResponse {
                links: vec![sample_topology_link()],
                total_count: 1,
                ..Default::default()
            }));
        }
        pages
            .get(requests.len() - 1)
            .cloned()
            .map(Response::new)
            .ok_or_else(|| Status::invalid_argument("unexpected topology link page request"))
    }

    async fn list_next_hops(
        &self,
        request: Request<server_proto::ListNextHopsRequest>,
    ) -> Result<Response<server_proto::ListNextHopsResponse>, Status> {
        let mut requests = self.state.next_hop_requests.lock().await;
        requests.push(request.into_inner());
        let pages = self.state.next_hop_pages.lock().await;
        if pages.is_empty() {
            return Ok(Response::new(server_proto::ListNextHopsResponse::default()));
        }
        pages
            .get(requests.len() - 1)
            .cloned()
            .map(Response::new)
            .ok_or_else(|| Status::invalid_argument("unexpected next-hop page request"))
    }

    async fn list_orr_status(
        &self,
        request: Request<server_proto::ListOrrStatusRequest>,
    ) -> Result<Response<server_proto::ListOrrStatusResponse>, Status> {
        *self.state.last_list_orr_status.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::ListOrrStatusResponse {
            vantages: vec![server_proto::OrrVantageStatusEntry {
                vantage: "10.0.8.1".to_string(),
                resolved: true,
                node_key: "02aabb".to_string(),
                asn: 64512,
                bgp_ls_id: 0,
                router_id: "000000000001".to_string(),
                reachable_nodes: 4,
                peers: vec![
                    "192.0.2.1".into(),
                    "fe80::1%eth0".into(),
                    "fe80::1%eth1".into(),
                ],
            }],
            topology_nodes: 4,
            topology_links: 4,
            input_diagnostics: Some(server_proto::OrrInputDiagnostics {
                included_default: 4,
                excluded_nondefault: 0,
                malformed_topology: 0,
                malformed_attribute_29: 0,
                default_with_ignored_flex_algo: 0,
            }),
        }))
    }

    async fn list_route_events(
        &self,
        request: Request<server_proto::ListRouteEventsRequest>,
    ) -> Result<Response<server_proto::ListRouteEventsResponse>, Status> {
        let limit = request.into_inner().limit as usize;
        let events = if self.state.watch_events_calls.load(Ordering::SeqCst) > 0 {
            std::mem::take(&mut *self.state.route_events_after_watch.lock().await)
        } else {
            Vec::new()
        };
        let start = if limit == 0 {
            0
        } else {
            events.len().saturating_sub(limit)
        };
        Ok(Response::new(server_proto::ListRouteEventsResponse {
            events: events.into_iter().skip(start).collect(),
        }))
    }

    async fn list_flow_spec_routes(
        &self,
        request: Request<server_proto::ListFlowSpecRequest>,
    ) -> Result<Response<server_proto::ListFlowSpecResponse>, Status> {
        let request = request.into_inner();
        let continuation = self
            .state
            .list_flowspec_continuations
            .lock()
            .await
            .get(&request.page_token)
            .cloned();
        self.state
            .list_flowspec_requests
            .lock()
            .await
            .push(request.clone());
        let continues = !request.page_token.is_empty();
        *self.state.last_list_flowspec.lock().await = Some(request);
        let mut aborts = self.state.list_flowspec_aborts.lock().await;
        if continues && *aborts > 0 {
            *aborts -= 1;
            return Err(Status::aborted("FlowSpec rules changed since the page"));
        }
        drop(aborts);
        Ok(Response::new(match continuation {
            Some(page) => page,
            None => self.state.list_flowspec_response.lock().await.clone(),
        }))
    }

    async fn list_received_evpn_routes(
        &self,
        request: Request<server_proto::ListPeerEvpnRoutesRequest>,
    ) -> Result<Response<server_proto::ListPeerEvpnRoutesResponse>, Status> {
        let request = request.into_inner();
        let filters_requested = !request.mac_filter.is_empty()
            || !request.esi_filter.is_empty()
            || request.vni_filter.is_some();
        *self.state.last_list_received_evpn.lock().await = Some(request);
        if let Some((code, message)) = self.state.list_peer_evpn_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let mut response = Response::new(self.state.list_peer_evpn_response.lock().await.clone());
        if filters_requested
            && !self
                .state
                .list_peer_evpn_filters_legacy
                .load(Ordering::SeqCst)
        {
            response.metadata_mut().insert(
                "x-rustbgpd-evpn-peer-filters",
                "mac,esi,vni".parse().unwrap(),
            );
        }
        Ok(response)
    }

    async fn list_advertised_evpn_routes(
        &self,
        request: Request<server_proto::ListPeerEvpnRoutesRequest>,
    ) -> Result<Response<server_proto::ListPeerEvpnRoutesResponse>, Status> {
        let request = request.into_inner();
        let filters_requested = !request.mac_filter.is_empty()
            || !request.esi_filter.is_empty()
            || request.vni_filter.is_some();
        *self.state.last_list_advertised_evpn.lock().await = Some(request);
        if let Some((code, message)) = self.state.list_peer_evpn_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let mut response = Response::new(self.state.list_peer_evpn_response.lock().await.clone());
        if filters_requested
            && !self
                .state
                .list_peer_evpn_filters_legacy
                .load(Ordering::SeqCst)
        {
            response.metadata_mut().insert(
                "x-rustbgpd-evpn-peer-filters",
                "mac,esi,vni".parse().unwrap(),
            );
        }
        Ok(response)
    }

    async fn explain_evpn_route(
        &self,
        request: Request<server_proto::ExplainEvpnRouteRequest>,
    ) -> Result<Response<server_proto::ExplainEvpnRouteResponse>, Status> {
        let request = request.into_inner();
        *self.state.last_explain_evpn.lock().await = Some(request.clone());
        if self.state.explain_evpn_read_stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if let Some((code, message)) = self.state.explain_evpn_error.lock().await.clone() {
            return Err(Status::new(code, message));
        }
        let mut response = self.state.explain_evpn_response.lock().await.clone();
        response.key = request.key;
        response.received_from = request.received_from;
        Ok(Response::new(response))
    }

    async fn set_fib_table(
        &self,
        request: Request<server_proto::SetFibTableRequest>,
    ) -> Result<Response<server_proto::ListFibTablesResponse>, Status> {
        let request = request.into_inner();
        let table = request.table.clone().unwrap_or_default();
        *self.state.last_set_fib_table.lock().await = Some(request);
        if let Some(canned) = self.state.fib_table_response.lock().await.clone() {
            return Ok(Response::new(canned));
        }
        Ok(Response::new(server_proto::ListFibTablesResponse {
            tables: vec![table],
            runtime_available: true,
            lookups: vec![],
        }))
    }

    async fn delete_fib_table(
        &self,
        request: Request<server_proto::DeleteFibTableRequest>,
    ) -> Result<Response<server_proto::ListFibTablesResponse>, Status> {
        *self.state.last_delete_fib_table.lock().await = Some(request.into_inner());
        if let Some(canned) = self.state.fib_table_response.lock().await.clone() {
            return Ok(Response::new(canned));
        }
        Ok(Response::new(server_proto::ListFibTablesResponse {
            tables: vec![],
            runtime_available: true,
            lookups: vec![],
        }))
    }

    async fn list_fib_tables(
        &self,
        _request: Request<server_proto::ListFibTablesRequest>,
    ) -> Result<Response<server_proto::ListFibTablesResponse>, Status> {
        if let Some(canned) = self.state.fib_table_response.lock().await.clone() {
            return Ok(Response::new(canned));
        }
        Ok(Response::new(server_proto::ListFibTablesResponse {
            tables: vec![mock_fib_table()],
            runtime_available: true,
            lookups: vec![],
        }))
    }
}

fn mock_fib_table() -> server_proto::FibTableConfig {
    server_proto::FibTableConfig {
        name: "edge".to_string(),
        table_id: 1000,
        metric: 200,
        protocol: Some(186),
        resolve_via_table: None,
        families: vec!["ipv4_unicast".to_string()],
        allowed_peer_groups: vec![],
        allowed_neighbors: vec![],
        max_routes: None,
        maximum_paths: None,
        maximum_paths_ebgp: None,
        maximum_paths_ibgp: None,
        policy: None,
        allow_default_route: false,
        preferred_sources: Vec::new(),
    }
}

struct MockPolicyService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::policy_service_server::PolicyService for MockPolicyService {
    async fn list_conditional_advertisements(
        &self,
        _request: Request<server_proto::ListConditionalAdvertisementsRequest>,
    ) -> Result<Response<server_proto::ListConditionalAdvertisementsResponse>, Status> {
        if let Some(canned) = self.state.list_conditional_response.lock().await.clone() {
            return Ok(Response::new(canned));
        }
        Ok(Response::new(
            server_proto::ListConditionalAdvertisementsResponse {
                definitions: vec![server_proto::ConditionalAdvertisementStatus {
                    name: "backup".to_string(),
                    advertise_if: "absent".to_string(),
                    conditions: vec![server_proto::ConditionalAdvertisementCondition {
                        prefix: "0.0.0.0/0".to_string(),
                        state: "present".to_string(),
                        present_prefix_count: 1,
                        present_prefixes: vec!["0.0.0.0/0".to_string()],
                        ..Default::default()
                    }],
                    observed: "present".to_string(),
                    observed_for_ms: 2_000,
                    applied: "advertise".to_string(),
                    settle_time_seconds: 5,
                    settle_pending: true,
                    settle_remaining_ms: 3_000,
                    selection_deferred: false,
                    attached_neighbors: vec![server_proto::ConditionalAdvertisementNeighbor {
                        peer_address: "192.0.2.1".to_string(),
                        peer_interface: String::new(),
                    }],
                }],
            },
        ))
    }

    async fn get_validation_policy_posture(
        &self,
        _request: Request<server_proto::GetValidationPolicyPostureRequest>,
    ) -> Result<Response<server_proto::GetValidationPolicyPostureResponse>, Status> {
        self.state
            .validation_policy_posture_calls
            .fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(
            server_proto::GetValidationPolicyPostureResponse {
                scopes: vec![],
                rpki_invalid: Some(server_proto::ValidationPolicyDimensionPosture {
                    disposition: server_proto::ValidationPolicyDisposition::Unknown.into(),
                    reason: "mock".to_string(),
                }),
                aspa_invalid: Some(server_proto::ValidationPolicyDimensionPosture {
                    disposition: server_proto::ValidationPolicyDisposition::Unknown.into(),
                    reason: "mock".to_string(),
                }),
                complete: true,
                omitted: 0,
            },
        ))
    }

    async fn list_policies(
        &self,
        _request: Request<server_proto::ListPoliciesRequest>,
    ) -> Result<Response<server_proto::ListPoliciesResponse>, Status> {
        if let Some(response) = self.state.list_policies_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::ListPoliciesResponse {
            policies: vec![],
        }))
    }

    async fn get_policy(
        &self,
        request: Request<server_proto::GetPolicyRequest>,
    ) -> Result<Response<server_proto::GetPolicyResponse>, Status> {
        Ok(Response::new(server_proto::GetPolicyResponse {
            name: request.into_inner().name,
            definition: Some(self.state.policy_definition.lock().await.clone()),
        }))
    }

    async fn set_policy(
        &self,
        request: Request<server_proto::SetPolicyRequest>,
    ) -> Result<Response<server_proto::SetPolicyResponse>, Status> {
        *self.state.last_set_policy.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::SetPolicyResponse {}))
    }

    async fn delete_policy(
        &self,
        request: Request<server_proto::DeletePolicyRequest>,
    ) -> Result<Response<server_proto::DeletePolicyResponse>, Status> {
        *self.state.last_delete_policy.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::DeletePolicyResponse {}))
    }

    async fn list_neighbor_sets(
        &self,
        _request: Request<server_proto::ListNeighborSetsRequest>,
    ) -> Result<Response<server_proto::ListNeighborSetsResponse>, Status> {
        if let Some(response) = self.state.list_neighbor_sets_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::ListNeighborSetsResponse {
            neighbor_sets: vec![],
        }))
    }

    async fn get_neighbor_set(
        &self,
        request: Request<server_proto::GetNeighborSetRequest>,
    ) -> Result<Response<server_proto::GetNeighborSetResponse>, Status> {
        let definition = self
            .state
            .neighbor_set_definition
            .lock()
            .await
            .clone()
            .unwrap_or_default();
        Ok(Response::new(server_proto::GetNeighborSetResponse {
            name: request.into_inner().name,
            definition: Some(definition),
        }))
    }

    async fn set_neighbor_set(
        &self,
        request: Request<server_proto::SetNeighborSetRequest>,
    ) -> Result<Response<server_proto::SetNeighborSetResponse>, Status> {
        *self.state.last_set_neighbor_set.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::SetNeighborSetResponse {}))
    }

    async fn delete_neighbor_set(
        &self,
        request: Request<server_proto::DeleteNeighborSetRequest>,
    ) -> Result<Response<server_proto::DeleteNeighborSetResponse>, Status> {
        *self.state.last_delete_neighbor_set.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::DeleteNeighborSetResponse {}))
    }

    async fn get_global_policy_chains(
        &self,
        _request: Request<server_proto::GetGlobalPolicyChainsRequest>,
    ) -> Result<Response<server_proto::GlobalPolicyChains>, Status> {
        if let Some(response) = self
            .state
            .global_policy_chains_response
            .lock()
            .await
            .clone()
        {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::GlobalPolicyChains {
            import_policy_names: vec!["g-import".to_string()],
            export_policy_names: vec!["g-export".to_string()],
        }))
    }

    async fn set_global_import_chain(
        &self,
        request: Request<server_proto::SetGlobalImportChainRequest>,
    ) -> Result<Response<server_proto::SetGlobalImportChainResponse>, Status> {
        *self.state.last_set_global_import_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::SetGlobalImportChainResponse {}))
    }

    async fn set_global_export_chain(
        &self,
        request: Request<server_proto::SetGlobalExportChainRequest>,
    ) -> Result<Response<server_proto::SetGlobalExportChainResponse>, Status> {
        *self.state.last_set_global_export_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::SetGlobalExportChainResponse {}))
    }

    async fn clear_global_import_chain(
        &self,
        request: Request<server_proto::ClearGlobalImportChainRequest>,
    ) -> Result<Response<server_proto::ClearGlobalImportChainResponse>, Status> {
        *self.state.last_clear_global_import_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::ClearGlobalImportChainResponse {},
        ))
    }

    async fn clear_global_export_chain(
        &self,
        request: Request<server_proto::ClearGlobalExportChainRequest>,
    ) -> Result<Response<server_proto::ClearGlobalExportChainResponse>, Status> {
        *self.state.last_clear_global_export_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::ClearGlobalExportChainResponse {},
        ))
    }

    async fn get_neighbor_policy_chains(
        &self,
        request: Request<server_proto::GetNeighborPolicyChainsRequest>,
    ) -> Result<Response<server_proto::NeighborPolicyChains>, Status> {
        let request = request.into_inner();
        *self.state.last_get_neighbor_policy_chains.lock().await = Some(request.clone());
        if let Some(response) = self
            .state
            .neighbor_policy_chains_response
            .lock()
            .await
            .clone()
        {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::NeighborPolicyChains {
            address: request.address,
            import_policy_names: vec!["n-import".to_string()],
            export_policy_names: vec!["n-export".to_string()],
        }))
    }

    async fn set_neighbor_import_chain(
        &self,
        request: Request<server_proto::SetNeighborImportChainRequest>,
    ) -> Result<Response<server_proto::SetNeighborImportChainResponse>, Status> {
        *self.state.last_set_neighbor_import_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::SetNeighborImportChainResponse {},
        ))
    }

    async fn set_neighbor_export_chain(
        &self,
        request: Request<server_proto::SetNeighborExportChainRequest>,
    ) -> Result<Response<server_proto::SetNeighborExportChainResponse>, Status> {
        *self.state.last_set_neighbor_export_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::SetNeighborExportChainResponse {},
        ))
    }

    async fn clear_neighbor_import_chain(
        &self,
        request: Request<server_proto::ClearNeighborImportChainRequest>,
    ) -> Result<Response<server_proto::ClearNeighborImportChainResponse>, Status> {
        *self.state.last_clear_neighbor_import_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::ClearNeighborImportChainResponse {},
        ))
    }

    async fn clear_neighbor_export_chain(
        &self,
        request: Request<server_proto::ClearNeighborExportChainRequest>,
    ) -> Result<Response<server_proto::ClearNeighborExportChainResponse>, Status> {
        *self.state.last_clear_neighbor_export_chain.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::ClearNeighborExportChainResponse {},
        ))
    }

    async fn list_rejected_routes(
        &self,
        request: Request<server_proto::ListRejectedRoutesRequest>,
    ) -> Result<Response<server_proto::ListRejectedRoutesResponse>, Status> {
        self.state
            .list_rejected_route_calls
            .fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        *self.state.last_list_rejected.lock().await = Some(req.clone());
        let (peer_address, peer_interface) = daemon_peer(&req.peer_address);
        let all = self
            .state
            .list_rejected_routes_response
            .lock()
            .await
            .clone();
        let cap = *self.state.list_rejected_routes_page_size.lock().await;
        let (routes, next_page_token, total_count) =
            slice_mock_page(&all, req.page_size, &req.page_token, cap)?;
        let evictions_since_reset = self
            .state
            .list_rejected_routes_evictions
            .lock()
            .await
            .pop_front()
            .flatten();
        Ok(Response::new(server_proto::ListRejectedRoutesResponse {
            peer_address,
            peer_interface,
            retention_enabled: true,
            capacity: 1024,
            routes,
            evictions_since_reset,
            next_page_token,
            total_count,
        }))
    }

    async fn list_pre_policy_routes(
        &self,
        request: Request<server_proto::ListPrePolicyRoutesRequest>,
    ) -> Result<Response<server_proto::ListPrePolicyRoutesResponse>, Status> {
        let mut requests = self.state.pre_policy_requests.lock().await;
        let pages = self.state.pre_policy_pages.lock().await;
        let page = pages.get(requests.len()).cloned().unwrap_or_default();
        requests.push(request.into_inner());
        Ok(Response::new(page))
    }

    async fn explain_import_policy(
        &self,
        request: Request<server_proto::ExplainImportPolicyRequest>,
    ) -> Result<Response<server_proto::ExplainImportPolicyResponse>, Status> {
        let req = request.into_inner();
        *self.state.last_explain_import.lock().await = Some(req.clone());
        if let Some(response) = self.state.explain_import_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        let (peer_address, peer_interface) = daemon_peer(&req.peer_address);

        if let Some(outcome) = *self.state.explain_import_synthetic_outcome.lock().await {
            return Ok(Response::new(server_proto::ExplainImportPolicyResponse {
                peer_address: peer_address.clone(),
                peer_interface: peer_interface.clone(),
                prefix: req.prefix.clone(),
                prefix_length: req.prefix_length,
                afi_safi: req.afi_safi,
                current_policy_generation: 0,
                cache_size: None,
                evictions_since_reset: None,
                matches: vec![server_proto::ImportExplainMatch {
                    outcome: outcome as i32,
                    peer_address,
                    peer_interface,
                    prefix: req.prefix,
                    prefix_length: req.prefix_length,
                    path_id: req.path_id.unwrap_or(0),
                    afi_safi: req.afi_safi,
                    ..Default::default()
                }],
            }));
        }

        let modifications = Some(server_proto::ExplainModifications {
            set_local_pref: Some(200),
            set_med: None,
            set_next_hop: String::new(),
            communities_add: vec![65001 << 16 | 100],
            communities_remove: vec![],
            extended_communities_add: vec![0x0002_fde8_0000_0064],
            extended_communities_remove: vec![],
            large_communities_add: vec![],
            large_communities_remove: vec![],
            as_path_prepend: vec![],
        });
        let permit = |path_id: u32| server_proto::ImportExplainMatch {
            trace_superseded_by_dataset: false,
            outcome: server_proto::ImportExplainOutcome::Permit as i32,
            peer_address: peer_address.clone(),
            peer_interface: peer_interface.clone(),
            prefix: req.prefix.clone(),
            prefix_length: req.prefix_length,
            path_id,
            afi_safi: req.afi_safi,
            matched_policy: "from-transit".to_string(),
            rpki_validation: "valid".to_string(),
            aspa_validation: "unknown".to_string(),
            modifications: modifications.clone(),
            evaluated_at_unix_ns: 1_700_000_000_000_000_000,
            policy_generation: 3,
            statements: vec![server_proto::ImportExplainStatementStep {
                policy_index: 0,
                policy_name: "from-transit".to_string(),
                default_action: false,
                statement_index: 1,
                action: "permit".to_string(),
                matched_conditions: vec!["community 65001:100".to_string()],
                unmatched_statements: vec![],
                unmatched_statements_omitted: 0,
                modifications: vec!["local_pref 100 -> 200".to_string()],
                term: String::new(),
                term_traces: vec![],
                term_traces_omitted: 0,
            }],
        };
        // When the caller pins a path_id, return exactly that path;
        // otherwise return two paths so the Add-Path "all matches"
        // rendering is exercised (one permit, one deny).
        let matches = match req.path_id {
            Some(path_id) => vec![permit(path_id)],
            None => vec![
                permit(1),
                server_proto::ImportExplainMatch {
                    trace_superseded_by_dataset: false,
                    outcome: server_proto::ImportExplainOutcome::Deny as i32,
                    peer_address: peer_address.clone(),
                    peer_interface: peer_interface.clone(),
                    prefix: req.prefix.clone(),
                    prefix_length: req.prefix_length,
                    path_id: 2,
                    afi_safi: req.afi_safi,
                    matched_policy: "block-bogons".to_string(),
                    rpki_validation: "invalid".to_string(),
                    aspa_validation: "unknown".to_string(),
                    modifications: None,
                    evaluated_at_unix_ns: 1_700_000_000_000_000_000,
                    policy_generation: 3,
                    statements: vec![server_proto::ImportExplainStatementStep {
                        policy_index: 0,
                        policy_name: "block-bogons".to_string(),
                        default_action: true,
                        statement_index: 0,
                        action: "deny".to_string(),
                        matched_conditions: vec![],
                        unmatched_statements: vec![],
                        unmatched_statements_omitted: 0,
                        modifications: vec![],
                        term: String::new(),
                        term_traces: vec![],
                        term_traces_omitted: 0,
                    }],
                },
            ],
        };
        Ok(Response::new(server_proto::ExplainImportPolicyResponse {
            peer_address,
            peer_interface,
            prefix: req.prefix,
            prefix_length: req.prefix_length,
            afi_safi: req.afi_safi,
            current_policy_generation: 3,
            matches,
            cache_size: Some(4096),
            evictions_since_reset: Some(0),
        }))
    }

    async fn get_policy_stats(
        &self,
        request: Request<server_proto::GetPolicyStatsRequest>,
    ) -> Result<Response<server_proto::GetPolicyStatsResponse>, Status> {
        let req = request.into_inner();
        *self.state.last_get_policy_stats.lock().await = Some(req.clone());
        if let Some(response) = self.state.get_policy_stats_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        let peer_address = if req.peer_address.is_empty() {
            "10.0.0.2".to_string()
        } else {
            req.peer_address
                .parse::<std::net::IpAddr>()
                .map_or_else(|_| req.peer_address.clone(), |address| address.to_string())
        };
        let export_chain = server_proto::PolicyChainStats {
            peer_address: peer_address.clone(),
            peer_interface: String::new(),
            direction: "export".to_string(),
            routes_evaluated: 7,
            policy_generation: 41,
            eval_errors: 2,
            last_error: "overflow in policy customer-in(200) term customer-routes".to_string(),
            terms: vec![
                server_proto::PolicyTermStat {
                    policy_index: 0,
                    policy: "customer-in(200)".to_string(),
                    term_index: 0,
                    term: "customer-routes".to_string(),
                    hits: 5,
                },
                server_proto::PolicyTermStat {
                    policy_index: 0,
                    policy: "customer-in(200)".to_string(),
                    term_index: 1,
                    term: String::new(),
                    hits: 2,
                },
            ],
        };
        let import_chain = server_proto::PolicyChainStats {
            peer_address,
            peer_interface: String::new(),
            direction: "import".to_string(),
            routes_evaluated: 11,
            policy_generation: 3,
            eval_errors: 0,
            last_error: String::new(),
            terms: vec![server_proto::PolicyTermStat {
                policy_index: 0,
                policy: "customer-in(200)".to_string(),
                term_index: 0,
                term: "customer-routes".to_string(),
                hits: 9,
            }],
        };
        let chains = match req.direction.as_str() {
            "" | "export" => vec![export_chain],
            "import" => vec![import_chain],
            "both" => vec![export_chain, import_chain],
            other => {
                return Err(Status::invalid_argument(format!(
                    "unexpected direction {other:?}"
                )));
            }
        };
        Ok(Response::new(server_proto::GetPolicyStatsResponse {
            incomplete_peers: if req.allow_partial {
                vec![server_proto::PolicyStatsIncompletePeer {
                    peer_address: "192.0.2.1".into(),
                    peer_interface: String::new(),
                }]
            } else {
                Vec::new()
            },
            chains,
            datasets: vec![server_proto::PolicyDatasetStatus {
                name: "customers".to_string(),
                kind: "asn-set".to_string(),
                generation: 7,
                records: 42,
                path: "/var/lib/rustbgpd/datasets/customers.list".to_string(),
                last_error: "line 3: bad".to_string(),
            }],
        }))
    }

    async fn test_policy(
        &self,
        request: Request<server_proto::TestPolicyRequest>,
    ) -> Result<Response<server_proto::TestPolicyResponse>, Status> {
        *self.state.last_test_policy.lock().await = Some(request.into_inner());
        if let Some(response) = self.state.test_policy_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::TestPolicyResponse {
            compiled: true,
            diagnostics: String::new(),
            routes_evaluated: 3,
            accepted: 2,
            rejected: 1,
            modified: 1,
            term_hits: vec![server_proto::TestPolicyTermHits {
                term: "customer-routes".to_string(),
                hits: 2,
            }],
            diffs: vec![server_proto::TestPolicyDiff {
                prefix: "10.10.1.0".to_string(),
                prefix_length: 24,
                peer: "10.0.0.9".to_string(),
                peer_interface: String::new(),
                changes: vec!["local_pref unset -> 200".to_string()],
            }],
            ..Default::default()
        }))
    }

    async fn compare_policy(
        &self,
        request: Request<server_proto::ComparePolicyRequest>,
    ) -> Result<Response<server_proto::ComparePolicyResponse>, Status> {
        *self.state.last_compare_policy.lock().await = Some(request.into_inner());
        if let Some(response) = self.state.compare_policy_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::ComparePolicyResponse {
            compiled: true,
            installed_chain: vec!["rs-hygiene".to_string(), "client-x".to_string()],
            candidate_chain: vec!["rs-hygiene".to_string(), "client-x".to_string()],
            routes_evaluated: 4,
            newly_rejected: 2,
            attributes_changed: 1,
            newly_rejected_routes: vec![server_proto::ComparePolicyRoute {
                prefix: "198.18.0.0".to_string(),
                prefix_length: 15,
                peer: "10.0.0.9".to_string(),
                ..Default::default()
            }],
            attributes_changed_routes: vec![server_proto::ComparePolicyRoute {
                prefix: "192.0.2.0".to_string(),
                prefix_length: 24,
                peer: "10.0.0.9".to_string(),
                installed_changes: vec!["local_pref unset -> 200".to_string()],
                candidate_changes: vec!["local_pref unset -> 300".to_string()],
                path_id: 7,
                peer_interface: String::new(),
            }],
            ..Default::default()
        }))
    }
}

fn slice_mock_page<T: Clone>(
    items: &[T],
    page_size: u32,
    page_token: &str,
    mock_cap: Option<usize>,
) -> Result<(Vec<T>, String, u64), Status> {
    if page_size == 0 {
        if !page_token.is_empty() {
            return Err(Status::invalid_argument("page_token requires page_size"));
        }
        return Ok((items.to_vec(), String::new(), 0));
    }
    let Some(cap) = mock_cap else {
        return Ok((items.to_vec(), String::new(), items.len() as u64));
    };
    let limit = (page_size as usize).min(cap).max(1);
    let offset = if page_token.is_empty() {
        0
    } else {
        page_token
            .strip_prefix("off:")
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(|| Status::invalid_argument("invalid page_token"))?
    };
    let end = offset.saturating_add(limit).min(items.len());
    let page = if offset < items.len() {
        items[offset..end].to_vec()
    } else {
        Vec::new()
    };
    let next_page_token = if end < items.len() {
        format!("off:{end}")
    } else {
        String::new()
    };
    Ok((page, next_page_token, items.len() as u64))
}

struct MockPeerGroupService {
    state: Arc<MockState>,
}

#[tonic::async_trait]
impl rustbgpd_api::proto::peer_group_service_server::PeerGroupService for MockPeerGroupService {
    async fn list_peer_groups(
        &self,
        request: Request<server_proto::ListPeerGroupsRequest>,
    ) -> Result<Response<server_proto::ListPeerGroupsResponse>, Status> {
        self.state
            .list_peer_groups_calls
            .fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        let all = self.state.list_peer_groups_response.lock().await.clone();
        let cap = *self.state.list_peer_groups_page_size.lock().await;
        let (peer_groups, next_page_token, total_count) =
            slice_mock_page(&all, req.page_size, &req.page_token, cap)?;
        Ok(Response::new(server_proto::ListPeerGroupsResponse {
            peer_groups,
            next_page_token,
            total_count,
        }))
    }

    async fn get_peer_group(
        &self,
        request: Request<server_proto::GetPeerGroupRequest>,
    ) -> Result<Response<server_proto::GetPeerGroupResponse>, Status> {
        let name = request.into_inner().name;
        if let Some(response) = self.state.get_peer_group_response.lock().await.clone() {
            return Ok(Response::new(response));
        }
        Ok(Response::new(server_proto::GetPeerGroupResponse {
            name,
            definition: Some(server_proto::PeerGroupDefinition::default()),
        }))
    }

    async fn set_peer_group(
        &self,
        request: Request<server_proto::SetPeerGroupRequest>,
    ) -> Result<Response<server_proto::SetPeerGroupResponse>, Status> {
        *self.state.last_set_peer_group.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::SetPeerGroupResponse {}))
    }

    async fn delete_peer_group(
        &self,
        request: Request<server_proto::DeletePeerGroupRequest>,
    ) -> Result<Response<server_proto::DeletePeerGroupResponse>, Status> {
        *self.state.last_delete_peer_group.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::DeletePeerGroupResponse {}))
    }

    async fn set_neighbor_peer_group(
        &self,
        request: Request<server_proto::SetNeighborPeerGroupRequest>,
    ) -> Result<Response<server_proto::SetNeighborPeerGroupResponse>, Status> {
        *self.state.last_set_neighbor_peer_group.lock().await = Some(request.into_inner());
        Ok(Response::new(server_proto::SetNeighborPeerGroupResponse {}))
    }

    async fn clear_neighbor_peer_group(
        &self,
        request: Request<server_proto::ClearNeighborPeerGroupRequest>,
    ) -> Result<Response<server_proto::ClearNeighborPeerGroupResponse>, Status> {
        *self.state.last_clear_neighbor_peer_group.lock().await = Some(request.into_inner());
        Ok(Response::new(
            server_proto::ClearNeighborPeerGroupResponse {},
        ))
    }
}

/// Representative advertised SID with FRR-style label transposition fields.
pub(crate) fn mock_prefix_sid() -> server_proto::PrefixSidView {
    server_proto::PrefixSidView {
        raw_value: vec![0xde, 0xad, 0xbe, 0xef],
        flags: 0xe0,
        services: vec![server_proto::Srv6Service {
            tlv_type: 5,
            sids: vec![server_proto::Srv6SidInformation {
                sid_value: "fc00:0:1::".into(),
                reconstructed_sid: None,
                endpoint_behavior: 65535,
                flags: 0x80,
                structures: vec![server_proto::Srv6SidStructure {
                    locator_block_length: 40,
                    locator_node_length: 24,
                    function_length: 16,
                    argument_length: 0,
                    transposition_length: 16,
                    transposition_offset: 64,
                }],
            }],
        }],
        decode_error: String::new(),
    }
}

/// Check every `extended_communities*` array in a JSON output, at any depth,
/// and return how many values it checked. Panics on a JSON number, which
/// JavaScript, Go generic decoding and jq before 1.7 round to 2^53.
pub(crate) fn extended_community_strings(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Object(object) => object
            .iter()
            .map(|(key, value)| {
                if key.starts_with("extended_communities") {
                    let values = value
                        .as_array()
                        .unwrap_or_else(|| panic!("{key} is not an array: {value}"));
                    for community in values {
                        let text = community
                            .as_str()
                            .unwrap_or_else(|| panic!("{key} holds a non-string {community}"));
                        assert!(
                            rustbgpctl::extcomm::parse(text).is_some(),
                            "{key} holds {text:?} outside the documented form"
                        );
                    }
                    values.len()
                } else {
                    extended_community_strings(value)
                }
            })
            .sum(),
        serde_json::Value::Array(values) => values.iter().map(extended_community_strings).sum(),
        _ => 0,
    }
}
