use rustbgpd_rib::PeerId;
use std::net::IpAddr;
use std::sync::Arc;

use prometheus::Encoder;
use rustbgpd_fsm::SessionState;
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::{
    EvpnRouteEvent, EvpnRouteEventHistoryPage, RibUpdate, RouteEvent, RouteEventType,
};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_transport::RemovePrivateAs;
use rustbgpd_wire::{
    EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel, Origin,
    PathAttribute, Prefix, RouteDistinguisher,
};
use tokio::sync::{broadcast, mpsc};

use crate::peer_types::{
    POLICY_EVENT_HISTORY_CAPACITY, PeerInfo, PeerManagerCommand, PolicyEvent, Rfc8212PolicyStatus,
    SESSION_EVENT_HISTORY_CAPACITY, SessionEvent, SessionLifecycleEvent, SessionLifecycleEventType,
    SessionNotificationEvent, SessionNotificationEventType,
};
use crate::proto;

pub(crate) fn metrics_text(metrics: &BgpMetrics) -> String {
    let encoder = prometheus::TextEncoder::new();
    let families = metrics.registry().gather();
    let mut out = Vec::new();
    encoder.encode(&families, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// An eBGP route from `peer` with no attributes; `peer` is the next hop too.
pub(crate) fn unicast_route(prefix: Prefix, peer: IpAddr) -> rustbgpd_rib::Route {
    rustbgpd_rib::Route {
        prefix,
        next_hop: peer,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(peer),
        attributes: AttrSet::new(Vec::new()),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: std::net::Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

pub(crate) fn neighbor_rib_snapshot(peer: PeerId) -> rustbgpd_rib::NeighborRibSnapshot {
    rustbgpd_rib::NeighborRibSnapshot {
        peer,
        advertised_count: 0,
        advertised_families: Vec::new(),
        policy_stats: rustbgpd_rib::NeighborPolicyStats::default(),
        outbound: rustbgpd_rib::PeerOutboundState {
            rtc_memberships: None,
            update_group: String::new(),
            effective_distribution_mode: rustbgpd_rib::EffectiveDistributionMode::SingleBest,
            selection_deferral: Vec::new(),
            outbound_prefix_limits: Vec::new(),
        },
        remote_asn: None,
        gr_retention: Vec::new(),
        outbound_resync: rustbgpd_rib::OutboundResyncState::default(),
    }
}

pub(crate) fn peer_info(address: IpAddr) -> PeerInfo {
    PeerInfo {
        address,
        interface: None,
        vrf: None,
        remote_asn: 65002,
        description: String::new(),
        peer_group: None,
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        state: SessionState::Established,
        enabled: true,
        admin_down_reason: None,
        graceful_shutdown_advertise_intent: false,
        prefix_count: 0,
        rejected_routes_retained: Some(0),
        prefix_count_ipv4: 0,
        prefix_count_ipv6: 0,
        inbound_prefix_limits: Vec::new(),
        hold_time: None,
        min_hold_time: None,
        send_hold_time: 0,
        max_prefixes: None,
        max_prefix_action: "shutdown".to_string(),
        max_prefix_restart_seconds: None,
        max_prefix_restart_remaining_millis: None,
        families: Vec::new(),
        required_families: Vec::new(),
        negotiated_session: None,
        remove_private_as: RemovePrivateAs::Disabled,
        discard_path_attributes: std::sync::Arc::from([]),
        route_server_client: false,
        per_client_best: false,
        next_hop_ownership_strict_peer: false,
        interpret_rfc1997: true,
        accept_origin_validation_state: false,
        rs_control_communities: false,
        orr_vantage: None,
        local_role: None,
        strict_role: false,
        remote_role: None,
        role_negotiated: false,
        add_path_receive: false,
        add_path_send: false,
        add_path_send_max: 0,
        paths_limit_receive_max: 0,
        peer_paths_limits: Vec::new(),
        effective_add_path_send_limits: Vec::new(),
        updates_received: 0,
        updates_sent: 0,
        notifications_received: 0,
        notifications_sent: 0,
        messages_received: 0,
        messages_sent: 0,
        route_reflector_client: false,
        otc_routes_blocked: 0,
        import_policy_routes_permitted: 0,
        import_policy_routes_denied: 0,
        export_policy_routes_permitted: 0,
        export_policy_routes_denied: 0,
        flap_count: 0,
        uptime_secs: 0,
        reconnect_in_secs: 0,
        last_error: String::new(),
        last_error_unix_ms: 0,
        authentication: "plaintext".to_string(),
        tcp_ao_info: None,
        tcp_ao_rotation: rustbgpd_transport::TcpAoRotationStatus::default(),
        is_dynamic: false,
        accepted_dynamic_range: None,
        stale: false,
        slow_peer: false,
        bmp_identity_excluded: false,
        rfc8212_import_policy: Rfc8212PolicyStatus::NotRequired,
        rfc8212_export_policy: Rfc8212PolicyStatus::NotRequired,
        remote_asn_mode: crate::peer_types::RemoteAsnMode::Numeric,
        negotiated_remote_asn: None,
        interface_only: None,
    }
}

/// A negotiated session whose import policy installs these addresses for
/// `next-hop self`.
pub(crate) fn negotiated_session(
    self_ipv4: &str,
    self_ipv6: Option<&str>,
) -> rustbgpd_transport::NegotiatedSessionState {
    rustbgpd_transport::NegotiatedSessionState {
        prepared_restart: rustbgpd_transport::PreparedRestartClose::default(),
        restart_negotiated: false,
        bmp_peer_up_pending: false,
        ipv6_unicast_withheld: false,
        local_address: None,
        import_next_hop_self: rustbgpd_transport::PrePolicyNextHopSelf {
            ipv4: Some(self_ipv4.parse().unwrap()),
            ipv6: self_ipv6.map(|address| address.parse().unwrap()),
        },
        hold_time: 90,
        keepalive_interval: 30,
        remote_router_id: "192.0.2.9".parse().unwrap(),
        four_octet_as: true,
        families: Vec::new(),
        add_path_receive_families: Vec::new(),
        peer_route_refresh: false,
        import_replay_available: false,
        import_replay_awaits_end_of_rib: false,
        import_data_replay_available: false,
        peer_enhanced_route_refresh: false,
        peer_extended_message: false,
        outbound_max_message_bytes: rustbgpd_wire::MAX_MESSAGE_LEN,
        notification_graceful_restart: false,
        graceful_restart: None,
    }
}

pub(crate) fn route_event(prefix: Prefix, peer: IpAddr) -> RouteEvent {
    RouteEvent {
        event_id: 1,
        event_type: RouteEventType::Added,
        prefix,
        peer: Some(peer),
        previous_peer: None,
        target_peer: None,
        peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
        previous_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
        target_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
        timestamp_unix_ms: 123_000,
        path_id: 7,
        reason: String::new(),
    }
}

fn evpn_route(peer: IpAddr, mac_byte: u8) -> rustbgpd_rib::route::EvpnRibRoute {
    let route = EvpnRoute::MacIp(EvpnMacIp {
        rd: RouteDistinguisher::new([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        mac: MacAddress::new([mac_byte; 6]),
        ip: Some(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, mac_byte))),
        label1: MplsLabel::new(100),
        label2: None,
    });
    rustbgpd_rib::route::EvpnRibRoute {
        route,
        next_hop: peer,
        link_local_next_hop: None,
        peer: PeerId::from_addr(peer),
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: std::time::Instant::now(),
        origin_type: rustbgpd_rib::route::RouteOrigin::Ibgp,
        peer_router_id: std::net::Ipv4Addr::new(192, 0, 2, mac_byte),
        is_stale: false,
        is_llgr_stale: false,
    }
}

pub(crate) fn evpn_event(
    event_type: RouteEventType,
    peer: Option<IpAddr>,
    previous_peer: Option<IpAddr>,
) -> EvpnRouteEvent {
    let route = peer.map(|peer| evpn_route(peer, 1));
    let previous_best = previous_peer.map(|peer| evpn_route(peer, 2));
    let key = route
        .as_ref()
        .or(previous_best.as_ref())
        .expect("test event needs a route")
        .key();
    EvpnRouteEvent {
        event_type,
        key,
        best: route,
        previous_best,
        peer,
        previous_peer,
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 123_000,
    }
}

pub(crate) fn spawn_fake_rib() -> (mpsc::Sender<RibUpdate>, broadcast::Sender<Arc<RouteEvent>>) {
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let (events_tx, _) = broadcast::channel(16);
    let (evpn_events_tx, _) = broadcast::channel(16);
    let events_tx_for_task = events_tx.clone();
    let evpn_events_tx_for_task = evpn_events_tx.clone();
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::SubscribeRouteEvents { reply } => {
                    let _ = reply.send(events_tx_for_task.subscribe());
                }
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(evpn_events_tx_for_task.subscribe());
                }
                RibUpdate::QueryEvpnRouteEventHistory { reply, .. } => {
                    let _ = reply.send(EvpnRouteEventHistoryPage {
                        events: Vec::new(),
                        has_more: false,
                    });
                }
                _ => {}
            }
        }
    });
    (rib_tx, events_tx)
}

pub(crate) fn spawn_fake_rib_with_evpn_history(
    history: Vec<EvpnRouteEvent>,
) -> mpsc::Sender<RibUpdate> {
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let (events_tx, _) = broadcast::channel(16);
    let history = Arc::new(history);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::SubscribeRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                RibUpdate::QueryEvpnRouteEventHistory {
                    peer,
                    peer_interface,
                    route_type,
                    rd,
                    event_types,
                    limit,
                    before_seq,
                    reply,
                } => {
                    let max_page = rustbgpd_rib::manager::EVPN_ROUTE_EVENT_HISTORY_MAX_PAGE_SIZE;
                    let limit = if limit == 0 {
                        max_page
                    } else {
                        limit.min(max_page)
                    };
                    let newest_seq = u64::try_from(history.len()).unwrap_or(0);
                    let skip = match before_seq {
                        None => 0,
                        Some(bound) if bound <= 1 => history.len(),
                        Some(bound) => {
                            usize::try_from(newest_seq.saturating_add(1).saturating_sub(bound))
                                .unwrap_or(usize::MAX)
                        }
                    };
                    let mut matched = history
                        .iter()
                        .rev()
                        .enumerate()
                        .skip(skip)
                        .filter(|(_, event)| {
                            route_type.is_none_or(|route_type| event.key.route_type() == route_type)
                        })
                        .filter(|(_, event)| {
                            rd.is_none_or(|rd| {
                                rustbgpd_rib::event::evpn_key_rd(&event.key) == Some(rd)
                            })
                        })
                        .filter(|(_, event)| {
                            event_types.is_empty() || event_types.contains(&event.event_type)
                        })
                        .filter(|(_, event)| match peer {
                            Some(peer) => event.involves(peer, peer_interface.as_deref()),
                            None => true,
                        });
                    let mut events = Vec::new();
                    for (rev_idx, event) in matched.by_ref().take(limit) {
                        let seq = newest_seq.saturating_sub(u64::try_from(rev_idx).unwrap_or(0));
                        events.push((seq, event.clone()));
                    }
                    let has_more = matched.next().is_some();
                    events.reverse();
                    let _ = reply.send(EvpnRouteEventHistoryPage { events, has_more });
                }
                _ => {}
            }
        }
    });
    rib_tx
}

pub(crate) fn spawn_fake_evpn_rib() -> (
    mpsc::Sender<RibUpdate>,
    broadcast::Sender<Arc<EvpnRouteEvent>>,
) {
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let (route_events_tx, _) = broadcast::channel(16);
    let (evpn_events_tx, _) = broadcast::channel(16);
    let evpn_events_tx_for_task = evpn_events_tx.clone();
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::SubscribeRouteEvents { reply } => {
                    let _ = reply.send(route_events_tx.subscribe());
                }
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(evpn_events_tx_for_task.subscribe());
                }
                RibUpdate::QueryEvpnRouteEventHistory { reply, .. } => {
                    let _ = reply.send(EvpnRouteEventHistoryPage {
                        events: Vec::new(),
                        has_more: false,
                    });
                }
                _ => {}
            }
        }
    });
    (rib_tx, evpn_events_tx)
}

pub(crate) fn spawn_fake_peer_manager() -> (
    mpsc::Sender<PeerManagerCommand>,
    broadcast::Sender<Arc<SessionEvent>>,
    broadcast::Sender<Arc<PolicyEvent>>,
) {
    let (peer_tx, mut peer_rx) = mpsc::channel(16);
    let (session_events_tx, _) = broadcast::channel(16);
    let (policy_events_tx, _) = broadcast::channel(16);
    let session_events_tx_for_task = session_events_tx.clone();
    let policy_events_tx_for_task = policy_events_tx.clone();
    tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::SubscribeSessionEvents { reply } => {
                    let _ = reply.send(session_events_tx_for_task.subscribe());
                }
                PeerManagerCommand::SubscribePolicyEvents { reply } => {
                    let _ = reply.send(policy_events_tx_for_task.subscribe());
                }
                PeerManagerCommand::QueryPolicyEventHistory { reply, .. } => {
                    let _ = reply.send(Vec::new());
                }
                _ => {}
            }
        }
    });
    (peer_tx, session_events_tx, policy_events_tx)
}

pub(crate) fn spawn_fake_peer_manager_with_history(
    history: Vec<SessionLifecycleEvent>,
) -> mpsc::Sender<PeerManagerCommand> {
    let (peer_tx, mut peer_rx) = mpsc::channel(16);
    let (events_tx, _) = broadcast::channel(16);
    let history = Arc::new(history);
    tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::SubscribeSessionEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                PeerManagerCommand::QuerySessionEventHistory {
                    peer,
                    event_types,
                    limit,
                    reply,
                } => {
                    let limit = if limit == 0 {
                        SESSION_EVENT_HISTORY_CAPACITY
                    } else {
                        limit.min(SESSION_EVENT_HISTORY_CAPACITY)
                    };
                    let mut events: Vec<_> = history
                        .iter()
                        .rev()
                        .filter(|event| {
                            peer.as_ref().is_none_or(|peer| {
                                peer.names_event(event.peer, event.peer_label.as_deref())
                            })
                        })
                        .filter(|event| {
                            event_types.is_empty() || event_types.contains(&event.event_type)
                        })
                        .take(limit)
                        .cloned()
                        .collect();
                    events.reverse();
                    let _ = reply.send(crate::peer_types::SessionEventHistory {
                        events,
                        evicted_total: 7,
                        oldest_retained_unix_ms: 1_700_000_000_000,
                    });
                }
                _ => {}
            }
        }
    });
    peer_tx
}

pub(crate) fn spawn_fake_peer_manager_with_policy_history(
    history: Vec<PolicyEvent>,
) -> mpsc::Sender<PeerManagerCommand> {
    let (peer_tx, mut peer_rx) = mpsc::channel(16);
    let (events_tx, _) = broadcast::channel(16);
    let history = Arc::new(history);
    tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            match command {
                PeerManagerCommand::SubscribePolicyEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                PeerManagerCommand::QueryPolicyEventHistory { peer, limit, reply } => {
                    let limit = if limit == 0 {
                        POLICY_EVENT_HISTORY_CAPACITY
                    } else {
                        limit.min(POLICY_EVENT_HISTORY_CAPACITY)
                    };
                    let mut events: Vec<_> = history
                        .iter()
                        .rev()
                        .filter(|event| {
                            peer.as_ref().is_none_or(|peer| {
                                event.peer.is_some_and(|address| {
                                    peer.names_event(address, event.peer_label.as_deref())
                                })
                            })
                        })
                        .take(limit)
                        .cloned()
                        .collect();
                    events.reverse();
                    let _ = reply.send(events);
                }
                _ => {}
            }
        }
    });
    peer_tx
}

pub(crate) fn session_event(peer: IpAddr, event_type: SessionLifecycleEventType) -> SessionEvent {
    SessionEvent::Lifecycle(lifecycle_event(peer, event_type))
}

pub(crate) fn lifecycle_event(
    peer: IpAddr,
    event_type: SessionLifecycleEventType,
) -> SessionLifecycleEvent {
    SessionLifecycleEvent {
        event_type,
        peer,
        peer_label: None,
        timestamp_unix_ms: 456_000,
        old_state: Some(SessionState::OpenConfirm),
        new_state: Some(SessionState::Established),
        session_role: Some("primary".to_string()),
        reason: format!("session event for peer {peer}"),
    }
}

pub(crate) fn notification_event(
    peer: IpAddr,
    event_type: SessionNotificationEventType,
) -> SessionEvent {
    SessionEvent::Notification(SessionNotificationEvent {
        event_type,
        peer,
        peer_label: None,
        timestamp_unix_ms: 789_000,
        code: 6,
        subcode: 7,
        description: "Connection Collision Resolution".to_string(),
        session_role: Some("primary".to_string()),
        shutdown_reason: None,
        reason: format!(
            "BGP NOTIFICATION sent for peer {peer}: 6/7 (Connection Collision Resolution)"
        ),
    })
}

pub(crate) fn policy_event(peer: Option<IpAddr>) -> PolicyEvent {
    PolicyEvent {
        operation: "set",
        target_type: "policy",
        target: "audit-policy".to_string(),
        peer,
        peer_label: None,
        affected_peer_count: 2,
        timestamp_unix_ms: 789_000,
        reason: "policy set policy audit-policy".to_string(),
    }
}

pub(crate) fn fib_status(state: proto::FibRouteState) -> crate::fib_status::FibRuntimeStatus {
    use crate::fib_status::{
        FibNextHops, FibRuntimeState, FibRuntimeStatus, FibStatusText, FibStatusValue,
    };
    use rustbgpd_rib::route::AspaContextId;
    use rustbgpd_wire::Ipv4Prefix;
    let prefix = Prefix::V4(Ipv4Prefix::new("203.0.113.0".parse().unwrap(), 24));
    FibRuntimeStatus::new(
        prefix,
        FibStatusValue {
            table_name: FibStatusText::new("blue"),
            table_id: 100,
            metric: 20,
            protocol: 186,
            next_hop: Some("192.0.2.1".parse().unwrap()),
            next_hops: FibNextHops::Single("192.0.2.1".parse().unwrap()),
            peer: Some("10.0.0.1".parse().unwrap()),
            peer_scope: AspaContextId::DEFAULT,
            state: FibRuntimeState::from_proto_i32(state as i32).expect("fixture state"),
            reason: FibStatusText::new("test"),
            sampling: None,
            detail: None,
        },
    )
}

pub(crate) fn dataplane_route_event(
    event_type: proto::BgpEventType,
    prefix: &str,
    prefix_length: u32,
    peer_address: &str,
) -> proto::BgpEvent {
    let action = match event_type {
        proto::BgpEventType::DataplaneRouteInstalled => "installed",
        proto::BgpEventType::DataplaneRouteWithdrawn => "withdrawn",
        proto::BgpEventType::DataplaneRouteFailed => "failed",
        _ => "unknown",
    };
    proto::BgpEvent {
        timestamp_unix_ms: 123_000,
        category: proto::EventCategory::Dataplane as i32,
        event_type: event_type as i32,
        severity: proto::EventSeverity::Info as i32,
        peer_address: peer_address.to_string(),
        previous_peer_address: String::new(),
        prefix: prefix.to_string(),
        prefix_length,
        afi_safi: if prefix.contains(':') {
            proto::AddressFamily::Ipv6Unicast as i32
        } else {
            proto::AddressFamily::Ipv4Unicast as i32
        },
        summary: format!("dataplane fib route {action} {prefix}/{prefix_length}"),
        target_peer_address: String::new(),
        payload: Some(proto::bgp_event::Payload::DataplaneRoute(
            proto::DataplaneRouteEvent {
                source: "fib".to_string(),
                action: action.to_string(),
                table_name: "blue".to_string(),
                table_id: 100,
                metric: 20,
                prefix: prefix.to_string(),
                prefix_length,
                next_hop: "192.0.2.1".to_string(),
                peer_address: peer_address.to_string(),
                peer_interface: String::new(),
                timestamp_unix_ms: 123_000,
                reason: action.to_string(),
            },
        )),
    }
}

pub(crate) fn blackhole_status(state: proto::BlackholeDiscardState) -> proto::BlackholeDiscard {
    proto::BlackholeDiscard {
        prefix: "198.51.100.1".to_string(),
        prefix_length: 32,
        peer_address: "10.0.0.2".to_string(),
        peer_interface: String::new(),
        state: state as i32,
        reason: "test".to_string(),
    }
}

pub(crate) type OwnedJoin = tokio::task::JoinHandle<Result<(), tonic::Status>>;

/// Run an owned mutation body through the shared executor under a crate-test
/// settlement watchdog. Hands back the owner, so a test can read its
/// pre-effect deadline, plus the watchdog guard and its terminal receiver.
pub(crate) async fn spawn_owned_body<F, Fut>(
    kind: crate::runtime_config_settlement::RuntimeConfigOperationKind,
    body: F,
) -> (
    OwnedJoin,
    crate::runtime_config_settlement::OwnedRuntimeConfigOperation,
    crate::runtime_config_settlement::TestWatchdog,
    std::sync::mpsc::Receiver<i32>,
)
where
    F: FnOnce(crate::runtime_config_settlement::OwnedRuntimeConfigOperation) -> Fut
        + Send
        + 'static,
    Fut: std::future::Future<
            Output = crate::runtime_config_settlement::OwnedRuntimeConfigOutcome<(), tonic::Status>,
        > + Send
        + 'static,
{
    let (watchdog, terminal) =
        crate::runtime_config_settlement::RuntimeConfigSettlementWatchdog::for_crate_test(
            std::time::Duration::from_secs(60),
        );
    let owner = (*watchdog).clone();
    let (operation_tx, operation_rx) = tokio::sync::oneshot::channel();
    let join = tokio::spawn(async move {
        let (context, _attachment) =
            crate::runtime_config_settlement::OwnedRuntimeConfigRequestContext::unary();
        owner
            .execute_owned(
                kind,
                crate::server::RuntimeConfigCoordinator::new(),
                crate::health_probe::DaemonGate::new(),
                context.response_attached(),
                move |operation| {
                    let _ = operation_tx.send(operation.clone());
                    body(operation)
                },
            )
            .await
    });
    let operation = operation_rx.await.expect("owner registered");
    (join, operation, watchdog, terminal)
}

/// Await the owner at exactly `deadline`: unfinished 1 ms earlier, and
/// finished at `deadline` without any further time passing. The outer
/// timeout is only a hang guard for a regression.
pub(crate) async fn settle_exactly_at(
    join: OwnedJoin,
    deadline: tokio::time::Instant,
) -> Result<(), tonic::Status> {
    tokio::time::sleep_until(deadline - std::time::Duration::from_millis(1)).await;
    assert!(!join.is_finished(), "owner ended before its deadline");
    tokio::time::sleep_until(deadline).await;
    let at_deadline = tokio::time::Instant::now();
    let result = tokio::time::timeout(std::time::Duration::from_secs(1), join)
        .await
        .expect("a blocked pre-effect send must end at the pre-effect deadline")
        .expect("owner task completes");
    assert_eq!(tokio::time::Instant::now(), at_deadline);
    result
}

/// A peer-manager queue already holding one filler command, so a further
/// send can only block.
pub(crate) fn full_peer_manager_queue() -> (
    mpsc::Sender<PeerManagerCommand>,
    mpsc::Receiver<PeerManagerCommand>,
) {
    let (tx, rx) = mpsc::channel(1);
    let (reply, _) = tokio::sync::oneshot::channel();
    tx.try_send(PeerManagerCommand::GetPeerGroup {
        name: "filler".to_string(),
        reply,
    })
    .unwrap();
    (tx, rx)
}

/// Only the filler ever reached the peer manager.
pub(crate) fn assert_only_filler_delivered(rx: &mut mpsc::Receiver<PeerManagerCommand>) {
    assert!(matches!(
        rx.try_recv(),
        Ok(PeerManagerCommand::GetPeerGroup { name, .. }) if name == "filler"
    ));
    assert!(rx.try_recv().is_err(), "the owned command was delivered");
}

/// Local ASN of the chains [`installed_rpol_chain`] compiles.
pub(crate) const RPOL_LOCAL_ASN: u32 = 64_500;

/// The chain a config resolve installs from `source`: each member an
/// `.rpol`-backed `NamedPolicy`, compiled with live hit counters.
pub(crate) fn installed_rpol_chain(source: &str, members: &[&str]) -> rustbgpd_policy::PolicyChain {
    installed_rpol_chain_bound(source, members, &[])
}

/// [`installed_rpol_chain`] with live dataset bindings `(name, entries)`.
pub(crate) fn installed_rpol_chain_bound(
    source: &str,
    members: &[&str],
    datasets: &[(&str, &str)],
) -> rustbgpd_policy::PolicyChain {
    let file = rustbgpd_policy::rpol::RpolFile::parse(source).unwrap();
    let declared: std::collections::HashMap<_, _> = file.dataset_decls().collect();
    let mut bindings = rustbgpd_policy::datasets::DatasetBindings::new();
    for (name, entries) in datasets {
        let kind = declared[name];
        bindings.insert(Arc::new(rustbgpd_policy::datasets::DatasetHandle::new(
            name,
            kind,
            rustbgpd_policy::rpol::parse_dataset_text(entries, kind).unwrap(),
        )));
    }
    let mut store = rustbgpd_policy::sets::SetStore::new();
    let chain = rustbgpd_policy::PolicyChain::from_named(
        members
            .iter()
            .map(|name| {
                let mut compiled = file
                    .compile_policy_bound(name, &[], &mut store, &bindings)
                    .unwrap()
                    .unwrap();
                compiled.local_asn = Some(RPOL_LOCAL_ASN);
                rustbgpd_policy::NamedPolicy::from_rpol((*name).to_string(), Arc::new(compiled))
            })
            .collect(),
    );
    let _ = chain.hit_counters();
    chain
}
