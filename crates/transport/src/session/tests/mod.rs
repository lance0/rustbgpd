// Sibling modules reach the session's own submodules with `super::`, which for
// them resolves to `session::tests`. Bind the names they path-qualify here so
// those paths keep resolving to `session::*`.
use super::export::{ExportCandidate, ExportProbeError, ExportWithdrawal};
use super::*;
use super::{export, import_decision_cache, io, shared_group, tcp_ao_key_metadata, writer};
use crate::PeerCommandError;
use bytes::Bytes;
use rustbgpd_fsm::PeerConfig;
use rustbgpd_policy::{
    AsPathRegex, CommunityMatch, NeighborSetMatch, Policy, PolicyAction, PolicyChain,
    PolicyStatement, RouteModifications,
};
use rustbgpd_rib::{AttrSet, SharedWithdrawals};
use rustbgpd_wire::{
    AddPathMode, AddressPrefixOrf, AsPath, AsPathSegment, FlowSpecComponent, FlowSpecPrefix,
    FlowSpecRule, Ipv4NlriEntry, Ipv4Prefix, Ipv6Prefix, Ipv6PrefixOffset, LlgrFamily, Message,
    MplsLabelEntry, NumericMatch, OrfAction, OrfEntries, OrfEntryGroup, OrfMatch, OrfPayload,
    OrfType, Origin, PathAttribute, RawAttribute, RouteDistinguisher, VpnNlri, VpnPrefix,
    WhenToRefresh,
    bgpls::{BgpLsNlri, BgpLsNlriType, decode_bgpls_nlri, decode_bgpls_vpn_nlri},
};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

fn counter_samples(metrics: &BgpMetrics, name: &str) -> Vec<(HashMap<String, String>, f64)> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .map_or_else(Vec::new, |family| {
            family
                .get_metric()
                .iter()
                .map(|metric| {
                    let labels = metric
                        .get_label()
                        .iter()
                        .map(|label| (label.name().to_string(), label.value().to_string()))
                        .collect();
                    (labels, metric.get_counter().get_value())
                })
                .collect()
        })
}

fn assert_zero_counter_sample(
    samples: &[(HashMap<String, String>, f64)],
    expected_labels: &[(&str, &str)],
) {
    let matching: Vec<_> = samples
        .iter()
        .filter(|(labels, _)| {
            expected_labels
                .iter()
                .all(|(name, value)| labels.get(*name).is_some_and(|actual| actual == value))
        })
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "expected one counter sample with labels {expected_labels:?}, got {matching:?}"
    );
    assert!(
        matching[0].1.abs() < f64::EPSILON,
        "new counter child must start at zero"
    );
}

fn exact_export_families() -> [((Afi, Safi), &'static str); 12] {
    [
        ((Afi::Ipv4, Safi::Unicast), "ipv4_unicast"),
        ((Afi::Ipv6, Safi::Unicast), "ipv6_unicast"),
        ((Afi::Ipv4, Safi::FlowSpec), "ipv4_flowspec"),
        ((Afi::Ipv6, Safi::FlowSpec), "ipv6_flowspec"),
        ((Afi::L2Vpn, Safi::Evpn), "l2vpn_evpn"),
        ((Afi::BgpLs, Safi::BgpLs), "linkstate"),
        ((Afi::BgpLs, Safi::BgpLsVpn), "linkstate_vpn"),
        ((Afi::Ipv4, Safi::MplsVpn), "l3vpn_ipv4_unicast"),
        ((Afi::Ipv6, Safi::MplsVpn), "l3vpn_ipv6_unicast"),
        ((Afi::Ipv4, Safi::LabeledUnicast), "ipv4_labeled_unicast"),
        ((Afi::Ipv6, Safi::LabeledUnicast), "ipv6_labeled_unicast"),
        ((Afi::Ipv4, Safi::RtConstrain), "rtc"),
    ]
}

/// The neighbor's `(import_policy_routes_permitted, import_policy_routes_denied)`.
fn import_policy_counts(session: &PeerSession) -> (u64, u64) {
    let counters = &session.config.neighbor_counters;
    (
        counters.import_policy_routes_permitted(),
        counters.import_policy_routes_denied(),
    )
}

fn make_test_session(local_asn: u32, remote_asn: u32) -> PeerSession {
    let mut peer_config = PeerConfig::new(local_asn, remote_asn, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    make_test_session_with_peer_config(peer_config)
}

fn make_test_session_with_peer_config(peer_config: PeerConfig) -> PeerSession {
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    PeerSession::new(
        config, metrics, cmd_rx, rib_tx, None, None, None, None, None, false,
    )
}

fn tcp_ao_deletion_test_fixture() -> (PeerSession, crate::TcpAoSessionDeletion) {
    let retired = crate::TcpAoConfig {
        key: "retired-secret".into(),
        send_id: 1,
        recv_id: 11,
        algorithm: crate::TcpAoAlgorithm::HmacSha256,
        preferred: false,
        deprecated: true,
    };
    let successor = crate::TcpAoConfig {
        key: "successor-secret".into(),
        send_id: 2,
        recv_id: 12,
        algorithm: crate::TcpAoAlgorithm::HmacSha256,
        preferred: true,
        deprecated: false,
    };
    let current_keyring = crate::TcpAoKeyring(vec![retired, successor.clone()]);
    let desired_keyring = crate::TcpAoKeyring(vec![successor]);
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.tcp_ao = Some(current_keyring.clone());
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let generation = crate::TcpAoRotationGeneration::new(2).unwrap();
    let session = PeerSession::new_at_tcp_ao_generation(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::default(),
        crate::TcpAoRotationGeneration::STARTUP,
    );
    let deletion = crate::TcpAoSessionDeletion {
        generation,
        current: crate::TcpAoSessionGeneration {
            generation: crate::TcpAoRotationGeneration::STARTUP,
            active_keyring: Some(current_keyring),
            accepted_owners: Vec::new().into(),
        },
        desired: crate::TcpAoSessionGeneration {
            generation,
            active_keyring: Some(desired_keyring),
            accepted_owners: Vec::new().into(),
        },
    };
    (session, deletion)
}

async fn install_test_tcp_stream(session: &mut PeerSession) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let (_server, _) = accepted.unwrap();
    session.test_install_stream(client.unwrap());
}

fn make_test_session_with_rib(
    local_asn: u32,
    remote_asn: u32,
) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (session, _cmd_tx, rib_rx) = make_test_session_with_channels(local_asn, remote_asn, 64);
    (session, rib_rx)
}

fn make_test_session_with_metrics_and_identity(
    metrics: BgpMetrics,
    session_identity: SessionIdentity,
) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.max_prefixes = Some(10);
    config.max_prefixes_ipv4 = Some(5);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    (
        PeerSession::new_with_identity_and_lifecycle(
            config,
            metrics,
            cmd_rx,
            rib_tx,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            session_identity,
        ),
        rib_rx,
    )
}

fn make_test_session_with_lifecycle(
    metrics: BgpMetrics,
    lifecycle_tx: Option<mpsc::Sender<SessionLifecycleNotification>>,
) -> PeerSession {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    PeerSession::new_with_identity_and_lifecycle(
        config,
        metrics,
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        lifecycle_tx,
        None,
        None,
        false,
        SessionIdentity::default(),
    )
}

fn make_test_session_with_event_source(
    metrics: BgpMetrics,
    event_tx: mpsc::Sender<SessionNotificationEvent>,
) -> PeerSession {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    PeerSession::new_with_identity_and_lifecycle(
        config,
        metrics,
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        Some(event_tx),
        None,
        None,
        None,
        false,
        SessionIdentity::default(),
    )
}

fn session_event_source_drop_value(metrics: &BgpMetrics, kind: &str, reason: &str) -> f64 {
    counter_samples(metrics, "bgp_session_event_source_dropped_total")
        .into_iter()
        .find_map(|(labels, value)| {
            (labels.get("kind").map(String::as_str) == Some(kind)
                && labels.get("reason").map(String::as_str) == Some(reason))
            .then_some(value)
        })
        .expect("preinitialized session event source-drop series")
}

fn assert_session_event_source_drop_value(
    metrics: &BgpMetrics,
    kind: &str,
    reason: &str,
    expected: f64,
) {
    let actual = session_event_source_drop_value(metrics, kind, reason);
    assert!(
        (actual - expected).abs() < f64::EPSILON,
        "expected session event source-drop {kind}/{reason} to equal {expected}, got {actual}"
    );
}

#[tokio::test]
async fn session_event_source_state_change_channel_full_records_one_drop() {
    let metrics = BgpMetrics::new();
    let (tx, _rx) = mpsc::channel(1);
    tx.try_send(SessionLifecycleNotification::StateChanged {
        session_id: 1,
        role: SessionRole::Primary,
        peer_addr: "192.0.2.1".parse().unwrap(),
        peer_asn: None,
        old: Some(SessionState::Idle),
        new: SessionState::Connect,
        teardown_cause: None,
    })
    .unwrap();
    let session = make_test_session_with_lifecycle(metrics.clone(), Some(tx));

    session.try_send_lifecycle_state_changed(Some(SessionState::Idle), SessionState::Connect, None);

    assert_session_event_source_drop_value(&metrics, "state_change", "channel_full", 1.0);
    assert_session_event_source_drop_value(&metrics, "state_change", "channel_closed", 0.0);
}

#[tokio::test]
async fn session_event_source_state_change_channel_closed_records_one_drop() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    let session = make_test_session_with_lifecycle(metrics.clone(), Some(tx));

    session.try_send_lifecycle_state_changed(Some(SessionState::Idle), SessionState::Connect, None);

    assert_session_event_source_drop_value(&metrics, "state_change", "channel_full", 0.0);
    assert_session_event_source_drop_value(&metrics, "state_change", "channel_closed", 1.0);
}

#[tokio::test]
async fn session_event_source_state_change_success_delivers_exact_event_without_drop() {
    let metrics = BgpMetrics::new();
    let (tx, mut rx) = mpsc::channel(1);
    let session = make_test_session_with_lifecycle(metrics.clone(), Some(tx));

    session.try_send_lifecycle_state_changed(Some(SessionState::Idle), SessionState::Connect, None);

    let event = rx.recv().await.expect("StateChanged delivered");
    let SessionLifecycleNotification::StateChanged {
        session_id,
        role,
        peer_addr,
        peer_asn,
        old,
        new,
        teardown_cause,
    } = event;
    assert_eq!(teardown_cause, None);
    assert_eq!(session_id, 0);
    assert_eq!(role, SessionRole::Primary);
    assert_eq!(peer_addr, "10.0.0.2".parse::<IpAddr>().unwrap());
    assert_eq!(peer_asn, None);
    assert_eq!(old, Some(SessionState::Idle));
    assert_eq!(new, SessionState::Connect);
    assert_session_event_source_drop_value(&metrics, "state_change", "channel_full", 0.0);
    assert_session_event_source_drop_value(&metrics, "state_change", "channel_closed", 0.0);
}

#[test]
fn absent_session_event_source_records_no_drop() {
    let metrics = BgpMetrics::new();
    let session = make_test_session_with_lifecycle(metrics.clone(), None);

    session.try_send_lifecycle_state_changed(Some(SessionState::Idle), SessionState::Connect, None);

    assert_session_event_source_drop_value(&metrics, "state_change", "channel_full", 0.0);
    assert_session_event_source_drop_value(&metrics, "state_change", "channel_closed", 0.0);
}

fn test_notification() -> NotificationMessage {
    NotificationMessage {
        code: NotificationCode::Cease,
        subcode: 0,
        data: Bytes::new(),
    }
}

#[test]
fn session_event_source_notification_channel_full_records_one_drop() {
    let metrics = BgpMetrics::new();
    let (tx, _rx) = mpsc::channel(1);
    tx.try_send(SessionNotificationEvent {
        session_id: 1,
        vrf: None,
        peer_interface: None,
        role: SessionRole::Primary,
        peer_addr: "192.0.2.1".parse().unwrap(),
        direction: SessionNotificationDirection::Received,
        code: 6,
        subcode: 0,
        description: "test".to_string(),
        shutdown_reason: None,
        failure_cause: None,
    })
    .unwrap();
    let session = make_test_session_with_event_source(metrics.clone(), tx);

    session.emit_notification_event(
        SessionNotificationDirection::Received,
        &test_notification(),
        None,
    );

    assert_session_event_source_drop_value(&metrics, "notification", "channel_full", 1.0);
    assert_session_event_source_drop_value(&metrics, "notification", "channel_closed", 0.0);
}

#[test]
fn session_event_source_notification_channel_closed_records_one_drop() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    let session = make_test_session_with_event_source(metrics.clone(), tx);

    session.emit_notification_event(
        SessionNotificationDirection::Received,
        &test_notification(),
        None,
    );

    assert_session_event_source_drop_value(&metrics, "notification", "channel_full", 0.0);
    assert_session_event_source_drop_value(&metrics, "notification", "channel_closed", 1.0);
}

#[tokio::test]
async fn session_event_source_notification_success_delivers_without_drop() {
    let metrics = BgpMetrics::new();
    let (tx, mut rx) = mpsc::channel(1);
    let mut session = make_test_session_with_event_source(metrics.clone(), tx);
    session.config.peer_interface = Some("eth0".into());

    session.emit_notification_event(
        SessionNotificationDirection::Received,
        &test_notification(),
        None,
    );

    assert_eq!(
        rx.recv().await.unwrap().peer_interface.as_deref(),
        Some("eth0")
    );
    assert_session_event_source_drop_value(&metrics, "notification", "channel_full", 0.0);
    assert_session_event_source_drop_value(&metrics, "notification", "channel_closed", 0.0);
}

fn make_test_session_with_channels(
    local_asn: u32,
    remote_asn: u32,
    rib_capacity: usize,
) -> (
    PeerSession,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<RibUpdate>,
) {
    let mut peer_config = PeerConfig::new(local_asn, remote_asn, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(rib_capacity);
    (
        PeerSession::new(
            config, metrics, cmd_rx, rib_tx, None, None, None, None, None, false,
        ),
        cmd_tx,
        rib_rx,
    )
}
fn make_test_session_with_rib_and_bmp(
    local_asn: u32,
    remote_asn: u32,
) -> (
    PeerSession,
    mpsc::Receiver<RibUpdate>,
    mpsc::Receiver<BmpEvent>,
) {
    let mut peer_config = PeerConfig::new(local_asn, remote_asn, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (bmp_tx, bmp_rx) = mpsc::channel(16);
    (
        PeerSession::new(
            config,
            metrics,
            cmd_rx,
            rib_tx,
            None,
            None,
            None,
            Some(bmp_tx),
            None,
            false,
        ),
        rib_rx,
        bmp_rx,
    )
}
fn negotiated_session(remote_asn: u32, extended_nexthop: bool) -> NegotiatedSession {
    let mut extended_nexthop_families = HashMap::new();
    if extended_nexthop {
        extended_nexthop_families.insert((Afi::Ipv4, Safi::Unicast), Afi::Ipv6);
    }
    let mut negotiated = NegotiatedSession::default();
    negotiated.peer_asn = remote_asn;
    negotiated.peer_router_id = Ipv4Addr::new(10, 0, 0, 2);
    negotiated.hold_time = 90;
    negotiated.keepalive_interval = 30;
    negotiated.four_octet_as = true;
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast)];
    negotiated.extended_nexthop_families = extended_nexthop_families;
    negotiated
}
fn install_test_negotiated_session(session: &mut PeerSession, negotiated: NegotiatedSession) {
    session.add_path_receive_families = negotiated.add_path_receive_args().1;
    session.negotiated = Some(Arc::new(negotiated));
}

/// Bring only the FSM to Established, ignoring its actions, for tests that
/// feed the read loop after installing negotiated state directly: it hands
/// UPDATE and ROUTE-REFRESH to inbound processing only in Established.
fn enter_test_fsm_established(session: &mut PeerSession) {
    if session.fsm.state() == SessionState::Established {
        return;
    }
    let peer = session.config.peer.clone();
    let remote_asn = if peer.remote_asn == 0 {
        65002
    } else {
        peer.remote_asn
    };
    let mut capabilities: Vec<_> = peer
        .families
        .iter()
        .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
        .collect();
    capabilities.push(Capability::FourOctetAs { asn: remote_asn });
    let mut fsm = Session::new(peer);
    fsm.handle_event(Event::ManualStart);
    fsm.handle_event(Event::TcpConnectionConfirmed);
    fsm.handle_event(Event::OpenReceived(rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: u16::try_from(remote_asn).unwrap_or(23_456),
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities,
    }));
    fsm.handle_event(Event::KeepaliveReceived);
    assert_eq!(fsm.state(), SessionState::Established);
    session.fsm = fsm;
}

fn max_prefix_gauge(metrics: &BgpMetrics, name: &str, peer: &str, scope: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                let has_peer = metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer);
                // The session scope splits into the `family` and `stage` labels.
                let (family, stage) = scope
                    .strip_suffix("_received")
                    .map_or((scope, "accepted"), |family| (family, "received"));
                let has_scope =
                    [("family", family), ("stage", stage)]
                        .iter()
                        .all(|(name, value)| {
                            metric
                                .get_label()
                                .iter()
                                .any(|label| label.name() == *name && label.value() == *value)
                        });
                (has_peer && has_scope).then(|| metric.get_gauge().get_value())
            })
        })
}

fn peer_truth_gauge(metrics: &BgpMetrics, name: &str, peer: &str, interface: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                let has_peer = metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer);
                let has_interface = metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "interface" && label.value() == interface);
                (has_peer && has_interface).then(|| metric.get_gauge().get_value())
            })
        })
}

fn assert_max_prefix_gauge(session: &PeerSession, name: &str, scope: &str, expected: Option<f64>) {
    assert_eq!(
        max_prefix_gauge(&session.metrics, name, &session.peer_label, scope),
        expected,
        "unexpected {name} for {} scope {scope}",
        session.peer_label
    );
}

fn install_enhanced_refresh_session(
    session: &mut PeerSession,
    families: Vec<(Afi, Safi)>,
    graceful_restart: bool,
) {
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = families;
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    if graceful_restart {
        negotiated
            .peer_capabilities
            .push(Capability::GracefulRestart {
                restart_state: false,
                notification: false,
                restart_time: 120,
                families: vec![],
            });
    }
    install_test_negotiated_session(session, negotiated);
    enter_test_fsm_established(session);
}

fn buffer_route_refresh(
    session: &mut PeerSession,
    afi: Afi,
    safi: Safi,
    subtype: RouteRefreshSubtype,
) {
    let encoded = rustbgpd_wire::encode_message(&Message::RouteRefresh(
        RouteRefreshMessage::new_with_subtype(afi, safi, subtype),
    ))
    .unwrap();
    session.read_buf.buf.extend_from_slice(&encoded);
}

fn ipv4_announce(prefix: Ipv4Prefix, path_id: u32, add_path: bool) -> UpdateMessage {
    UpdateMessage::build(
        &[Ipv4NlriEntry { path_id, prefix }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        add_path,
        Ipv4UnicastMode::Body,
    )
}

fn ipv6_announce(prefix: Ipv6Prefix, path_id: u32) -> UpdateMessage {
    UpdateMessage::build(
        &[],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                Afi::Ipv6,
                "2001:db8::2".parse().unwrap(),
                vec![NlriEntry {
                    path_id,
                    prefix: Prefix::V6(prefix),
                }],
            ))),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

/// Drain the session's outbound stream (OPEN, KEEPALIVE, UPDATEs) until the
/// first NOTIFICATION and return it.
async fn read_until_notification(stream: &mut TcpStream) -> NotificationMessage {
    loop {
        if let Message::Notification(notif) = read_single_bgp_message(stream).await {
            return notif;
        }
    }
}

/// RFC 4486 optional Cease/1 data: AFI (2 octets), SAFI (1 octet),
/// upper bound (4 octets).
fn max_prefix_cease_data(afi: Afi, safi: Safi, bound: u32) -> Vec<u8> {
    let mut data = Vec::with_capacity(7);
    data.extend_from_slice(&(afi as u16).to_be_bytes());
    data.push(safi as u8);
    data.extend_from_slice(&bound.to_be_bytes());
    data
}

fn ipv4_withdraw(prefix: Ipv4Prefix, path_id: u32, add_path: bool) -> UpdateMessage {
    UpdateMessage::build(
        &[],
        &[Ipv4NlriEntry { path_id, prefix }],
        &[],
        true,
        add_path,
        Ipv4UnicastMode::Body,
    )
}

fn make_bgpls_route(payload_tag: u8) -> rustbgpd_rib::BgpLsRibRoute {
    let nlri = decode_bgpls_nlri(&[0xfd, 0xe8, 0, 3, 0xaa, 0xbb, payload_tag])
        .expect("fixture BGP-LS NLRI decodes")
        .pop()
        .expect("fixture contains one NLRI");
    rustbgpd_rib::BgpLsRibRoute {
        family: rustbgpd_rib::BgpLsFamily::LinkState,
        nlri,
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}
fn aspa_first_as_update(prefix: Ipv4Prefix, first_asn: u32, four_octet_as: bool) -> UpdateMessage {
    UpdateMessage::build(
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![first_asn, 65010])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        four_octet_as,
        false,
        Ipv4UnicastMode::Body,
    )
}
async fn assert_aspa_first_as_mismatch_withdraws_replacement(
    four_octet_as: bool,
    route_server_member: bool,
) {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.route_server_client = route_server_member;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    let mut negotiated = negotiated_session(65002, false);
    negotiated.four_octet_as = four_octet_as;
    install_test_negotiated_session(&mut session, negotiated);

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session
        .process_update(aspa_first_as_update(prefix, 65002, four_octet_as))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx
        .try_recv()
        .expect("matching first-AS route must reach the RIB")
    else {
        panic!("expected matching first-AS RoutesReceived");
    };
    assert_eq!(announced.len(), 1, "matching first AS remains accepted");
    assert_eq!(session.known_prefix_count(), 1);

    session
        .process_update(aspa_first_as_update(prefix, 65003, four_octet_as))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("mismatched replacement must reach the RIB as a withdrawal")
    else {
        panic!("expected treat-as-withdraw RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "first-AS treat-as-withdraw must not reset the session"
    );
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}
fn configure_scoped_link_local_peer(session: &mut PeerSession) {
    session.peer_ip = IpAddr::V6("fe80::2".parse().unwrap());
    session.config.peer_interface = Some("eth1".to_string());
    session.config.peer_scope_id = Some(7);
    session.link_local_next_hop_scope =
        PeerSession::link_local_next_hop_scope_from_config(&session.config);
}
/// Raw unicast UPDATE with ORIGIN, `AS_PATH` and an `MP_REACH_NLRI` carrying
/// `next_hop` verbatim as its next-hop field, so malformed lengths and
/// values reach the receive path exactly as a peer would send them.
fn raw_unicast_mp_reach_update(afi: Afi, next_hop: &[Ipv6Addr], pad: usize) -> UpdateMessage {
    let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN = IGP
    attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]); // AS_PATH seq [65002]
    let mut mp = vec![0, if afi == Afi::Ipv4 { 1 } else { 2 }, 1];
    let nh_len = next_hop.len() * 16 + pad;
    mp.push(u8::try_from(nh_len).unwrap());
    for address in next_hop {
        mp.extend(address.octets());
    }
    mp.extend(std::iter::repeat_n(0, pad));
    mp.push(0); // reserved
    if afi == Afi::Ipv4 {
        mp.extend([24, 10, 0, 0]); // 10.0.0.0/24
    } else {
        mp.extend([64, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0]); // 2001:db8:1::/64
    }
    attrs.extend([0x80, 14, u8::try_from(mp.len()).unwrap()]);
    attrs.extend(mp);
    UpdateMessage {
        withdrawn_routes: Bytes::new(),
        path_attributes: Bytes::from(attrs),
        nlri: Bytes::new(),
    }
}

fn unicast_prefix(afi: Afi) -> Prefix {
    if afi == Afi::Ipv4 {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24))
    } else {
        Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64))
    }
}

fn make_smet_route(flags: u8) -> rustbgpd_rib::EvpnRibRoute {
    rustbgpd_rib::EvpnRibRoute {
        route: EvpnRoute::Smet(rustbgpd_wire::EvpnSmet {
            rd: "65000:100".parse().unwrap(),
            ethernet_tag: rustbgpd_wire::EthernetTagId(100),
            source_ip: Some("2001:db8::10".parse().unwrap()),
            group_ip: Some("ff3e::1234".parse().unwrap()),
            originator_ip: "192.0.2.10".parse().unwrap(),
            flags,
        }),
        next_hop: "192.0.2.7".parse().unwrap(),
        link_local_next_hop: None,
        peer: PeerId::from_addr("10.0.0.2".parse().unwrap()),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: "10.0.0.2".parse().unwrap(),
        is_stale: false,
        is_llgr_stale: false,
    }
}

fn smet_update(routes: Vec<EvpnRoute>) -> UpdateMessage {
    let sample = make_smet_route(2);
    let mut attrs = sample.attributes.to_vec();
    attrs.push(PathAttribute::MpReachNlri(Box::new(
        rustbgpd_wire::MpReachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop: sample.next_hop,
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: routes,
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        },
    )));
    UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body)
}

pub(super) fn make_route(local_pref: u32) -> Route {
    Route {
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
            PathAttribute::LocalPref(local_pref),
        ]),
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
fn replace_route_attrs(route: &Route, attrs: Vec<PathAttribute>) -> Route {
    Route {
        attributes: AttrSet::new(attrs),
        ..route.clone()
    }
}
fn make_v6_unicast_route(next_hop: Ipv6Addr) -> Route {
    Route {
        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64)),
        next_hop: IpAddr::V6(next_hop),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]),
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
fn make_flowspec_route() -> FlowSpecRoute {
    FlowSpecRoute {
        rule: FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
            ))],
        },
        afi: Afi::Ipv4,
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
    }
}
async fn connected_stream_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), server.unwrap().0)
}
fn notification_gr_open(helper_only: bool) -> rustbgpd_wire::OpenMessage {
    rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: 65002,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: 65002 },
            Capability::GracefulRestart {
                restart_state: false,
                notification: true,
                restart_time: 120,
                families: if helper_only {
                    vec![]
                } else {
                    vec![rustbgpd_wire::GracefulRestartFamily {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        forwarding_preserved: false,
                    }]
                },
            },
        ],
    }
}
async fn establish_test_session(session: &mut PeerSession, remote_asn: u32) {
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: u16::try_from(remote_asn).unwrap_or(23_456),
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: remote_asn },
            ],
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
}
async fn read_single_bgp_message(stream: &mut TcpStream) -> Message {
    let mut header = [0_u8; 19];
    stream.read_exact(&mut header).await.unwrap();
    let msg_len = usize::from(u16::from_be_bytes([header[16], header[17]]));
    let mut body = vec![0_u8; msg_len - header.len()];
    stream.read_exact(&mut body).await.unwrap();
    let mut raw = header.to_vec();
    raw.extend_from_slice(&body);
    let mut buf = Bytes::from(raw);
    rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
}

/// Read one raw BGP message (header + body bytes) off the wire without
/// decoding — for byte-exact comparison against BMP `update_pdu`.
async fn read_single_raw_bgp_message(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0_u8; 19];
    stream.read_exact(&mut header).await.unwrap();
    let msg_len = usize::from(u16::from_be_bytes([header[16], header[17]]));
    let mut body = vec![0_u8; msg_len - header.len()];
    stream.read_exact(&mut body).await.unwrap();
    let mut raw = header.to_vec();
    raw.extend_from_slice(&body);
    raw
}

async fn recv_peer_up_after_export_context(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> RibUpdate {
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerExportContext { .. }
    ));
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerRsControl { .. }
    ));
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerExportEncoder { .. }
    ));
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerExportPolicyCounters { .. }
    ));
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerGracefulRestartContext { .. }
    ));
    // Load-bearing ordering: the peer group must reach the RIB BEFORE
    // `PeerUp` builds the initial Adj-RIB-Out. Otherwise a group-scoped
    // export rule misses that dump, and (ADR-0113) a group-inheriting peer
    // floods its initial feed with no outbound prefix maximum resolved.
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerPolicyContext { .. }
    ));
    let RibUpdate::SetPeerSourceContext {
        peer: source_peer,
        session_id: source_session,
        ..
    } = rib_rx.recv().await.unwrap()
    else {
        panic!("expected accepted source context before PeerUp");
    };
    let update = rib_rx.recv().await.unwrap();
    let RibUpdate::PeerUp {
        peer, session_id, ..
    } = &update
    else {
        panic!("expected PeerUp immediately after source context");
    };
    assert_eq!((*peer, *session_id), (source_peer, source_session));
    update
}

/// Export chain that denies every route advertised to a member of
/// `group`, and permits everything else.
fn deny_export_to_peer_group(group: &str) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: Some(
                NeighborSetMatch {
                    addresses: vec![],
                    remote_asns: vec![],
                    peer_groups: vec![group.to_string()],
                }
                .into(),
            ),
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }])
}

/// Bring one peer to Established against a REAL `RibManager` that already
/// holds one route, and return the prefixes its initial full-table dump
/// announced. The peer's export chain denies everything advertised to
/// peer-group `rs-members`.
async fn initial_dump_announcements(peer_group: Option<&str>) -> Vec<Prefix> {
    let (rib_tx, manager) = spawn_rib_with_one_route().await;
    let config = initial_dump_config(peer_group);
    let mut session = initial_dump_session(config, rib_tx);
    let announced = establish_and_collect_initial_dump(&mut session).await;
    manager.abort();
    announced
}

/// Register one synthetic ingress owner before feeding a real RIB actor.
async fn register_test_source(rib_tx: &mpsc::Sender<RibUpdate>, peer: PeerId, session_id: u64) {
    let (outbound_tx, _outbound_rx) = mpsc::channel(1);
    rib_tx
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
            outbound_tx,
            export_policy: None,
            sendable_families: vec![],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
}

/// A real `RibManager` holding one route from an unrelated peer, so an
/// initial dump has something to carry.
async fn spawn_rib_with_one_route() -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<()>) {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let source = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    register_test_source(&rib_tx, source, 0).await;
    let mut route = make_route(100);
    route.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    route.peer = source;
    route.next_hop = source.addr();
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 9)),
    ]);
    rib_tx
        .send(RibUpdate::RoutesReceived {
            peer: source,
            session_id: 0,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    (rib_tx, manager)
}

/// Transport config for the initial-dump peer (AS 65010) in `peer_group`.
fn initial_dump_config(peer_group: Option<&str>) -> TransportConfig {
    let mut peer_config = PeerConfig::new(65001, 65010, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.peer_group = peer_group.map(str::to_string);
    config
}

/// A session whose export chain denies every route advertised to a member
/// of peer-group `rs-members`.
fn initial_dump_session(config: TransportConfig, rib_tx: mpsc::Sender<RibUpdate>) -> PeerSession {
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        Some(deny_export_to_peer_group("rs-members")),
        None,
        None,
        None,
        false,
    )
}

/// Establish `session` and return the prefixes its initial dump announced.
async fn establish_and_collect_initial_dump(session: &mut PeerSession) -> Vec<Prefix> {
    let (client, _peer_end) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(session, 65010).await;

    // Collect the dump through its End-of-RIB — the marker the RIB always
    // emits for a negotiated family, so an empty result is observed, not
    // assumed from a timeout.
    let mut announced = Vec::new();
    loop {
        let update = tokio::time::timeout(Duration::from_secs(10), session.outbound_rx.recv())
            .await
            .expect("initial table dump must reach the peer's outbound channel")
            .expect("outbound channel must stay open");
        announced.extend(update.announce.iter().map(|route| route.prefix));
        if !update.end_of_rib.is_empty() {
            break;
        }
    }
    announced
}

/// The RIB counts a session's export evaluations into the neighbor's counter
/// block, which the session hands over before `PeerUp`. A replacement session
/// for the neighbor shares that block (the peer manager clones its transport
/// config), so the export totals survive the reset and keep counting.
#[tokio::test]
async fn export_policy_totals_survive_a_session_reset() {
    let (rib_tx, manager) = spawn_rib_with_one_route().await;
    let neighbor = initial_dump_config(None);
    // The first session permits the route; the second, as an rs-members
    // member, denies it.
    for peer_group in [None, Some("rs-members")] {
        let mut config = neighbor.clone();
        config.peer_group = peer_group.map(str::to_string);
        let mut session = initial_dump_session(config, rib_tx.clone());
        establish_and_collect_initial_dump(&mut session).await;
        session.drive_fsm(Event::TcpConnectionFails).await;
        assert_ne!(session.fsm.state(), SessionState::Established);
    }
    let totals = neighbor.neighbor_counters.export_policy().snapshot();
    assert_eq!(
        (
            totals.export_policy_routes_permitted,
            totals.export_policy_routes_denied
        ),
        (1, 1),
        "the second session's denial adds to the first session's permit"
    );
    manager.abort();
}

/// All-empty `OutboundRouteUpdate` for the rib-out BMP tap tests.
fn empty_outbound_update() -> OutboundRouteUpdate {
    OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: None,
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![].into(),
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
    }
}
/// Expect the next BMP event to be a rib-out `RouteMonitoring` and
/// return its PDU bytes, asserting the RFC 8671 marking.
fn expect_rib_out_rm(event: BmpEvent) -> Bytes {
    match event {
        BmpEvent::RouteMonitoring {
            peer_info,
            update_pdu,
        } => {
            assert!(peer_info.is_rib_out, "O flag marking (Adj-RIB-Out)");
            assert!(peer_info.is_post_policy, "L flag marking (post-policy)");
            update_pdu
        }
        other => panic!("expected BMP RouteMonitoring, got {other:?}"),
    }
}

fn tcp_ao_snapshot(good: u64, bad: u64) -> crate::TcpAoInfoSnapshot {
    crate::TcpAoInfoSnapshot {
        has_current_key: true,
        has_rnext_key: true,
        ao_required: true,
        accept_icmps: false,
        current_key: 7,
        rnext_key: 9,
        pkt_good: good,
        pkt_bad: bad,
        pkt_key_not_found: 0,
        pkt_ao_required: 0,
        pkt_dropped_icmp: 0,
        keys: vec![crate::TcpAoKeyState {
            peer: "10.0.0.2".parse().unwrap(),
            prefix_len: 32,
            send_id: 7,
            recv_id: 9,
            algorithm: crate::TcpAoAlgorithm::HmacSha256,
            is_current: true,
            is_rnext: true,
            preferred: false,
            deprecated: false,
            vrf_ifindex: None,
            pkt_good: good,
            pkt_bad: bad,
        }],
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    reason = "test helper keeps multi-key TCP-AO state fixtures readable"
)]
fn tcp_ao_key_state(
    peer: &str,
    prefix_len: u8,
    send_id: u8,
    recv_id: u8,
    is_current: bool,
    is_rnext: bool,
    preferred: bool,
    deprecated: bool,
    pkt_good: u64,
) -> crate::TcpAoKeyState {
    crate::TcpAoKeyState {
        peer: peer.parse().unwrap(),
        prefix_len,
        send_id,
        recv_id,
        algorithm: crate::TcpAoAlgorithm::HmacSha256,
        is_current,
        is_rnext,
        preferred,
        deprecated,
        vrf_ifindex: None,
        pkt_good,
        pkt_bad: 0,
    }
}

async fn tcp_ao_query_test_session() -> PeerSession {
    let mut session = make_test_session(65001, 65002);
    session.config.tcp_ao = Some(
        crate::TcpAoConfig {
            key: "test-secret".into(),
            send_id: 7,
            recv_id: 9,
            algorithm: crate::TcpAoAlgorithm::HmacSha256,
            preferred: true,
            deprecated: false,
        }
        .into(),
    );
    // The test mutates config after construction; production constructors
    // seed this durable bit from config before the session starts.
    session.tcp_ao_protected = true;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let (_server, _) = accepted.unwrap();
    session.test_install_stream(client.unwrap());
    session
}

async fn accepted_query_test_session(tcp_ao_info: Option<crate::TcpAoInfoSnapshot>) -> PeerSession {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "127.0.0.1:179".parse().unwrap());
    assert!(config.tcp_ao.is_none());
    accepted_query_test_session_with_config(config, tcp_ao_info).await
}

async fn accepted_query_test_session_with_config(
    config: TransportConfig,
    tcp_ao_info: Option<crate::TcpAoInfoSnapshot>,
) -> PeerSession {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let (_server, _) = accepted.unwrap();
    accepted_test_session(client.unwrap(), config, tcp_ao_info)
}

fn accepted_test_session(
    stream: TcpStream,
    config: TransportConfig,
    tcp_ao_info: Option<crate::TcpAoInfoSnapshot>,
) -> PeerSession {
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    PeerSession::new_inbound_with_identity_and_lifecycle(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        stream,
        None,
        None,
        None,
        None,
        None,
        false,
        crate::SessionIdentity::default(),
        tcp_ao_info,
        None,
        crate::TcpAoRotationGeneration::STARTUP,
    )
}

/// Build a route-server-style route owned by `source` with a per-source
/// `AS_PATH` so shared-encode grouping cannot merge sources through
/// interned attribute pointers.
fn make_sourced_route(source: Ipv4Addr, prefix: Ipv4Prefix, asn: u32) -> Route {
    Route {
        prefix: Prefix::V4(prefix),
        peer: PeerId::from_addr(IpAddr::V4(source)),
        next_hop: IpAddr::V4(source),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![asn])],
            }),
            PathAttribute::NextHop(source),
        ]),
        ..make_route(100)
    }
}

/// One update-group member session wired to a live loopback stream.
async fn shared_group_member(local_asn: u32) -> (PeerSession, TcpStream) {
    let (mut session, _rib_rx) = make_test_session_with_rib(local_asn, 65002);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    session.config.route_server_client = true;
    (session, server)
}

fn shared_group_envelope(
    session: &PeerSession,
    shared: &Arc<rustbgpd_rib::SharedGroupEncode>,
    excluded_source: Ipv4Addr,
    announce: &Arc<Vec<Route>>,
) -> OutboundRouteUpdate {
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce_source_exclusion = Some(PeerId::from_addr(IpAddr::V4(excluded_source)));
    // Group members share one inventory allocation, as the RIB fans it out.
    update.announce = Arc::clone(announce);
    update.next_hop_override = vec![None; announce.len()].into();
    update.shared_group_encode = Some(Arc::clone(shared));
    update
}

async fn read_announced_prefixes(stream: &mut TcpStream, expected_updates: usize) -> Vec<Prefix> {
    let mut prefixes = Vec::new();
    for _ in 0..expected_updates {
        let Message::Update(message) = read_single_bgp_message(stream).await else {
            panic!("expected UPDATE");
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        prefixes.extend(parsed.announced.iter().map(|nlri| Prefix::V4(nlri.prefix)));
    }
    prefixes.sort_unstable();
    prefixes
}

fn make_vpn_rib_route(label: u32) -> rustbgpd_rib::VpnRibRoute {
    rustbgpd_rib::VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
            prefix: VpnPrefix::v4(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap(),
        },
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
    }
}
fn make_labeled_rib_route(label: u32) -> rustbgpd_rib::LabeledRibRoute {
    rustbgpd_rib::LabeledRibRoute {
        nlri: rustbgpd_wire::LabeledNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            prefix: Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                Ipv4Addr::new(10, 0, 1, 0),
                24,
            )),
        },
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

fn make_rtc_rib_route(local_admin: u16) -> rustbgpd_rib::RtcRibRoute {
    rustbgpd_rib::RtcRibRoute {
        nlri: rustbgpd_wire::RtcNlri::new(
            65002,
            0x0002_FDEA_0000_0000 | u64::from(local_admin),
            96,
        )
        .unwrap(),
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
    }
}

struct ForeignExactExportSnapshot;

impl rustbgpd_rib::ExactExportSnapshot for ForeignExactExportSnapshot {
    fn owner_id(&self) -> u64 {
        u64::MAX
    }

    fn generation(&self) -> u64 {
        0
    }

    fn probe_announcement(
        &self,
        _candidate: rustbgpd_rib::ExactExportCandidate<'_>,
    ) -> Result<rustbgpd_rib::ExactExportResult, rustbgpd_rib::ExactExportError> {
        Err(rustbgpd_rib::ExactExportError::new(
            rustbgpd_rib::ExactExportErrorCode::Encoding,
            "foreign test snapshot",
        ))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Negotiate IPv4+IPv6 unicast on an established fixture session.
fn install_dual_stack_session(session: &mut PeerSession, add_path: bool) {
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    if add_path {
        negotiated
            .add_path_families
            .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    }
    install_test_negotiated_session(session, negotiated);
}

fn v6_prefix(index: u16) -> Ipv6Prefix {
    Ipv6Prefix::new(
        format!("2001:db8:{index:x}::").parse::<Ipv6Addr>().unwrap(),
        64,
    )
}

fn v4_prefix(index: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, index, 0), 24)
}

#[derive(Clone, Copy, Debug)]
enum NonUnicastSafetyLoop {
    AsPath,
    Originator,
}

fn nonunicast_safety_session(
    family: (Afi, Safi),
    add_path: bool,
    trigger: NonUnicastSafetyLoop,
) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let remote_asn = match trigger {
        NonUnicastSafetyLoop::AsPath => 65002,
        NonUnicastSafetyLoop::Originator => 65001,
    };
    let (mut session, rib_rx) = make_test_session_with_rib(65001, remote_asn);
    let mut negotiated = negotiated_session(remote_asn, false);
    negotiated.negotiated_families = vec![family];
    if add_path {
        negotiated
            .add_path_families
            .insert(family, AddPathMode::Both);
    }
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    (session, rib_rx)
}

fn nonunicast_accepted_attrs() -> Vec<PathAttribute> {
    vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
    ]
}

fn nonunicast_safety_attrs(
    session: &PeerSession,
    trigger: NonUnicastSafetyLoop,
) -> Vec<PathAttribute> {
    let mut attrs = vec![PathAttribute::Origin(Origin::Igp)];
    match trigger {
        NonUnicastSafetyLoop::AsPath => attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65001])],
        })),
        NonUnicastSafetyLoop::Originator => {
            attrs.push(PathAttribute::AsPath(AsPath { segments: vec![] }));
            attrs.push(PathAttribute::OriginatorId(
                session.config.peer.local_router_id,
            ));
        }
    }
    attrs
}

fn empty_nonunicast_reach(afi: Afi, safi: Safi, next_hop: IpAddr) -> rustbgpd_wire::MpReachNlri {
    rustbgpd_wire::MpReachNlri {
        afi,
        safi,
        next_hop,
        link_local_next_hop: None,
        announced: vec![],
        flowspec_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
        labeled_announced: vec![],
        vpn_announced: vec![],
        rtc_announced: vec![],
        vpn_flowspec_announced: vec![],
    }
}

fn empty_nonunicast_unreach(afi: Afi, safi: Safi) -> rustbgpd_wire::MpUnreachNlri {
    rustbgpd_wire::MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        labeled_withdrawn: vec![],
        vpn_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    }
}

fn nonunicast_update(
    mut attrs: Vec<PathAttribute>,
    reach: rustbgpd_wire::MpReachNlri,
    unreach: Option<rustbgpd_wire::MpUnreachNlri>,
    add_path: bool,
) -> UpdateMessage {
    attrs.push(PathAttribute::MpReachNlri(Box::new(reach)));
    if let Some(unreach) = unreach {
        attrs.push(PathAttribute::MpUnreachNlri(Box::new(unreach)));
    }
    UpdateMessage::build(&[], &[], &attrs, true, add_path, Ipv4UnicastMode::Body)
}

/// Split a captured wire byte stream into BGP frames as
/// `(message_type, frame_bytes)` pairs, asserting the stream contains
/// no truncated trailing frame.
fn parse_wire_frames(mut wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut frames = Vec::new();
    while !wire.is_empty() {
        assert!(
            wire.len() >= 19,
            "trailing partial BGP header on the wire: {} bytes left",
            wire.len()
        );
        let len = usize::from(u16::from_be_bytes([wire[16], wire[17]]));
        assert!(
            (19..=wire.len()).contains(&len),
            "truncated BGP frame: declared {len}, {} bytes left",
            wire.len()
        );
        frames.push((wire[18], wire[..len].to_vec()));
        wire = &wire[len..];
    }
    frames
}
// ── Inbound ORF ROUTE-REFRESH handling (RFC 5291/5292) ──────────────────
fn orf_rr_with_when(
    when_to_refresh: WhenToRefresh,
    orf_type: OrfType,
    entries: OrfEntries,
) -> RouteRefreshMessage {
    RouteRefreshMessage::new_with_orf(
        Afi::Ipv4,
        Safi::Unicast,
        OrfPayload {
            when_to_refresh,
            groups: vec![OrfEntryGroup { orf_type, entries }],
        },
    )
}
fn orf_rr(orf_type: OrfType, entries: OrfEntries) -> RouteRefreshMessage {
    orf_rr_with_when(WhenToRefresh::Immediate, orf_type, entries)
}
fn orf_rr_with_groups(groups: Vec<OrfEntryGroup>) -> RouteRefreshMessage {
    RouteRefreshMessage::new_with_orf(
        Afi::Ipv4,
        Safi::Unicast,
        OrfPayload {
            when_to_refresh: WhenToRefresh::Immediate,
            groups,
        },
    )
}
fn one_permit_entry() -> OrfEntries {
    OrfEntries::AddressPrefix(vec![AddressPrefixOrf {
        action: OrfAction::Add,
        match_: OrfMatch::Permit,
        sequence: 1,
        min_len: 0,
        max_len: 0,
        prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
    }])
}
#[derive(Debug)]
struct CapturedOrfUpdate {
    afi: Afi,
    safi: Safi,
    when: WhenToRefresh,
    groups: Vec<Vec<AddressPrefixOrf>>,
}
fn drive_inbound_orf(
    session: &mut PeerSession,
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    rr: &RouteRefreshMessage,
) -> (bool, CapturedOrfUpdate) {
    let handled = session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, rr);
    let Ok(RibUpdate::PeerOrfUpdate {
        afi,
        safi,
        when,
        groups,
        ..
    }) = rib_rx.try_recv()
    else {
        panic!("expected RibUpdate::PeerOrfUpdate");
    };
    (
        handled,
        CapturedOrfUpdate {
            afi,
            safi,
            when,
            groups,
        },
    )
}
/// Established, with route refresh and inbound IPv4 unicast ORF negotiated.
fn establish_with_orf(session: &mut PeerSession) {
    let mut neg = negotiated_session(65002, false);
    neg.peer_route_refresh = true;
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    install_test_negotiated_session(session, neg);
    enter_test_fsm_established(session);
}
/// One encoded ROUTE-REFRESH adding a permit entry with `sequence`.
fn orf_pdu(when: WhenToRefresh, sequence: u32) -> Vec<u8> {
    let OrfEntries::AddressPrefix(mut entries) = one_permit_entry() else {
        unreachable!("one_permit_entry is an Address-Prefix list");
    };
    entries[0].sequence = sequence;
    let rr = orf_rr_with_when(
        when,
        OrfType::AddressPrefix,
        OrfEntries::AddressPrefix(entries),
    );
    rustbgpd_wire::encode_message(&Message::RouteRefresh(rr))
        .unwrap()
        .to_vec()
}
// ---------------------------------------------------------------------------
// ADR-0078: inbound transport→RIB backpressure — block, never drop
// ---------------------------------------------------------------------------
fn counter_value(metrics: &BgpMetrics, name: &str, peer: &str) -> f64 {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer)
                    .then(|| metric.get_counter().get_value())
            })
        })
        .unwrap_or(0.0)
}
fn backpressure_test_session(
    rib_capacity: usize,
) -> (PeerSession, mpsc::Receiver<RibUpdate>, BgpMetrics) {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(rib_capacity);
    let session = PeerSession::new(
        config,
        metrics.clone(),
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    (session, rib_rx, metrics)
}
fn sample_update_message() -> bytes::BytesMut {
    let update = rustbgpd_wire::UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    );
    rustbgpd_wire::encode_message(&Message::Update(update)).unwrap()
}
fn placeholder_routes_received() -> RibUpdate {
    RibUpdate::RoutesReceived {
        session_id: 0,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}
/// Drive the held RIB-bound messages as the run loop does: each admission
/// waits for channel capacity, and the parked peer input then resumes.
async fn deliver_held_rib_messages(session: &mut PeerSession) {
    while session.rib_reserve.is_some() {
        let reserved = super::inbound::poll_rib_reserve(
            &mut session.rib_reserve,
            session.rib_backlog.front_mut(),
        )
        .await;
        session.advance_rib_backlog(reserved).await;
    }
}

// ===========================================================================
// Shared-group encode invariant regressions: per-source chunk integrity,
// override alignment under the source sort, live-encoder streaming, and the
// wire-equivalence normalization boundary.
// ===========================================================================

/// Read UPDATEs until `expected_prefixes` announced prefixes were seen and
/// map each prefix to the exact (ordered) attribute list of its UPDATE.
async fn shared_group_read_prefix_attr_map(
    stream: &mut TcpStream,
    expected_prefixes: usize,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut map = std::collections::BTreeMap::new();
    let mut seen = 0_usize;
    while seen < expected_prefixes {
        let msg = tokio::time::timeout(Duration::from_secs(5), read_single_bgp_message(stream))
            .await
            .expect("wire read timed out");
        let Message::Update(message) = msg else {
            panic!("expected UPDATE");
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        let attrs: Vec<String> = parsed
            .attributes
            .iter()
            .map(|attr| format!("{attr:?}"))
            .collect();
        for nlri in &parsed.announced {
            map.insert(nlri.prefix.to_string(), attrs.clone());
            seen += 1;
        }
    }
    map
}

// ---------------------------------------------------------------------
// RFC 7606 revised error handling — treat-as-withdraw / attribute-discard
// ---------------------------------------------------------------------

/// Craft raw attribute bytes: valid `ORIGIN` + `AS_PATH` (65002, 4-octet) +
/// `NEXT_HOP`, followed by `extra`.
fn rfc7606_attr_bytes(extra: &[u8]) -> Vec<u8> {
    let mut attrs = vec![0x40, 1, 1, 0]; // ORIGIN = IGP
    attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xFD, 0xEA]); // AS_PATH seq [65002]
    attrs.extend([0x40, 3, 4, 10, 0, 0, 2]); // NEXT_HOP 10.0.0.2
    attrs.extend_from_slice(extra);
    attrs
}

/// Drain the establishment-time RIB messages (`SetPeerExportContext`, `PeerUp`,
/// ...) so tests observe only what `process_update` produces.
fn rfc7606_drain(rib_rx: &mut mpsc::Receiver<RibUpdate>) {
    while rib_rx.try_recv().is_ok() {}
}

fn rfc7606_update(attr_bytes: Vec<u8>, announced: &[Ipv4Prefix]) -> UpdateMessage {
    let mut nlri = Vec::new();
    rustbgpd_wire::nlri::encode_nlri(announced, &mut nlri);
    UpdateMessage {
        withdrawn_routes: Bytes::new(),
        path_attributes: Bytes::from(attr_bytes),
        nlri: Bytes::from(nlri),
    }
}

/// `bgp_update_malformed_total` value for this session's peer and the
/// given disposition label; 0 when the series does not exist.
fn update_malformed_count(session: &PeerSession, disposition: &str) -> u64 {
    session
        .metrics
        .registry()
        .gather()
        .iter()
        .filter(|f| f.name() == "bgp_update_malformed_total")
        .flat_map(prometheus::proto::MetricFamily::get_metric)
        .filter(|m| {
            m.get_label()
                .iter()
                .any(|l| l.name() == "disposition" && l.value() == disposition)
        })
        .map(|m| {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "Prometheus counters are monotonic non-negative integers exposed as f64"
            )]
            let v = m.get_counter().get_value() as u64;
            v
        })
        .sum()
}

/// Assert the counter recorded exactly one malformed UPDATE, under
/// exactly `disposition` — the sibling dispositions must stay at zero.
fn assert_single_malformed_disposition(session: &PeerSession, disposition: &str) {
    for label in ["attribute_discard", "treat_as_withdraw", "session_reset"] {
        let expected = u64::from(label == disposition);
        assert_eq!(
            update_malformed_count(session, label),
            expected,
            "bgp_update_malformed_total{{disposition=\"{label}\"}}"
        );
    }
}

/// Structurally valid IPv6-unicast `MP_REACH_NLRI` raw attribute:
/// next-hop `2001:db8::1`, then the given NLRI prefix bytes (an empty
/// slice encodes an `MP_REACH` that carries zero NLRI).
fn rfc7606_mp_reach(nlri: &[u8]) -> Vec<u8> {
    let mut attr = vec![0x80, 14, 0]; // optional flags, type, len (patched)
    attr.extend([0, 2, 1, 16]); // AFI=IPv6, SAFI=unicast, NH-Len=16
    attr.extend([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    attr.push(0); // reserved
    attr.extend_from_slice(nlri);
    attr[2] = u8::try_from(attr.len() - 3).expect("attribute fits one length octet");
    attr
}

// ───────────────── LAN-472: rejected-route retention ─────────────────

/// Longhand `PolicyStatement` builder for the retention tests below —
/// only the fields under test vary.
use super::import_decision_cache::ImportDecisionKey as RetentionKey;

fn retention_statement(prefix: Option<Prefix>, action: PolicyAction) -> PolicyStatement {
    PolicyStatement {
        prefix,
        ge: None,
        le: None,
        action,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    }
}

fn retention_session_with_chain(
    chain: Option<PolicyChain>,
    mutate_config: impl FnOnce(&mut TransportConfig),
) -> (PeerSession, BgpMetrics) {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    mutate_config(&mut config);
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        metrics.clone(),
        cmd_rx,
        rib_tx,
        chain,
        None,
        None,
        None,
        None,
        false,
    );
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    (session, metrics)
}

fn retention_update(announce: &[Ipv4Prefix], withdraw: &[Ipv4Prefix]) -> UpdateMessage {
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let announced: Vec<Ipv4NlriEntry> = announce
        .iter()
        .map(|&prefix| Ipv4NlriEntry { path_id: 0, prefix })
        .collect();
    let withdrawn: Vec<Ipv4NlriEntry> = withdraw
        .iter()
        .map(|&prefix| Ipv4NlriEntry { path_id: 0, prefix })
        .collect();
    UpdateMessage::build(
        &announced,
        &withdrawn,
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

fn retention_key(prefix: Ipv4Prefix) -> RetentionKey {
    RetentionKey {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        prefix: Prefix::V4(prefix),
        path_id: 0,
    }
}

fn rejected_route_prototype_builds(session: &PeerSession) -> usize {
    session
        .rejected_route_prototype_builds
        .load(std::sync::atomic::Ordering::Relaxed)
}

#[tokio::test]
async fn real_establishment_shares_fsm_arc_until_transport_finishes_teardown() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.graceful_restart = true;
    session.fsm = Session::new(session.config.peer.clone());
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65002 },
                Capability::GracefulRestart {
                    restart_state: true,
                    notification: true,
                    restart_time: 120,
                    families: vec![rustbgpd_wire::GracefulRestartFamily {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        forwarding_preserved: true,
                    }],
                },
                Capability::LongLivedGracefulRestart(vec![LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                    stale_time: 3600,
                }]),
            ],
        }))
        .await;

    let actions = session.fsm.handle_event(Event::KeepaliveReceived);
    let shared = session.fsm.negotiated_shared().unwrap();
    let shared_ptr = Arc::as_ptr(&shared);
    let legacy = actions
        .iter()
        .find_map(|action| match action {
            Action::SessionEstablished(negotiated) => Some(negotiated.as_ref()),
            _ => None,
        })
        .unwrap();
    assert!(!std::ptr::eq(shared.as_ref(), legacy));
    assert_ne!(
        shared.peer_capabilities.as_ptr(),
        legacy.peer_capabilities.as_ptr()
    );
    assert_ne!(
        shared.negotiated_families.as_ptr(),
        legacy.negotiated_families.as_ptr()
    );
    drop(shared);

    session.execute_actions(actions).await;
    let transport = session.negotiated.as_ref().unwrap();
    assert_eq!(Arc::as_ptr(transport), shared_ptr);
    assert!(std::ptr::eq(
        session.fsm.negotiated().unwrap(),
        transport.as_ref()
    ));
    assert_eq!(Arc::strong_count(transport), 2);
    assert_eq!(session.add_path_receive_families, Vec::<(Afi, Safi)>::new());

    let weak = Arc::downgrade(transport);
    let down_actions = session.fsm.handle_event(Event::TcpConnectionFails);
    assert!(session.fsm.negotiated_shared().is_none());
    let final_owner = session.negotiated.as_ref().unwrap();
    assert_eq!(Arc::strong_count(final_owner), 1);
    assert_eq!(final_owner.peer_asn, 65002);
    assert_eq!(final_owner.peer_router_id, Ipv4Addr::new(10, 0, 0, 2));
    assert!(final_owner.four_octet_as);
    assert!(final_owner.peer_gr_capable);
    assert!(final_owner.peer_llgr_capable);
    assert!(final_owner.peer_notification_gr);
    session.execute_actions(down_actions).await;
    assert!(session.negotiated.is_none());
    assert!(weak.upgrade().is_none());
}

/// The startup roster predates the OPENs. We might have disabled local GR
/// since then, and an IPv4 socket leaves negotiated IPv6 receive-only.
#[tokio::test]
async fn startup_eor_wait_uses_both_opens_before_export_suppression() {
    use rustbgpd_rib::{RibManager, SelectionDeferralConfig, SelectionDeferralWaiterConfig};

    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v6 = (Afi::Ipv6, Safi::Unicast);
    for (local_gr, helper_only) in [(false, true), (false, false), (true, true), (true, false)] {
        let (mut session, mut registration) = make_test_session_with_metrics_and_identity(
            BgpMetrics::new(),
            SessionIdentity::primary(7),
        );
        session.config.peer.graceful_restart = local_gr;
        session.config.peer.families.push(v6);
        session.fsm = Session::new(session.config.peer.clone());
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let mut open = notification_gr_open(helper_only);
        open.capabilities.push(Capability::MultiProtocol {
            afi: v6.0,
            safi: v6.1,
        });
        session.drive_fsm(Event::ManualStart).await;
        session.drive_fsm(Event::OpenReceived(open)).await;
        session.drive_fsm(Event::KeepaliveReceived).await;
        assert_eq!(session.fsm.state(), SessionState::Established);

        let peer = session.rib_peer();
        let source = SelectionDeferralWaiterConfig {
            peer: peer.into(),
            families: vec![v4, v6],
        };
        // Even if our source is excluded, the other neighbor is missing.
        // Its absence must not hold a marker toward a non-helper.
        let missing = SelectionDeferralWaiterConfig {
            peer: PeerId::from_addr("192.0.2.9".parse().unwrap()).into(),
            families: vec![v4, v6],
        };
        let (_tx, rx) = mpsc::channel(1);
        let (_query_tx, queries) = mpsc::channel(1);
        let start = tokio::time::Instant::now();
        let timeout = Duration::from_mins(1);
        let mut rib = RibManager::new(rx, queries, None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout,
                waiters: vec![source.clone()],
            })
            .with_eor_source_wait([source, missing], start, start + timeout);
        while let Ok(update) = registration.try_recv() {
            if let RibUpdate::SetPeerGracefulRestartContext {
                peer_gr_families, ..
            } = &update
            {
                // The peer never offered stale retention for IPv6.
                let listed = (!helper_only).then_some(v4);
                let families: Vec<_> = (peer_gr_families.iter()).map(|f| (f.afi, f.safi)).collect();
                assert_eq!(families, listed.as_slice());
            }
            rib.bench_timed_update(update);
        }
        rib.bench_complete_deferred_registrations();
        let (reply, mut state) = oneshot::channel();
        rib.bench_timed_update(RibUpdate::QueryPeerOutboundState { peer, reply });
        let rows = state.try_recv().unwrap().selection_deferral;
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row.active, local_gr, "{row:?}, helper only: {helper_only}");
        }
        let sent: Vec<_> = std::iter::from_fn(|| session.outbound_rx.try_recv().ok())
            .flat_map(|update| update.end_of_rib)
            .collect();
        assert_eq!(sent.contains(&v4), !local_gr);
        assert_eq!(sent.contains(&v6), !local_gr);
    }
}

#[tokio::test]
async fn restart_context_carries_refresh_and_restart_time() {
    for basic in [false, true] {
        for enhanced in [false, true] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let mut negotiated = negotiated_session(65002, false);
            negotiated.peer_route_refresh = basic;
            negotiated.peer_enhanced_route_refresh = enhanced;
            negotiated.peer_restart_time = 17;
            session
                .execute_actions(vec![Action::SessionEstablished(Box::new(negotiated))])
                .await;
            let context = std::iter::from_fn(|| rib_rx.try_recv().ok()).find_map(|update| {
                if let RibUpdate::SetPeerGracefulRestartContext {
                    peer_enhanced_refresh,
                    peer_restart_time,
                    ..
                } = update
                {
                    Some((peer_enhanced_refresh, peer_restart_time))
                } else {
                    None
                }
            });
            assert_eq!(
                context,
                Some((basic && enhanced, 17)),
                "basic={basic}, enhanced={enhanced}"
            );
        }
    }
}

#[tokio::test]
async fn registration_stages_raw_enhanced_refresh_capability_for_operator_markers() {
    for basic in [false, true] {
        for enhanced in [false, true] {
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let mut negotiated = negotiated_session(65002, false);
            negotiated.peer_route_refresh = basic;
            negotiated.peer_enhanced_route_refresh = enhanced;
            session
                .execute_actions(vec![Action::SessionEstablished(Box::new(negotiated))])
                .await;
            let mut wait_rule = None;
            let mut markers_only = false;
            while let Ok(update) = rib_rx.try_recv() {
                match update {
                    RibUpdate::SetPeerGracefulRestartContext {
                        peer_enhanced_refresh,
                        ..
                    } => wait_rule = Some(peer_enhanced_refresh),
                    RibUpdate::SetPeerEnhancedRouteRefresh { .. } => markers_only = true,
                    RibUpdate::PeerUp { .. } => break,
                    _ => {}
                }
            }
            assert_eq!(
                (wait_rule, markers_only),
                (Some(basic && enhanced), !basic && enhanced),
                "basic={basic}, enhanced={enhanced}"
            );
        }
    }
}

#[tokio::test]
async fn direct_action_fallback_rebuilds_fresh_arc_and_add_path_projection() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut first = negotiated_session(65002, false);
    first
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Receive);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(first))])
        .await;
    let first_arc = session.negotiated.as_ref().unwrap();
    assert_eq!(Arc::strong_count(first_arc), 1);
    assert_eq!(
        session.add_path_receive_families,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
    let first_weak = Arc::downgrade(first_arc);
    session.execute_actions(vec![Action::SessionDown]).await;
    assert!(first_weak.upgrade().is_none());

    let mut second = negotiated_session(65003, false);
    second.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
    second
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Both);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(second))])
        .await;
    let second_arc = session.negotiated.as_ref().unwrap();
    assert_ne!(Arc::as_ptr(second_arc), first_weak.as_ptr());
    assert_eq!(second_arc.peer_asn, 65003);
    assert_eq!(
        second_arc.negotiated_families,
        vec![(Afi::Ipv6, Safi::Unicast)]
    );
    assert_eq!(
        session.add_path_receive_families,
        vec![(Afi::Ipv6, Safi::Unicast)]
    );
}

mod abort_handoff;
mod add_path_rejected_blackhole;
mod admin_reset_retention;
mod authenticated_dial;
mod bmp;
mod collision_hold;
mod control_checkpoint;
mod control_turn;
mod denied_replacements;
mod exact_export;
mod export_policy;
mod export_wire_histories;
mod family_max_prefix;
mod fleet_ingest;
mod forwarding_state;
mod held_route_overtake;
mod import_policy;
mod import_retention_ordering;
mod import_rollback;
mod inbound_update;
mod ingest_budget;
mod initial_eor_limits;
mod interface_down;
mod labeled;
mod link_local_scope;
mod local_revalidation;
mod loop_detection;
mod max_prefix;
mod metrics;
mod mp_reflected_reconnect;
mod mrt_next_hop;
mod next_hop;
mod notification;
mod offline;
mod orf;
mod orf_action_codes;
mod otc;
mod outbound_attrs;
mod outbound_credit;
mod outbound_encode;
mod outbound_flowspec_actions;
mod outbound_pacing;
mod pre_established;
mod prepared_restart;
#[cfg(feature = "history-pages")]
mod reflector_histories;
mod refresh;
mod refresh_protocol;
mod reject_retention;
mod rfc7606;
mod rfc_fixes;
mod rfc_ls_mpls;
mod rfc_messages;
mod rib_park;
mod rpki_aspa;
mod rtc_bgpls;
mod run_loop;
mod session_options;
mod shared_group_encode;
mod shared_group_operator;
mod state_query;
mod tcp_ao;
#[cfg(target_os = "linux")]
mod tcp_liveness;
mod tcp_mss;
mod tcp_nodelay;
mod update_group_wire_parity;
mod vpn;
mod vpn_flowspec;
mod writer_close;

mod recovery;
mod replay;
