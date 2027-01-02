use super::*;
use rustbgpd_telemetry::{LOG_THROTTLE_INTERVAL, LogThrottle};

pub(super) async fn localhost_inbound_stream() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, _) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    (server_stream, client_stream)
}

fn dynamic_tcp_ao_test_manager(protected: bool) -> PeerManager {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut config = make_dynamic_manager_config();
    if protected {
        config.dynamic_neighbors[0].tcp_ao = Some(test_tcp_ao().into());
    }
    PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    )
}

fn dynamic_tcp_ao_snapshot(owner: IpAddr, prefix_len: u8) -> rustbgpd_transport::TcpAoInfoSnapshot {
    rustbgpd_transport::TcpAoInfoSnapshot {
        has_current_key: true,
        has_rnext_key: true,
        ao_required: false,
        accept_icmps: false,
        current_key: 1,
        rnext_key: 1,
        pkt_good: 1,
        pkt_bad: 0,
        pkt_key_not_found: 0,
        pkt_ao_required: 0,
        pkt_dropped_icmp: 0,
        keys: vec![rustbgpd_transport::TcpAoKeyState {
            peer: owner,
            prefix_len,
            send_id: 1,
            recv_id: 1,
            algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
            is_current: true,
            is_rnext: true,
            preferred: false,
            deprecated: false,
            vrf_ifindex: None,
            pkt_good: 1,
            pkt_bad: 0,
        }],
    }
}

async fn assert_dynamic_accept_discarded(
    manager: &mut PeerManager,
    tcp_ao_info: Option<rustbgpd_transport::TcpAoInfoSnapshot>,
    tcp_ao_generation: Option<rustbgpd_transport::TcpAoRotationGeneration>,
) {
    let (server_stream, mut client_stream) = localhost_inbound_stream().await;
    let peer = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    manager
        .handle_inbound(server_stream, sock(peer), tcp_ao_info, tcp_ao_generation)
        .await;

    assert!(
        manager.peers.is_empty(),
        "rejected dynamic accept must not create a managed peer"
    );
    assert_eq!(
        manager.dynamic_peer_count, 0,
        "rejected dynamic accept must not consume an admission slot"
    );
    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut byte))
        .await
        .expect("rejected dynamic accept did not close its TCP stream")
        .expect("read rejected dynamic accept");
    assert_eq!(
        read, 0,
        "rejected dynamic accept must be closed, not parked"
    );
}

/// A protected direct dynamic range must never admit a plaintext accepted
/// child, even if the source address and peer-group policy otherwise match.
#[tokio::test]
async fn dynamic_tcp_ao_range_discards_plaintext_accept_observably() {
    let mut manager = dynamic_tcp_ao_test_manager(true);
    assert_dynamic_accept_discarded(&mut manager, None, None).await;
}

/// A plaintext dynamic range must not inherit an unrelated protected listener
/// child. The accepted socket is discarded instead of being reclassified.
#[tokio::test]
async fn plaintext_dynamic_range_discards_protected_accept_observably() {
    let mut manager = dynamic_tcp_ao_test_manager(false);
    let accepted = dynamic_tcp_ao_snapshot("127.0.0.0".parse().unwrap(), 8);
    assert_dynamic_accept_discarded(
        &mut manager,
        Some(accepted),
        Some(rustbgpd_transport::TcpAoRotationGeneration::STARTUP),
    )
    .await;
}

/// A TCP-AO-protected connection accepted before a key rotation commits (for
/// example while waiting in the listener's parked-connection slot) carries the
/// older `tcp_ao_generation` and must be rejected once `PeerManager` commits
/// the newer generation.
#[tokio::test]
async fn stale_tcp_ao_generation_connection_is_rejected_after_rotation_commits() {
    let mut manager = dynamic_tcp_ao_test_manager(true);
    let old_gen = rustbgpd_transport::TcpAoRotationGeneration::STARTUP;
    let new_gen = old_gen.next().expect("generation advances");
    manager.tcp_ao_generation = new_gen;
    manager.tcp_ao_rotation.applied = new_gen;
    manager.tcp_ao_rotation.desired = new_gen;
    manager.tcp_ao_rotation.phase = rustbgpd_transport::TcpAoRotationPhase::Idle;

    let accepted = dynamic_tcp_ao_snapshot("127.0.0.0".parse().unwrap(), 8);
    assert_dynamic_accept_discarded(&mut manager, Some(accepted), Some(old_gen)).await;
}

/// Listener inspection is necessary but not sufficient: a protected child
/// whose redacted MKT inventory cannot be reconciled to the selected dynamic
/// owner must be closed before a peer or admission slot is created.
#[tokio::test]
async fn dynamic_tcp_ao_range_discards_wrong_owner_inventory_observably() {
    let mut manager = dynamic_tcp_ao_test_manager(true);
    let accepted = dynamic_tcp_ao_snapshot("127.0.0.0".parse().unwrap(), 24);
    assert_dynamic_accept_discarded(
        &mut manager,
        Some(accepted),
        Some(rustbgpd_transport::TcpAoRotationGeneration::STARTUP),
    )
    .await;
}

/// `rbgp doctor` probes the listener from the same host. The drop counts and
/// uses its own throttled line, not the warning that suggests a neighbor.
#[tokio::test(start_paused = true)]
async fn a_connection_from_this_host_has_its_own_throttled_line() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut config = make_dynamic_manager_config();
    config.dynamic_neighbors.clear();
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
        None,
        config,
    );
    for _ in 0..3 {
        let (server_stream, client_stream) = localhost_inbound_stream().await;
        let source = client_stream.local_addr().unwrap();
        mgr.handle_inbound(server_stream, source, None, None).await;
    }
    assert!(mgr.peers.is_empty());
    assert_eq!(inbound_drop_metric(&metrics, "unconfigured"), Some(3.0));
    tokio::time::advance(LOG_THROTTLE_INTERVAL).await;
    assert_eq!(mgr.own_host_log.should_log(), Some(2));
    // A warning would have used this throttle.
    assert_eq!(mgr.unknown_peer_log.should_log(), Some(0));
}

/// Load-bearing unconfigured-source accounting proof (ADR-0120): the
/// pre-existing unmatched-source drop must count under the bounded
/// drop-reason vocabulary even with the limiter disabled (the default).
#[tokio::test]
async fn unmatched_inbound_source_counts_unconfigured_drop() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut config = make_dynamic_manager_config();
    config.dynamic_neighbors.clear();
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        config,
    );

    let (server_stream, client_stream) = localhost_inbound_stream().await;
    mgr.handle_inbound(
        server_stream,
        sock(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
        None,
        None,
    )
    .await;

    assert!(mgr.peers.is_empty());
    assert_eq!(
        inbound_drop_metric(&metrics_view, "unconfigured"),
        Some(1.0)
    );
    drop(client_stream);
}

/// ADR-0120 default-off invariant: without `[inbound_admission]`, rapid
/// re-accept churn from one dynamic source behaves exactly as before —
/// every cycle is admitted and nothing is rate-limited.
#[tokio::test]
async fn inbound_admission_disabled_by_default_admits_rapid_dynamic_reaccepts() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        make_dynamic_manager_config(),
    );

    let churny = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let mut client_streams = Vec::new();
    for cycle in 0..3 {
        let (server_stream, client_stream) = localhost_inbound_stream().await;
        client_streams.push(client_stream);
        mgr.handle_inbound(server_stream, sock(churny), None, None)
            .await;
        assert!(
            mgr.peers.contains_key(&key(churny)),
            "cycle {cycle}: default config must admit every re-accept"
        );
        let session_id = mgr.peers.get(&key(churny)).unwrap().session_id();
        mgr.handle_session_notification(SessionNotification::BackToIdle {
            session_id,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: churny,
        })
        .await;
        assert!(
            mgr.peers.is_empty(),
            "cycle {cycle}: peer should be removed"
        );
    }
    assert_eq!(
        inbound_drop_metric(&metrics_view, "rate_limited"),
        Some(0.0)
    );
    drop(client_streams);
}

/// Load-bearing ADR-0120 enforcement proof: with `[inbound_admission]`
/// enabled at burst 1, a dynamic source's re-accept inside the same v4
/// aggregate is dropped before session spawn and counted, while a static
/// neighbor inside the very same aggregate is exempt by admission path.
#[tokio::test]
async fn enabled_inbound_admission_rate_limits_dynamic_source_but_exempts_static_neighbor() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut config = make_dynamic_manager_config();
    config.inbound_admission = crate::config::InboundAdmissionConfig {
        enabled: true,
        rate_per_minute: 1,
        burst: 1,
        v4_aggregation_len: 24,
        v6_aggregation_len: 64,
        table_capacity: 64,
    };
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        config,
    );

    // First accept consumes the aggregate's whole burst.
    let first_source = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let (server_stream, first_client) = localhost_inbound_stream().await;
    mgr.handle_inbound(server_stream, sock(first_source), None, None)
        .await;
    assert!(
        mgr.peers.contains_key(&key(first_source)),
        "the first accept within burst must be admitted"
    );
    let session_id = mgr.peers.get(&key(first_source)).unwrap().session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: first_source,
    })
    .await;
    assert!(mgr.peers.is_empty());

    // A different host inside the same /24 aggregate shares the empty
    // bucket: dropped before session spawn, counted, logged.
    let second_source = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));
    let (server_stream, second_client) = localhost_inbound_stream().await;
    mgr.handle_inbound(server_stream, sock(second_source), None, None)
        .await;
    assert!(
        mgr.peers.is_empty(),
        "an over-rate source aggregate must not spawn a session"
    );
    assert_eq!(
        inbound_drop_metric(&metrics_view, "rate_limited"),
        Some(1.0)
    );
    assert_dynamic_neighbor_capacity(&metrics_view, 0.0, 100.0, 100.0, 0.0);

    // A statically configured neighbor inside the very same exhausted
    // aggregate is exempt: its inbound takes the static path and never
    // consults the limiter.
    let static_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 20));
    insert_test_managed_peer_with_asn(
        &mut mgr,
        static_addr,
        65002,
        acking_policy_handle(static_addr, SessionState::Established),
        false,
    );
    let (server_stream, static_client) = localhost_inbound_stream().await;
    mgr.handle_inbound(server_stream, sock(static_addr), None, None)
        .await;
    assert!(
        mgr.peers.contains_key(&key(static_addr)),
        "static neighbor must survive its inbound untouched"
    );
    assert_eq!(
        inbound_drop_metric(&metrics_view, "rate_limited"),
        Some(1.0),
        "the static path must not consult the ADR-0120 limiter"
    );

    drop(first_client);
    drop(second_client);
    drop(static_client);
}

#[tokio::test]
async fn dynamic_inbound_peer_records_most_specific_accepted_range() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut config = make_dynamic_manager_config();
    config.peer_groups.insert(
        "narrow-members".to_string(),
        crate::config::PeerGroupConfig {
            families: vec!["ipv4_unicast".to_string()],
            ..Default::default()
        },
    );
    config.dynamic_neighbors = vec![
        crate::config::DynamicNeighborConfig {
            prefix: "127.0.0.9/16".to_string(),
            peer_group: "ix-members".to_string(),
            remote_asn: 0,
            description: Some("wide".to_string()),
            tcp_ao: None,
            bfd: None,
        },
        crate::config::DynamicNeighborConfig {
            prefix: "127.0.0.9/24".to_string(),
            peer_group: "narrow-members".to_string(),
            remote_asn: 0,
            description: Some("narrow".to_string()),
            tcp_ao: None,
            bfd: None,
        },
    ];
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        config,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    let peer_addr = remote_addr.ip();

    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;

    let managed = mgr.peers.get(&key(peer_addr)).unwrap();
    assert!(managed.is_dynamic);
    assert_eq!(managed.peer_group.as_deref(), Some("narrow-members"));
    let accepted = managed
        .accepted_dynamic_range
        .as_ref()
        .expect("dynamic peer should record accepted range");
    assert_eq!(accepted.addr, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)));
    assert_eq!(accepted.prefix_len, 24);
    assert_eq!(accepted.peer_group, "narrow-members");
    assert_eq!(
        managed.transport_config.accepted_dynamic_range.as_ref(),
        Some(accepted)
    );

    mgr.delete_dynamic_range("127.0.0.9/24").unwrap();
    let current_match = mgr
        .match_dynamic_range(peer_addr)
        .expect("covering /16 remains in the live matcher");
    assert_eq!(current_match.prefix_len, 16);
    assert_eq!(current_match.peer_group, "ix-members");

    let managed = mgr.peers.get(&key(peer_addr)).unwrap();
    assert_eq!(
        managed.transport_config.accepted_dynamic_range,
        managed.accepted_dynamic_range
    );
    let snapshot = super::snapshot::build_peer_info(&key(peer_addr), managed, None, false);
    assert_eq!(
        snapshot.accepted_dynamic_range,
        Some(DynamicRangeTarget {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            prefix_len: 24,
            peer_group: "narrow-members".to_string(),
        }),
        "snapshot provenance stays pinned to the accepted /24 after the live matcher falls back to /16"
    );

    drop(client_stream);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "fresh-start regression keeps dynamic config, accepted metadata, manager retention, and session preflight together"
)]
async fn fresh_dynamic_tcp_ao_inbound_seeds_selected_owner_keyring_for_manager_and_session() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut config = make_dynamic_manager_config();
    let current = test_tcp_ao();
    let successor = crate::config::TcpAoConfig {
        key: "fresh-start-successor".to_string(),
        send_id: 2,
        recv_id: 2,
        algorithm: "hmac(sha256)".to_string(),
        preferred: false,
        deprecated: false,
    };
    config.dynamic_neighbors[0].tcp_ao = Some(crate::config::TcpAoKeyringConfig(vec![
        current.clone(),
        successor,
    ]));
    let mut manager = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let client = client.unwrap();
    let (server, remote_addr) = accepted.unwrap();
    let peer_addr = remote_addr.ip();
    let owner_peer: IpAddr = "127.0.0.0".parse().unwrap();
    let key_state = |send_id, is_selected| rustbgpd_transport::TcpAoKeyState {
        peer: owner_peer,
        prefix_len: 8,
        send_id,
        recv_id: send_id,
        algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
        is_current: is_selected,
        is_rnext: is_selected,
        preferred: false,
        deprecated: false,
        vrf_ifindex: None,
        pkt_good: u64::from(is_selected),
        pkt_bad: 0,
    };
    manager
        .handle_inbound(
            server,
            sock(peer_addr),
            Some(rustbgpd_transport::TcpAoInfoSnapshot {
                has_current_key: true,
                has_rnext_key: true,
                ao_required: false,
                accept_icmps: false,
                current_key: 1,
                rnext_key: 1,
                pkt_good: 1,
                pkt_bad: 0,
                pkt_key_not_found: 0,
                pkt_ao_required: 0,
                pkt_dropped_icmp: 0,
                keys: vec![key_state(1, true), key_state(2, false)],
            }),
            Some(rustbgpd_transport::TcpAoRotationGeneration::STARTUP),
        )
        .await;

    let peer_key = key(peer_addr);
    let dynamic_peer = manager
        .peers
        .get(&peer_key)
        .expect("fresh protected dynamic peer must be created");
    let current_keyring = dynamic_peer
        .transport_config
        .tcp_ao
        .clone()
        .expect("ManagedPeer must retain the explicit direct-range keyring");
    assert_eq!(current_keyring.0.len(), 2);
    let commands = dynamic_peer.handle().commands_sender();
    let mut desired_keyring = current_keyring.clone();
    desired_keyring.0[0].deprecated = true;
    desired_keyring.0[1].preferred = true;
    let selected_owner = rustbgpd_transport::listener::TcpAoSelectedOwner {
        owner: rustbgpd_transport::TcpAoListenerOwnerKind::Dynamic,
        peer: owner_peer,
        prefix_len: 8,
    };
    let desired = rustbgpd_transport::TcpAoSessionSelection {
        generation: rustbgpd_transport::TcpAoRotationGeneration::new(2).unwrap(),
        active_keyring: Some(desired_keyring.clone()),
        accepted_owners: vec![rustbgpd_transport::TcpAoRotationOwner {
            owner: rustbgpd_transport::TcpAoListenerOwnerKind::Dynamic,
            peer: owner_peer,
            prefix_len: 8,
            keyring: desired_keyring,
        }]
        .into(),
        accepted_selected_owner: Some(selected_owner),
    };
    let (reply, response) = oneshot::channel();
    commands
        .send(rustbgpd_transport::PeerCommand::PreflightTcpAoSelection {
            desired: Box::new(desired),
            reply,
        })
        .await
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err()
        .to_string();
    // The test stream is deliberately plaintext, so low-level kernel
    // preflight fails. Reaching that boundary proves PeerSession received the
    // same selected-owner keyring; without seeding it fails earlier with
    // "lacks its current selected-owner keyring".
    assert!(
        error.contains("failed to preflight exact TCP-AO selection inventory"),
        "PeerSession did not retain the fresh-start direct-range keyring: {error}"
    );
    assert!(!error.contains("lacks its current selected-owner keyring"));

    manager.peers[&peer_key]
        .handle()
        .abort_for_transport_safety();
    drop(client);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "queued-accept regression keeps stale config, staged listener metadata, and manager rotation truth together"
)]
async fn queued_dynamic_selection_accept_reconciles_metadata_and_rotation_status() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut config = make_dynamic_manager_config();
    config.dynamic_neighbors[0].tcp_ao = Some(crate::config::TcpAoKeyringConfig(vec![
        test_tcp_ao(),
        crate::config::TcpAoConfig {
            key: "queued-selection-successor".to_string(),
            send_id: 2,
            recv_id: 2,
            algorithm: "hmac(sha256)".to_string(),
            preferred: false,
            deprecated: false,
        },
    ]));
    let mut manager = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );

    // Model an accept queued by the listener after its desired-generation
    // selection snapshot was staged but before PeerManager installed the new
    // config snapshot. The direct-owner secrets and key identities still come
    // exclusively from the old current config; only redacted selection
    // metadata is reconciled from the already-validated accepted socket.
    let desired_generation = rustbgpd_transport::TcpAoRotationGeneration::STARTUP
        .next()
        .unwrap();
    let selection_status = TcpAoRotationStatus {
        desired: desired_generation,
        applied: rustbgpd_transport::TcpAoRotationGeneration::STARTUP,
        phase: rustbgpd_transport::TcpAoRotationPhase::Selecting,
        last_error: None,
    };
    manager.tcp_ao_rotation = selection_status.clone();
    let mut expected_keyring = manager.dynamic_ranges[0].tcp_ao.clone().unwrap();
    expected_keyring.0[1].preferred = true;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let client = client.unwrap();
    let (server, remote_addr) = accepted.unwrap();
    let peer_addr = remote_addr.ip();
    let owner_peer: IpAddr = "127.0.0.0".parse().unwrap();
    let key_state =
        |peer, prefix_len, send_id, preferred, is_selected| rustbgpd_transport::TcpAoKeyState {
            peer,
            prefix_len,
            send_id,
            recv_id: send_id,
            algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
            is_current: is_selected,
            is_rnext: is_selected,
            preferred,
            deprecated: false,
            vrf_ifindex: None,
            pkt_good: u64::from(is_selected),
            pkt_bad: 0,
        };
    manager
        .handle_inbound(
            server,
            sock(peer_addr),
            Some(rustbgpd_transport::TcpAoInfoSnapshot {
                has_current_key: true,
                has_rnext_key: true,
                ao_required: false,
                accept_icmps: false,
                current_key: 2,
                rnext_key: 2,
                pkt_good: 1,
                pkt_bad: 0,
                pkt_key_not_found: 0,
                pkt_ao_required: 0,
                pkt_dropped_icmp: 0,
                keys: vec![
                    // A covering owner with the same key identity must not
                    // influence the explicit /8 owner's local metadata.
                    key_state("0.0.0.0".parse().unwrap(), 0, 2, false, false),
                    key_state(owner_peer, 8, 1, false, false),
                    key_state(owner_peer, 8, 2, true, true),
                ],
            }),
            Some(desired_generation),
        )
        .await;

    let peer_key = key(peer_addr);
    let accepted_peer = manager
        .peers
        .get(&peer_key)
        .expect("queued desired-generation dynamic peer must be created");
    assert_eq!(
        accepted_peer.transport_config.tcp_ao.as_ref(),
        Some(&expected_keyring),
        "accepted selection metadata must update the configured direct-owner keyring without replacing its secrets"
    );
    assert_eq!(
        accepted_peer.tcp_ao_rotation, selection_status,
        "a desired-generation accept must retain the in-progress global rotation truth"
    );

    accepted_peer.handle().abort_for_transport_safety();
    drop(client);
}

#[tokio::test]
async fn inbound_link_local_is_not_accepted_as_dynamic_peer() {
    // ADR-0069: a link-local inbound that matches no configured scoped peer must
    // be dropped, not promoted to a dynamic peer. Dynamic peers are keyed by
    // bare address (`PeerKey::new(ip, None, None)`), so accepting a `fe80::` source
    // would create an unscoped link-local peer and re-introduce the RFC 4007
    // scope ambiguity that scoped static peers exist to remove. The dynamic
    // range below covers `fe80::/10`, so without the guard this inbound would
    // succeed — the guard must reject it first.
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut config = make_dynamic_manager_config();
    config.dynamic_neighbors = vec![crate::config::DynamicNeighborConfig {
        prefix: "fe80::/10".to_string(),
        peer_group: "ix-members".to_string(),
        remote_asn: 0,
        description: Some("ll-auto".to_string()),
        tcp_ao: None,
        bfd: None,
    }];
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        config,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, _remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();

    let link_local: IpAddr = "fe80::1".parse().unwrap();
    mgr.handle_inbound(server_stream, sock(link_local), None, None)
        .await;

    assert_eq!(
        mgr.dynamic_peer_count, 0,
        "link-local inbound must not create a dynamic peer"
    );
    assert!(
        mgr.peers.is_empty(),
        "link-local inbound must not be added to the peer table"
    );

    drop(client_stream);
}

#[tokio::test]
async fn dynamic_peer_auto_removal_drains_pending_inbound_candidate() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let primary = Arc::new(FakePeerCounters::default());
    let pending = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Established,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary,
        ),
        false,
    );
    mgr.peers.get_mut(&key(peer_addr)).unwrap().is_dynamic = true;
    mgr.dynamic_peer_count = 1;
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            pending.clone(),
        ),
        2,
    );

    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;

    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 0);
    assert!(mgr.peers.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert!(mgr.peer_key_for_session(1).is_none());
    assert!(mgr.peer_key_for_session(2).is_none());
}

#[tokio::test]
async fn dead_lettered_pending_survives_dynamic_peer_auto_removal_and_re_establish() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        make_dynamic_manager_config(),
    );

    // First incarnation: accept the dynamic peer, then mark it as
    // carrying both unfired hot-apply flags. We set the flags
    // directly on the ManagedPeer rather than driving a path that
    // sets them — the regression covered here is the BackToIdle
    // → handle_inbound carry, not the flag-setting paths (which
    // are covered by `pending_refresh_re_arms_when_peer_still_not_established`).
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    let peer_addr = remote_addr.ip();

    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;
    assert_eq!(mgr.dynamic_peer_count, 1);

    let managed = mgr.peers.get_mut(&key(peer_addr)).unwrap();
    managed.pending_refresh = true;
    managed.pending_export_apply = true;

    // Tear down — peer auto-removes, flags should land in the
    // dead-letter side table rather than evaporating.
    let session_id = mgr.peers.get(&key(peer_addr)).unwrap().session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert!(mgr.peers.is_empty());
    let dead = mgr
        .dead_lettered_pending
        .get(&peer_addr)
        .cloned()
        .expect("dead-lettered pending entry should exist after auto-removal");
    assert!(dead.refresh, "pending_refresh should be carried");
    assert!(dead.export_apply, "pending_export_apply should be carried");
    drop(client_stream);

    // Second incarnation at the same address: the new ManagedPeer
    // must inherit the dead-lettered flags, and the side-table
    // entry must drain.
    let next_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let next_listener_addr = next_listener.local_addr().unwrap();
    let next_client =
        tokio::spawn(async move { TcpStream::connect(next_listener_addr).await.unwrap() });
    let (server2, remote_addr2) = next_listener.accept().await.unwrap();
    let next_client_stream = next_client.await.unwrap();
    let peer_addr2 = remote_addr2.ip();
    // Both incarnations bind LOCALHOST so the IpAddr key (the unit
    // we dead-letter on) is identical even though the ephemeral
    // TCP port differs. Pin the precondition explicitly so any
    // future change that diverges the bind address gets caught.
    assert_eq!(
        peer_addr2, peer_addr,
        "test relies on both incarnations sharing an IpAddr key"
    );

    mgr.handle_inbound(server2, sock(peer_addr2), None, None)
        .await;

    let managed2 = mgr.peers.get(&key(peer_addr2)).expect("re-established");
    assert!(
        managed2.pending_refresh,
        "new ManagedPeer must inherit pending_refresh from dead-letter table"
    );
    assert!(
        managed2.pending_export_apply,
        "new ManagedPeer must inherit pending_export_apply from dead-letter table"
    );
    assert!(
        !mgr.dead_lettered_pending.contains_key(&peer_addr2),
        "dead-letter entry must drain on restore"
    );
    drop(next_client_stream);
}

#[tokio::test]
async fn dead_lettered_gshut_survives_dynamic_peer_auto_removal_and_re_establish() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        make_dynamic_manager_config(),
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    let peer_addr = remote_addr.ip();

    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;
    assert_eq!(mgr.dynamic_peer_count, 1);
    mgr.peers
        .get_mut(&key(peer_addr))
        .expect("dynamic peer present")
        .advertise_graceful_shutdown = true;

    let session_id = mgr.peers.get(&key(peer_addr)).unwrap().session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;
    assert!(mgr.peers.is_empty());
    let dead = mgr
        .dead_lettered_pending
        .get(&peer_addr)
        .cloned()
        .expect("GShut-only dead-letter entry should be preserved");
    assert!(
        dead.graceful_shutdown,
        "GShut toggle should be carried even when no pending policy flags exist"
    );
    assert!(!dead.refresh);
    assert!(!dead.export_apply);
    drop(client_stream);

    let next_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let next_listener_addr = next_listener.local_addr().unwrap();
    let next_client =
        tokio::spawn(async move { TcpStream::connect(next_listener_addr).await.unwrap() });
    let (server2, remote_addr2) = next_listener.accept().await.unwrap();
    let next_client_stream = next_client.await.unwrap();
    let peer_addr2 = remote_addr2.ip();
    assert_eq!(
        peer_addr2, peer_addr,
        "test relies on both incarnations sharing an IpAddr key"
    );

    mgr.handle_inbound(server2, sock(peer_addr2), None, None)
        .await;

    let managed2 = mgr.peers.get(&key(peer_addr2)).expect("re-established");
    assert!(
        managed2.advertise_graceful_shutdown,
        "new dynamic ManagedPeer must inherit advertise_graceful_shutdown"
    );
    assert!(
        !managed2.pending_refresh && !managed2.pending_export_apply,
        "GShut-only restore must not synthesize policy retry flags"
    );
    assert!(
        !mgr.dead_lettered_pending.contains_key(&peer_addr2),
        "dead-letter entry must drain on restore"
    );
    drop(next_client_stream);
}

/// A static neighbor that had the address in between ends the mark saved for
/// the dynamic neighbor: its next session starts without `GRACEFUL_SHUTDOWN`.
/// (`dead_lettered_gshut_survives_dynamic_peer_auto_removal_and_re_establish`
/// is the case without one.)
#[tokio::test]
async fn a_deleted_static_neighbor_ends_a_dead_lettered_graceful_shutdown() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    mgr.runtime_create_peer(Box::new(
        rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
            address: Some(peer_addr),
            interface: None,
            remote_asn: 65099,
            remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
            description: Some("test-peer".to_string()),
            peer_group: None,
            local_address: None,
            local_asn: None,
            local_asn_mode: None,
            session_options: rustbgpd_transport::SessionOptions::default(),
            hold_time: None,
            min_hold_time: None,
            send_hold_time: None,
            max_prefixes: None,
            max_prefix_restart_seconds: None,
            remove_private_as: None,
            discard_path_attributes: None,
            local_role: None,
            families: None,
            required_families: None,
            route_server_client: None,
            per_client_best: None,
            strict_role: None,
            add_path: None,
        },
    ))
    .await
    .unwrap();
    assert!(mgr.dead_lettered_pending[&peer_addr].graceful_shutdown);
    mgr.delete_peer_runtime(key(peer_addr), true).await.unwrap();
    assert!(mgr.dead_lettered_pending_order.is_empty());

    let (returned, _client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_eq!(returned, peer_addr);
    assert_no_dead_lettered_intent(&mgr, peer_addr);
}

/// A later start failure undoes the static deletion. It must not free a
/// slot in the dynamic intent queue or change which entry is oldest.
#[tokio::test]
async fn a_failed_static_removal_preserves_dynamic_intent_until_commit() {
    use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
    use crate::peer_manager::generation::ReloadGenerationOutcome;

    let mut mgr = dynamic_test_manager();
    let (tx, rx) = mpsc::channel(64);
    mgr.rib_tx = tx;
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, mpsc::channel(4).1, None, None, BgpMetrics::new()).run(),
    );
    let (addr, client) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
    drop(client);

    let before = mgr.current_config.clone();
    let mut prior = before.clone();
    prior
        .neighbors
        .push(toml::from_str(&format!("address = \"{addr}\"\nremote_asn = 65099\n")).unwrap());
    mgr.current_config = prior.clone();
    mgr.add_peer(make_config(addr, 65099)).await.unwrap();
    let mut next = before.clone();
    next.neighbors
        .push(toml::from_str("address = \"127.0.0.2\"\nremote_asn = 65098\n").unwrap());
    for fail in [true, false] {
        let actions = plan_reload_peer_actions(&prior, &next).unwrap();
        mgr.fail_next_peer_start = fail;
        let outcome = Box::pin(mgr.apply_reload_generation(
            next.clone(),
            actions,
            PreparedDatasetGeneration::default(),
        ))
        .await;
        if fail {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
                "{outcome:?}"
            );
            assert!(mgr.peers.contains_key(&key(addr)));
            assert!(mgr.dead_lettered_pending[&addr].graceful_shutdown);
            assert_eq!(mgr.dead_lettered_pending_order.front(), Some(&addr));
        } else {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
            assert!(mgr.dead_lettered_pending_order.is_empty());
            let (returned, _stream) = accept_loopback_dynamic(&mut mgr).await;
            assert_no_dead_lettered_intent(&mgr, returned);
        }
    }
    rib.abort();
}

/// A transaction can still be undone after its delete, when it fails, is
/// aborted or is not confirmed in time. Only its commit ends the intent.
#[tokio::test]
async fn an_undone_static_delete_keeps_dead_lettered_intent_in_place() {
    use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    for end in ["failed apply", "aborted trial", "commit", "return on trial"] {
        let mut mgr = dynamic_test_manager();
        let (addr, client) = accept_loopback_dynamic(&mut mgr).await;
        set_all_dead_lettered_intent(&mut mgr, addr);
        remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
        drop(client);
        let later = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
        let saved = mgr.dead_lettered_pending[&addr].clone();
        mgr.dead_lettered_pending.insert(later, saved.clone());
        mgr.dead_lettered_pending_order.push_back(later);

        let without = mgr.current_config.clone();
        let mut with_static = without.clone();
        let neighbor = format!("address = \"{addr}\"\nremote_asn = 65099\n");
        with_static
            .neighbors
            .push(toml::from_str(&neighbor).unwrap());
        mgr.current_config = with_static.clone();
        mgr.add_peer(make_config(addr, 65099)).await.unwrap();

        let trial = mgr
            .configured_owner_publication(Publication::Begin)
            .await
            .unwrap();
        mgr.stage_transaction_config(without, Full).await.unwrap();
        mgr.delete_peer_runtime(key(addr), false).await.unwrap();
        if end != "failed apply" {
            mgr.finish_snapshot_stage();
        }
        if end == "return on trial" {
            let (returned, _client) = accept_loopback_dynamic(&mut mgr).await;
            assert_no_dead_lettered_intent(&mgr, returned);
            // What this session leaves behind is its own.
            set_all_dead_lettered_intent(&mut mgr, addr);
            remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
            Box::pin(mgr.finish_limit_trial(trial, false)).await;
            let (returned, _client) = accept_loopback_dynamic(&mut mgr).await;
            assert_all_dead_lettered_intent(&mgr, returned);
            continue;
        }
        let undone = end != "commit";
        if end == "aborted trial" {
            mgr.stage_transaction_config(with_static, FullRestore)
                .await
                .unwrap();
        }
        if undone {
            mgr.add_peer(make_config(addr, 65099)).await.unwrap();
            mgr.finish_snapshot_stage();
        }
        Box::pin(mgr.finish_limit_trial(trial, undone)).await;
        if undone {
            assert_eq!(mgr.dead_lettered_pending_order, [addr, later], "{end}");
            assert_eq!(mgr.dead_lettered_pending[&addr], saved, "{end}");
        } else {
            assert_eq!(mgr.dead_lettered_pending_order, [later], "{end}");
            let (returned, _client) = accept_loopback_dynamic(&mut mgr).await;
            assert_no_dead_lettered_intent(&mgr, returned);
        }
    }
}

/// Taking back the add of a static neighbor puts things back as they were: the
/// mark saved for the dynamic neighbor stays, whichever edit is undone.
#[tokio::test]
async fn an_undone_static_add_keeps_a_dead_lettered_graceful_shutdown() {
    use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    for undo in ["failed apply", "aborted trial", "failed reload"] {
        let mut mgr = dynamic_test_manager();
        let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
        set_all_dead_lettered_intent(&mut mgr, peer_addr);
        remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
        drop(client_stream);

        let before = mgr.current_config.clone();
        let mut with_static = before.clone();
        let neighbor = format!("address = \"{peer_addr}\"\nremote_asn = 65099\n");
        with_static
            .neighbors
            .push(toml::from_str(&neighbor).unwrap());
        if undo != "failed reload" {
            mgr.configured_owner_publication(Publication::Begin)
                .await
                .unwrap();
            mgr.stage_transaction_config(with_static, Full)
                .await
                .unwrap();
        }
        mgr.add_peer(make_config(peer_addr, 65099)).await.unwrap();
        if undo == "aborted trial" {
            mgr.finish_snapshot_stage();
            mgr.stage_transaction_config(before, FullRestore)
                .await
                .unwrap();
        }
        if undo == "failed reload" {
            mgr.unwind_added_neighbor(key(peer_addr)).await;
        } else {
            mgr.delete_peer_runtime(key(peer_addr), false)
                .await
                .unwrap();
        }
        mgr.finish_snapshot_stage();

        let (returned, _client_stream) = accept_loopback_dynamic(&mut mgr).await;
        assert_eq!(returned, peer_addr, "{undo}");
        assert_all_dead_lettered_intent(&mgr, peer_addr);
    }
}

/// A changed static neighbor whose rebuild fails is removed for good. Its
/// removal ends the intent dead-lettered for a dynamic neighbor at the same
/// address, so a later reconnect starts without it.
#[tokio::test]
async fn a_failed_changed_peer_replacement_ends_dead_lettered_intent() {
    use rustbgpd_api::peer_types::{
        PeerReconcileAuthority, PeerReconcileEffect, ReconcileFailureKind,
    };

    let (mut mgr, addr) = dead_lettered_dynamic_peer_under_static_neighbor().await;
    let peer = key(addr);
    let mut changed = make_config(addr, 65099);
    changed.hold_time = Some(30);
    mgr.fail_next_peer_start = true;
    let result = Box::pin(mgr.reconcile_peers(Vec::new(), Vec::new(), vec![changed])).await;

    assert!(!mgr.fail_next_peer_start);
    assert!(!mgr.peers.contains_key(&peer));
    assert_eq!(result.authority, PeerReconcileAuthority::Known);
    assert_eq!(result.failures.len(), 1);
    assert_eq!(result.failures[0].kind, ReconcileFailureKind::ChangeAdd);
    assert_eq!(
        result.effects,
        [PeerReconcileEffect::RemovedForFailedReplacement(peer)]
    );
    assert!(
        !mgr.dead_lettered_pending.contains_key(&addr),
        "the failed replacement ends the dead-lettered intent"
    );

    let mut partial = mgr.current_config.clone();
    partial
        .neighbors
        .retain(|neighbor| neighbor.address.parse::<IpAddr>() != Ok(addr));
    mgr.replace_current_config(partial);
    let (returned, _client) = accept_loopback_dynamic(&mut mgr).await;
    assert_eq!(returned, addr);
    assert_no_dead_lettered_intent(&mgr, addr);
}

/// A changed static neighbor that is rebuilt in place still configures the
/// address, so it keeps the intent dead-lettered there.
#[tokio::test]
async fn a_completed_changed_peer_replacement_keeps_dead_lettered_intent() {
    use rustbgpd_api::peer_types::{PeerReconcileAuthority, PeerReconcileEffect};

    let (mut mgr, addr) = dead_lettered_dynamic_peer_under_static_neighbor().await;
    let peer = key(addr);
    let saved = mgr.dead_lettered_pending[&addr].clone();
    let mut changed = make_config(addr, 65099);
    changed.hold_time = Some(30);
    let result = Box::pin(mgr.reconcile_peers(Vec::new(), Vec::new(), vec![changed])).await;

    assert_eq!(result.authority, PeerReconcileAuthority::Known);
    assert_eq!(result.failures, []);
    assert_eq!(
        result.effects,
        [PeerReconcileEffect::Replaced(peer.clone())]
    );
    assert!(mgr.peers.contains_key(&peer));
    assert_eq!(mgr.dead_lettered_pending[&addr], saved);
}

/// An all-peers graceful-shutdown clear also clears the intent dead-lettered
/// for a dynamic neighbor between sessions, so its reconnect, which reads
/// the dead letter when it spawns the new session, does not bring
/// `GRACEFUL_SHUTDOWN` back. Mutation-red: clearing only the managed peers
/// restores the intent on the reconnect.
#[tokio::test]
async fn an_all_peers_gshut_clear_reaches_a_dead_lettered_dynamic_neighbor() {
    let mut mgr = dynamic_test_manager();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    let peer_addr = remote_addr.ip();
    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;
    mgr.peers
        .get_mut(&key(peer_addr))
        .expect("dynamic peer present")
        .advertise_graceful_shutdown = true;
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;
    assert!(mgr.peers.is_empty());
    assert!(mgr.dead_lettered_pending[&peer_addr].graceful_shutdown);
    drop(client_stream);

    mgr.set_graceful_shutdown(None, false).await.unwrap();

    let next_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let next_listener_addr = next_listener.local_addr().unwrap();
    let next_client =
        tokio::spawn(async move { TcpStream::connect(next_listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = next_listener.accept().await.unwrap();
    let next_client_stream = next_client.await.unwrap();
    assert_eq!(
        remote_addr.ip(),
        peer_addr,
        "both sessions share one address"
    );
    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;
    assert!(
        !mgr.peers[&key(peer_addr)].advertise_graceful_shutdown,
        "the reconnect must not restore a cleared intent"
    );
    drop(next_client_stream);
}

/// An all-peers graceful-shutdown set also sets the intent on a dynamic
/// neighbor's dead-letter entry, so a neighbor that was between sessions
/// when the operator drained every peer reconnects advertising
/// `GRACEFUL_SHUTDOWN`. Mutation-red: setting only the managed peers lets
/// the reconnect come back undrained.
#[tokio::test]
async fn an_all_peers_gshut_set_reaches_a_dead_lettered_dynamic_neighbor() {
    let mut mgr = dynamic_test_manager();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    let peer_addr = remote_addr.ip();
    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;
    // An unfired Route Refresh is what dead-letters this neighbor; it has
    // no graceful-shutdown intent of its own.
    mgr.peers
        .get_mut(&key(peer_addr))
        .expect("dynamic peer present")
        .pending_refresh = true;
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;
    assert!(mgr.peers.is_empty());
    assert!(!mgr.dead_lettered_pending[&peer_addr].graceful_shutdown);
    drop(client_stream);

    mgr.set_graceful_shutdown(None, true).await.unwrap();

    let next_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let next_listener_addr = next_listener.local_addr().unwrap();
    let next_client =
        tokio::spawn(async move { TcpStream::connect(next_listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = next_listener.accept().await.unwrap();
    let next_client_stream = next_client.await.unwrap();
    assert_eq!(
        remote_addr.ip(),
        peer_addr,
        "both sessions share one address"
    );
    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;
    assert!(
        mgr.peers[&key(peer_addr)].advertise_graceful_shutdown,
        "the reconnect must take the all-peers set"
    );
    drop(next_client_stream);
}

#[tokio::test]
async fn dead_lettered_pending_over_cap_evicts_oldest_entry() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut config = make_dynamic_manager_config();
    config.global.dynamic_neighbor_limit = Some(2);
    let mut mgr = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
        None,
        config,
    );
    let counters = Arc::new(FakePeerCounters::default());
    let first = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let second = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let third = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));

    for addr in [first, second, third] {
        insert_test_managed_peer(
            &mut mgr,
            addr,
            fake_peer_handle(addr, SessionState::Established, None, counters.clone()),
            true,
        );
        let (_, _, managed) = mgr.peers.remove(&key(addr)).unwrap().into_parts();
        mgr.dead_letter_pending_for(addr, &managed);
    }

    assert!(
        !mgr.dead_lettered_pending.contains_key(&first),
        "oldest pending entry should be evicted at cap"
    );
    assert!(
        mgr.dead_lettered_pending.contains_key(&second),
        "newer pending entry should be retained"
    );
    assert!(
        mgr.dead_lettered_pending.contains_key(&third),
        "newly inserted pending entry should be retained"
    );
}

async fn accept_loopback_dynamic(mgr: &mut PeerManager) -> (IpAddr, TcpStream) {
    let (server_stream, client_stream) = localhost_inbound_stream().await;
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;
    assert!(
        mgr.peers.contains_key(&key(peer_addr)),
        "loopback dynamic peer must be admitted"
    );
    (peer_addr, client_stream)
}

async fn dead_lettered_dynamic_peer_under_static_neighbor() -> (PeerManager, IpAddr) {
    let mut mgr = dynamic_test_manager();
    let (addr, client) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
    drop(client);
    let mut config = mgr.current_config.clone();
    config
        .neighbors
        .push(toml::from_str(&format!("address = \"{addr}\"\nremote_asn = 65099\n")).unwrap());
    mgr.current_config = config;
    mgr.add_peer(make_config(addr, 65099)).await.unwrap();
    assert!(mgr.dead_lettered_pending.contains_key(&addr));
    (mgr, addr)
}

fn set_all_dead_lettered_intent(mgr: &mut PeerManager, peer_addr: IpAddr) {
    let managed = mgr.peers.get_mut(&key(peer_addr)).expect("dynamic peer");
    managed.pending_refresh = true;
    managed.pending_export_apply = true;
    managed.advertise_graceful_shutdown = true;
}

async fn remove_dynamic_peer_to_dead_letter(mgr: &mut PeerManager, peer_addr: IpAddr) {
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;
    assert!(!mgr.peers.contains_key(&key(peer_addr)));
}

fn assert_no_dead_lettered_intent(mgr: &PeerManager, peer_addr: IpAddr) {
    let managed = mgr.peers.get(&key(peer_addr)).expect("re-established peer");
    assert!(!managed.pending_refresh);
    assert!(!managed.pending_export_apply);
    assert!(!managed.advertise_graceful_shutdown);
}

fn assert_all_dead_lettered_intent(mgr: &PeerManager, peer_addr: IpAddr) {
    let managed = mgr.peers.get(&key(peer_addr)).expect("re-established peer");
    assert!(managed.pending_refresh);
    assert!(managed.pending_export_apply);
    assert!(managed.advertise_graceful_shutdown);
}

#[tokio::test]
async fn dead_lettered_intent_does_not_follow_a_replacement_range_after_down() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    mgr.add_dynamic_range(
        "127.0.0.0/8".to_string(),
        "ix-members".to_string(),
        65002,
        None,
    )
    .unwrap();
    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_no_dead_lettered_intent(&mgr, peer_addr);
    drop(next_client_stream);
}

#[tokio::test]
async fn dead_lettered_intent_does_not_follow_a_replacement_range_after_delete() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);

    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    mgr.add_dynamic_range(
        "127.0.0.0/8".to_string(),
        "ix-members".to_string(),
        65002,
        None,
    )
    .unwrap();
    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_no_dead_lettered_intent(&mgr, peer_addr);
    drop(next_client_stream);
}

#[tokio::test]
async fn same_range_reconnect_restores_all_dead_lettered_intent() {
    let mut mgr = dynamic_test_manager();
    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    mgr.add_dynamic_range(
        "127.0.0.0/8".to_string(),
        "ix-members".to_string(),
        65002,
        None,
    )
    .unwrap();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_all_dead_lettered_intent(&mgr, peer_addr);
    assert!(!mgr.dead_lettered_pending.contains_key(&peer_addr));
    drop(next_client_stream);
}

#[tokio::test]
async fn range_setting_reload_keeps_dead_lettered_intent() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    let mut reloaded = mgr.current_config.clone();
    reloaded.dynamic_neighbors[0].description = Some("edited range".to_string());
    mgr.replace_current_config(reloaded);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);

    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_all_dead_lettered_intent(&mgr, peer_addr);
    assert!(!mgr.dead_lettered_pending.contains_key(&peer_addr));
    drop(next_client_stream);
}

/// Admission reopens at snapshot commit. The first reconnect cannot wait
/// for the controller to finish publishing owners and settling limits.
#[tokio::test]
async fn reconnect_as_soon_as_rollback_reopens_the_wide_range() {
    use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    let mut mgr = dynamic_test_manager();
    let (addr, client) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
    drop(client);

    let wide = mgr.current_config.clone();
    let mut candidate = wide.clone();
    let mut narrow = wide.dynamic_neighbors[0].clone();
    narrow.prefix = "127.0.0.0/24".into();
    candidate.dynamic_neighbors.push(narrow);
    let (reply, begun) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::ConfiguredOwnerPublication {
            operation: Publication::Begin,
            reply,
        }),
    )
    .await;
    let trial = begun.await.unwrap().unwrap();
    mgr.stage_transaction_config(candidate, Full).await.unwrap();
    mgr.finish_snapshot_stage();
    let (_, client) = accept_loopback_dynamic(&mut mgr).await;
    assert_no_dead_lettered_intent(&mgr, addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
    drop(client);

    mgr.stage_transaction_config(wide, FullRestore)
        .await
        .unwrap();
    let (reply, committed) = oneshot::channel();
    let _ = Box::pin(mgr.dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }))
        .await;
    committed.await.unwrap().unwrap();
    let (_, first) = accept_loopback_dynamic(&mut mgr).await;
    assert_all_dead_lettered_intent(&mgr, addr);
    // The first restored session can drop before the controller settles.
    remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
    drop(first);
    let (_, _client) = accept_loopback_dynamic(&mut mgr).await;
    assert_all_dead_lettered_intent(&mgr, addr);
    Box::pin(mgr.finish_limit_trial(trial, true)).await;
    assert_all_dead_lettered_intent(&mgr, addr);
    assert!(mgr.dead_lettered_pending.is_empty());
}

/// The restored range still has to own the saved work. Rollback must not
/// hand a different range's connection the marked entry.
#[tokio::test]
async fn rollback_restore_keeps_saved_work_for_its_own_range_only() {
    use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    let mut mgr = dynamic_test_manager();
    let (addr, client) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, addr).await;
    drop(client);

    let wide = mgr.current_config.clone();
    let trial = mgr
        .configured_owner_publication(Publication::Begin)
        .await
        .unwrap();
    mgr.stage_transaction_config(wide.clone(), Full)
        .await
        .unwrap();
    mgr.finish_snapshot_stage();
    // Mark the saved work as the trial's deletion; it belongs to the /8.
    mgr.end_dead_lettered_pending(&key(addr));

    let mut narrower = wide.clone();
    narrower.dynamic_neighbors[0].prefix = "127.0.0.0/24".into();
    mgr.stage_transaction_config(narrower, FullRestore)
        .await
        .unwrap();
    let (reply, committed) = oneshot::channel();
    let _ = Box::pin(mgr.dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }))
        .await;
    committed.await.unwrap().unwrap();
    let (_, _client) = accept_loopback_dynamic(&mut mgr).await;
    assert_no_dead_lettered_intent(&mgr, addr);
    Box::pin(mgr.finish_limit_trial(trial, true)).await;
}

#[tokio::test]
async fn nested_range_does_not_inherit_dead_lettered_intent() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    mgr.add_dynamic_range(
        "127.0.0.0/24".to_string(),
        "ix-members".to_string(),
        0,
        None,
    )
    .unwrap();
    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_no_dead_lettered_intent(&mgr, peer_addr);
    assert_eq!(
        mgr.peers[&key(peer_addr)]
            .accepted_dynamic_range
            .as_ref()
            .map(|range| range.prefix_len),
        Some(24)
    );
    drop(next_client_stream);
}

#[tokio::test]
async fn reload_moving_range_to_another_group_does_not_inherit_dead_lettered_intent() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    let mut reloaded = mgr.current_config.clone();
    let other = reloaded.peer_groups["ix-members"].clone();
    reloaded.peer_groups.insert("other".to_string(), other);
    reloaded.dynamic_neighbors[0].peer_group = "other".to_string();
    mgr.replace_current_config(reloaded);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);

    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_no_dead_lettered_intent(&mgr, peer_addr);
    assert_eq!(
        mgr.peers[&key(peer_addr)]
            .accepted_dynamic_range
            .as_ref()
            .map(|range| range.peer_group.as_str()),
        Some("other")
    );
    assert_eq!(
        mgr.peers[&key(peer_addr)].peer_group.as_deref(),
        Some("other")
    );
    drop(next_client_stream);
}

#[tokio::test]
async fn all_peers_gshut_clear_reaches_a_held_entry_across_range_replacement() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    mgr.set_graceful_shutdown(None, false).await.unwrap();
    mgr.add_dynamic_range("127.0.0.0/8".to_string(), "ix-members".to_string(), 0, None)
        .unwrap();
    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    let managed = mgr.peers.get(&key(peer_addr)).expect("re-established peer");
    assert!(!managed.advertise_graceful_shutdown);
    assert!(managed.pending_refresh);
    assert!(managed.pending_export_apply);
    assert!(!mgr.dead_lettered_pending.contains_key(&peer_addr));
    drop(next_client_stream);
}

#[tokio::test]
async fn staged_range_removal_rollback_keeps_dead_lettered_intent() {
    let mut mgr = dynamic_test_manager();
    let (peer_addr, client_stream) = accept_loopback_dynamic(&mut mgr).await;
    set_all_dead_lettered_intent(&mut mgr, peer_addr);
    remove_dynamic_peer_to_dead_letter(&mut mgr, peer_addr).await;
    drop(client_stream);

    let prior = mgr.current_config.clone();
    let mut staged = prior.clone();
    staged.dynamic_neighbors.clear();
    mgr.replace_current_config(staged);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    assert!(mgr.dead_lettered_pending.contains_key(&peer_addr));

    mgr.replace_current_config(prior);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let (_peer_addr, next_client_stream) = accept_loopback_dynamic(&mut mgr).await;
    assert_all_dead_lettered_intent(&mgr, peer_addr);
    assert!(!mgr.dead_lettered_pending.contains_key(&peer_addr));
    drop(next_client_stream);
}

// ── NOTIFICATION reconnect backoff on the inbound path ───────────────

/// Commands observed by [`backoff_session_handle`].
#[derive(Default)]
pub(super) struct BackoffSessionCounters {
    shutdown: AtomicU32,
    collision_dump: AtomicU32,
    activate: AtomicU32,
    /// `notification_idle_failures` carried by the last promotion.
    promoted_with: AtomicU32,
}

/// A session that reports `state` with the given NOTIFICATION streak and
/// pending reconnect wait.
pub(super) fn backoff_session_handle(
    peer_addr: IpAddr,
    state: SessionState,
    notification_idle_failures: u32,
    reconnect_in_secs: u64,
    counters: Arc<BackoffSessionCounters>,
) -> PeerHandle {
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        notification_idle_failures,
                        reconnect_in_secs,
                        ..policy_test_peer_state(peer_addr, state)
                    });
                }
                PeerCommand::ClaimCollisionPromotion { reply } => {
                    let _ = reply.send(true);
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::ActivateMaxPrefixMetrics {
                    notification_idle_failures,
                    reply,
                } => {
                    counters.activate.fetch_add(1, Ordering::SeqCst);
                    counters
                        .promoted_with
                        .store(notification_idle_failures, Ordering::SeqCst);
                    let _ = reply.send(());
                }
                PeerCommand::CollisionDumpUnlessEstablished { reply, .. } => {
                    let _ = reply.send(Ok(true));
                    counters.collision_dump.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::CollisionDump => {
                    counters.collision_dump.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::Shutdown => {
                    counters.shutdown.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(tx, task)
}

fn backoff_test_manager(
    primary_failures: u32,
    reconnect_in_secs: u64,
) -> (PeerManager, Arc<BackoffSessionCounters>) {
    let mut mgr = test_peer_manager();
    // The helper-inserted primary is session 1; keep a replacement distinct.
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(BackoffSessionCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        65002,
        backoff_session_handle(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            SessionState::Idle,
            primary_failures,
            reconnect_in_secs,
            primary.clone(),
        ),
        false,
    );
    (mgr, primary)
}

/// RFC 4271 §8.2.2: after two consecutive NOTIFICATION teardowns the Idle
/// session's escalated wait also holds the neighbor's inbound connections.
#[tokio::test]
async fn escalated_notification_backoff_drops_static_inbound_and_counts_it() {
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (mut mgr, primary) = backoff_test_manager(2, 60);
    let (server, mut client) = localhost_inbound_stream().await;
    let remote = server.peer_addr().unwrap();

    mgr.handle_inbound(server, remote, None, None).await;

    let managed = &mgr.peers[&key(peer_addr)];
    assert_eq!(
        managed.session_id(),
        1,
        "the waiting session must not be replaced"
    );
    assert!(managed.pending_inbound.is_none());
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(
        inbound_drop_metric(&mgr.metrics, "notification_backoff"),
        Some(1.0)
    );
    let mut byte = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0,
        "the held connection is closed without an OPEN"
    );
}

/// The first NOTIFICATION teardown keeps immediate inbound recovery, and a
/// streak whose wait has already run out holds nothing. Either way the real
/// replacement session starts with the streak it replaces.
#[tokio::test]
async fn inbound_outside_escalated_backoff_is_accepted_and_keeps_the_streak() {
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for (failures, reconnect_in_secs) in [(0, 0), (1, 30), (3, 0)] {
        let (mut mgr, primary) = backoff_test_manager(failures, reconnect_in_secs);
        let (server, _client) = localhost_inbound_stream().await;
        let remote = server.peer_addr().unwrap();

        mgr.handle_inbound(server, remote, None, None).await;

        assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 1);
        assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
        let managed = &mgr.peers[&key(peer_addr)];
        assert_ne!(
            managed.session_id(),
            1,
            "streak {failures}: inbound must replace the session"
        );
        let replacement = managed.handle().query_state().await.unwrap();
        assert_eq!(replacement.notification_idle_failures, failures);
        assert_eq!(
            inbound_drop_metric(&mgr.metrics, "notification_backoff"),
            Some(0.0)
        );
    }
}

/// A pending candidate is not promoted over a primary that is waiting out an
/// escalated NOTIFICATION backoff, whether the candidate's OPEN is resolved or
/// the primary reports `BackToIdle` first.
#[tokio::test]
async fn escalated_notification_backoff_drops_pending_candidate() {
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for via_back_to_idle in [false, true] {
        let (mut mgr, primary) = backoff_test_manager(2, 60);
        let candidate = Arc::new(BackoffSessionCounters::default());
        attach_test_pending_inbound(
            &mut mgr,
            peer_addr,
            backoff_session_handle(
                peer_addr,
                SessionState::OpenConfirm,
                0,
                0,
                candidate.clone(),
            ),
            2,
        );

        let notification = if via_back_to_idle {
            SessionNotification::BackToIdle {
                session_id: 1,
                role: rustbgpd_transport::SessionRole::Primary,
                peer_addr,
            }
        } else {
            SessionNotification::OpenReceived {
                session_id: 2,
                role: rustbgpd_transport::SessionRole::InboundCandidate,
                peer_addr,
                remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
                peer_asn: 65002,
                graceful_restart: false,
            }
        };
        mgr.handle_session_notification(notification).await;

        let managed = &mgr.peers[&key(peer_addr)];
        assert_eq!(managed.session_id(), 1, "BackToIdle={via_back_to_idle}");
        assert!(managed.pending_inbound.is_none());
        assert_eq!(candidate.activate.load(Ordering::SeqCst), 0);
        assert_eq!(candidate.collision_dump.load(Ordering::SeqCst), 1);
        assert_eq!(candidate.shutdown.load(Ordering::SeqCst), 0);
        assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
        assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
        assert_eq!(
            inbound_drop_metric(&mgr.metrics, "notification_backoff"),
            Some(1.0)
        );
    }
}

/// Below the hold threshold a candidate is promoted over the Idle primary and
/// inherits its streak.
#[tokio::test]
async fn promoted_candidate_inherits_the_primary_notification_streak() {
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for via_back_to_idle in [false, true] {
        let (mut mgr, primary) = backoff_test_manager(1, 30);
        let candidate = Arc::new(BackoffSessionCounters::default());
        attach_test_pending_inbound(
            &mut mgr,
            peer_addr,
            backoff_session_handle(
                peer_addr,
                SessionState::OpenConfirm,
                0,
                0,
                candidate.clone(),
            ),
            2,
        );
        let notification = if via_back_to_idle {
            SessionNotification::BackToIdle {
                session_id: 1,
                role: rustbgpd_transport::SessionRole::Primary,
                peer_addr,
            }
        } else {
            SessionNotification::OpenReceived {
                session_id: 2,
                role: rustbgpd_transport::SessionRole::InboundCandidate,
                peer_addr,
                remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
                peer_asn: 65002,
                graceful_restart: false,
            }
        };
        mgr.handle_session_notification(notification).await;

        assert_eq!(mgr.peers[&key(peer_addr)].session_id(), 2);
        assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 1);
        assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
        assert_eq!(candidate.activate.load(Ordering::SeqCst), 1);
        assert_eq!(
            candidate.promoted_with.load(Ordering::SeqCst),
            1,
            "BackToIdle={via_back_to_idle}"
        );
    }
}

/// When the Idle primary's state query times out after its `BackToIdle`, its
/// NOTIFICATION streak and reconnect wait are unknown. The pending candidate
/// is dropped rather than promoted with streak 0, which could bypass an
/// escalated wait.
#[tokio::test(start_paused = true)]
async fn back_to_idle_with_timed_out_primary_query_drops_pending_candidate() {
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut mgr = test_peer_manager();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        stalled_policy_query_handle(),
        false,
    );
    let candidate = Arc::new(BackoffSessionCounters::default());
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        backoff_session_handle(
            peer_addr,
            SessionState::OpenConfirm,
            0,
            0,
            candidate.clone(),
        ),
        2,
    );

    let started = tokio::time::Instant::now();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;
    assert_eq!(
        started.elapsed(),
        PEER_QUERY_TIMEOUT,
        "the unanswered query costs its own short bound, and the candidate then stops at once"
    );

    let managed = &mgr.peers[&key(peer_addr)];
    assert_eq!(
        managed.session_id(),
        1,
        "the unqueried primary keeps ownership"
    );
    assert!(managed.pending_inbound.is_none());
    assert_eq!(candidate.activate.load(Ordering::SeqCst), 0);
    assert_eq!(candidate.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(candidate.shutdown.load(Ordering::SeqCst), 0);
}

/// Inbound drops a remote can repeat at will log one line per interval:
/// five drops of each class in one interval emit one line, and the next
/// line carries the other four as `suppressed`. Every drop is still
/// counted. Red proof: logging each drop of a class leaves its throttle
/// untouched, so its next line reports none suppressed.
#[tokio::test(start_paused = true)]
async fn repeated_inbound_drop_logs_are_throttled() {
    type Throttle = fn(&mut PeerManager) -> &mut LogThrottle;
    let unknown = sock(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let link_local = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        179,
        0,
        7,
    ));
    let in_range = sock(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)));
    let cases: [(SocketAddr, &str, Throttle); 3] = [
        (unknown, "unconfigured", |mgr| &mut mgr.unknown_peer_log),
        (link_local, "unconfigured", |mgr| {
            &mut mgr.link_local_unmatched_log
        }),
        (in_range, "dynamic_limit", |mgr| &mut mgr.dynamic_limit_log),
    ];
    for (peer_addr, reason, throttle) in cases {
        let mut mgr = dynamic_test_manager();
        mgr.dynamic_neighbor_limit = 0;
        let metrics = mgr.metrics.clone();
        let started = tokio::time::Instant::now();
        for _ in 0..5 {
            let (server_stream, _client_stream) = localhost_inbound_stream().await;
            mgr.handle_inbound(server_stream, peer_addr, None, None)
                .await;
        }
        assert!(started.elapsed() < LOG_THROTTLE_INTERVAL, "{peer_addr}");
        assert!(mgr.peers.is_empty(), "{peer_addr}");
        assert_eq!(
            inbound_drop_metric(&metrics, reason),
            Some(5.0),
            "{peer_addr}"
        );
        tokio::time::advance(LOG_THROTTLE_INTERVAL).await;
        assert_eq!(throttle(&mut mgr).should_log(), Some(4), "{peer_addr}");
    }
}

/// An unmatched source while the configuration is fenced, which can last until
/// a restart.
#[tokio::test(start_paused = true)]
async fn unmatched_drop_log_behind_the_fence_is_throttled() {
    let mut mgr = dynamic_test_manager();
    mgr.conditional_reconcile_fenced = true;
    for _ in 0..5 {
        let (server_stream, _client_stream) = localhost_inbound_stream().await;
        mgr.handle_inbound(
            server_stream,
            sock(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            None,
            None,
        )
        .await;
    }
    tokio::time::advance(LOG_THROTTLE_INTERVAL).await;
    assert_eq!(mgr.unmatched_fenced_log.should_log(), Some(4));
}

/// A configured neighbor and a source in a dynamic range can each connect at
/// will. Their first connections are reported, the rest at debug after one
/// warning, and a session started by one of those is told so.
#[tokio::test(start_paused = true)]
async fn repeated_connections_of_one_peer_are_reported_ten_times() {
    let (log, _guard) = crate::test_support::capture_json_log();
    let mut mgr = dynamic_test_manager();
    let member = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let neighbor = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(&mut mgr, neighbor, closed_peer_handle(), false);
    mgr.peers.get_mut(&key(neighbor)).unwrap().enabled = false;
    for _ in 0..25 {
        let (server_stream, _client_stream) = localhost_inbound_stream().await;
        mgr.handle_inbound(server_stream, sock(neighbor), None, None)
            .await;
    }
    let count = |message: &str| {
        crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| {
                row["fields"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with(message)
            })
            .count()
    };
    assert_eq!(count("inbound connection for disabled peer"), 10);
    assert_eq!(count("peer connects repeatedly"), 1);

    let (server_stream, _client_stream) = localhost_inbound_stream().await;
    mgr.handle_inbound(server_stream, sock(member), None, None)
        .await;
    assert!(mgr.peers.contains_key(&key(member)));
    assert_eq!(count("accepted dynamic neighbor"), 1);
}

/// One source repeating a connection must not repeat every line of it:
/// admission, promotion and the delayed timeout all use its one connection
/// allowance.
#[tokio::test(start_paused = true)]
async fn repeated_connection_lines_of_one_source_are_reported_ten_times() {
    let (log, _guard) = crate::test_support::capture_json_log();
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let count = |message: &str| {
        crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| {
                row["fields"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with(message)
            })
            .count()
    };

    // Admission: a disabled neighbor drops each inbound connection.
    let mut mgr = test_peer_manager();
    insert_test_managed_peer(&mut mgr, peer, closed_peer_handle(), false);
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = false;
    for _ in 0..25 {
        let (server_stream, _client_stream) = localhost_inbound_stream().await;
        mgr.handle_inbound(server_stream, sock(peer), None, None)
            .await;
    }
    assert_eq!(count("inbound connection for disabled peer"), 10);

    // Promotion: a pending candidate that cannot accept the current settings.
    let mut mgr = test_peer_manager();
    insert_test_managed_peer(&mut mgr, peer, closed_peer_handle(), false);
    for session_id in 2..27 {
        attach_test_pending_inbound(&mut mgr, peer, closed_peer_handle(), session_id);
        mgr.connection_log.accept(&key(peer));
        assert!(!mgr.promote_pending_inbound(&key(peer), 0).await);
    }
    assert_eq!(
        count("collision candidate did not accept the current session settings"),
        10
    );
    assert_eq!(count("collision candidate did not confirm promotion"), 10);

    // Delayed collision timeout after BackToIdle.
    let mut mgr = test_peer_manager();
    insert_test_managed_peer_with_asn(&mut mgr, peer, 65002, stalled_policy_query_handle(), false);
    for session_id in 2..27 {
        attach_test_pending_inbound(
            &mut mgr,
            peer,
            backoff_session_handle(
                peer,
                SessionState::OpenConfirm,
                0,
                0,
                Arc::new(BackoffSessionCounters::default()),
            ),
            session_id,
        );
        mgr.connection_log.accept(&key(peer));
        mgr.handle_session_notification(SessionNotification::BackToIdle {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: peer,
        })
        .await;
        assert!(mgr.peers[&key(peer)].pending_inbound.is_none());
    }
    assert_eq!(count("primary state query timed out after BackToIdle"), 10);
}

/// A connection refused before admission still spends the source's connection
/// allowance: the TCP-AO generation fence stops warning after ten refusals.
#[tokio::test(start_paused = true)]
async fn repeated_tcp_ao_fence_refusals_of_one_source_are_reported_ten_times() {
    let (log, _guard) = crate::test_support::capture_json_log();
    let mut manager = dynamic_tcp_ao_test_manager(true);
    let old_generation = rustbgpd_transport::TcpAoRotationGeneration::STARTUP;
    let new_generation = old_generation.next().expect("generation advances");
    manager.tcp_ao_generation = new_generation;
    manager.tcp_ao_rotation.applied = new_generation;
    manager.tcp_ao_rotation.desired = new_generation;
    manager.tcp_ao_rotation.phase = rustbgpd_transport::TcpAoRotationPhase::Idle;
    let source = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    for _ in 0..25 {
        let (server_stream, _client_stream) = localhost_inbound_stream().await;
        manager
            .handle_inbound(
                server_stream,
                sock(source),
                Some(dynamic_tcp_ao_snapshot("127.0.0.0".parse().unwrap(), 8)),
                Some(old_generation),
            )
            .await;
    }
    assert!(manager.peers.is_empty());
    let fence_lines = crate::test_support::json_log_rows(&log)
        .into_iter()
        .filter(|row| {
            row["fields"]["message"].as_str().unwrap().starts_with(
                "rejecting protected inbound connection outside the valid TCP-AO generation fence",
            )
        })
        .count();
    assert_eq!(fence_lines, 10);
}

/// A delayed `BackToIdle` event belongs to the session's scoped connection
/// identity, not to a bare address key the source never used.
#[tokio::test(start_paused = true)]
async fn delayed_collision_timeout_uses_the_scoped_connection_identity() {
    let (log, _guard) = crate::test_support::capture_json_log();
    let address = IpAddr::V6("fe80::1".parse().unwrap());
    let peer_key = scoped_key(address, "eth0");
    let bare_key = key(address);
    let count = || {
        crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| {
                row["fields"]["message"].as_str().is_some_and(|message| {
                    message.starts_with("primary state query timed out after BackToIdle")
                })
            })
            .count()
    };
    let timed_out = |quiet_key: &PeerKey| {
        let mut mgr = test_peer_manager();
        insert_test_managed_peer_for_key(
            &mut mgr,
            &peer_key,
            65002,
            stalled_policy_query_handle(),
            false,
        );
        mgr.peers.get_mut(&peer_key).unwrap().pending_inbound = Some(PendingInbound {
            recovery_reset: None,
            restart_reconnect: false,
            handle: backoff_session_handle(
                address,
                SessionState::OpenConfirm,
                0,
                0,
                Arc::new(BackoffSessionCounters::default()),
            ),
            session_id: 2,
        });
        mgr.register_session(2, &peer_key);
        for _ in 0..11 {
            mgr.connection_log.accept(quiet_key);
        }
        mgr
    };

    let mut mgr = timed_out(&peer_key);
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: address,
    })
    .await;
    assert_eq!(count(), 0, "the scoped identity is quiet");

    let mut mgr = timed_out(&bare_key);
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: address,
    })
    .await;
    assert_eq!(count(), 1, "only the bare identity is quiet");
}

/// A delayed promotion after `BackToIdle` uses the same scoped identity.
#[tokio::test]
async fn delayed_collision_promotion_uses_the_scoped_connection_identity() {
    let (log, _guard) = crate::test_support::capture_json_log();
    let address = IpAddr::V6("fe80::1".parse().unwrap());
    let peer_key = scoped_key(address, "eth0");
    let bare_key = key(address);
    let count = || {
        crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| {
                row["fields"]["message"].as_str().is_some_and(|message| {
                    message.starts_with(
                        "existing session went idle, promoting inbound collision candidate",
                    )
                })
            })
            .count()
    };
    let promoted = |quiet_key: &PeerKey| {
        let mut mgr = test_peer_manager();
        insert_test_managed_peer_for_key(
            &mut mgr,
            &peer_key,
            65002,
            fake_peer_handle(
                address,
                SessionState::Idle,
                None,
                Arc::new(FakePeerCounters::default()),
            ),
            false,
        );
        mgr.peers.get_mut(&peer_key).unwrap().pending_inbound = Some(PendingInbound {
            recovery_reset: None,
            restart_reconnect: false,
            handle: backoff_session_handle(
                address,
                SessionState::OpenConfirm,
                0,
                0,
                Arc::new(BackoffSessionCounters::default()),
            ),
            session_id: 2,
        });
        mgr.register_session(2, &peer_key);
        for _ in 0..11 {
            mgr.connection_log.accept(quiet_key);
        }
        mgr
    };

    let mut mgr = promoted(&peer_key);
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: address,
    })
    .await;
    assert_eq!(mgr.peers[&peer_key].session_id(), 2);
    assert_eq!(count(), 0, "the scoped identity is quiet");

    let mut mgr = promoted(&bare_key);
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: address,
    })
    .await;
    assert_eq!(mgr.peers[&peer_key].session_id(), 2);
    assert_eq!(count(), 1, "only the bare identity is quiet");
}

/// The collision verdict is a line of the connection too.
#[tokio::test]
async fn the_collision_verdict_of_a_quiet_connection_is_not_reported() {
    let neighbor = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    for (connections, reported) in [(1, 1), (11, 0)] {
        let (log, _guard) = crate::test_support::capture_json_log();
        let mut mgr = test_peer_manager();
        let handle = |state| {
            let counters = Arc::new(FakePeerCounters::default());
            fake_peer_handle(neighbor, state, None, counters)
        };
        let primary = handle(SessionState::Established);
        insert_test_managed_peer(&mut mgr, neighbor, primary, false);
        attach_test_pending_inbound(&mut mgr, neighbor, handle(SessionState::OpenConfirm), 2);
        for _ in 0..connections {
            mgr.connection_log.accept(&key(neighbor));
        }
        let router_id = Ipv4Addr::new(10, 0, 0, 2);
        mgr.resolve_collision(key(neighbor), router_id, 65002, true, false)
            .await;
        assert!(mgr.peers[&key(neighbor)].pending_inbound.is_none());
        let verdicts = crate::test_support::json_log_rows(&log)
            .into_iter()
            .filter(|row| row["fields"]["rule"] == "primary_established")
            .count();
        assert_eq!(verdicts, reported, "{connections} connections");
    }
}

/// Nothing else happens in the manager after the neighbor's last connection.
#[tokio::test(start_paused = true)]
async fn the_run_loop_reports_unlogged_connections_of_a_silent_source() {
    let (log, _guard) = crate::test_support::capture_json_log();
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let router_id = Ipv4Addr::new(10, 0, 0, 1);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(cmd_rx, 65001, router_id, None, None, metrics, rib_tx, None);
    for _ in 0..15 {
        mgr.connection_log
            .accept(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    }
    let running = tokio::spawn(mgr.run());
    tokio::time::sleep(Duration::from_secs(60)).await;
    let suppressed: Vec<_> = crate::test_support::json_log_rows(&log)
        .into_iter()
        .filter_map(|row| row["fields"]["suppressed"].as_u64())
        .collect();
    assert_eq!(suppressed, [5]);
    running.abort();
}

#[tokio::test]
async fn promote_pending_inbound_keeps_the_primary_when_candidate_rejects_the_sync() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let handle = fake_peer_handle(
        addr,
        SessionState::Idle,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    attach_test_pending_inbound(&mut mgr, addr, closed_peer_handle(), 2);
    assert!(
        !mgr.promote_pending_inbound_unless_backoff(&key(addr), None)
            .await,
        "a candidate that cannot take the current settings must not replace the primary"
    );
    let managed = &mgr.peers[&key(addr)];
    assert!(managed.pending_inbound.is_none());
    assert_eq!(managed.session_id(), 1, "the primary session is kept");
    assert!(!mgr.retiring_sessions.contains_key(&2));
}
