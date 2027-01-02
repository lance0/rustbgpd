use super::*;

fn warm_checkpoint_peer_handle(response: Option<WarmCheckpointSessionState>) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut held_replies = Vec::new();
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryWarmCheckpointState { reply } => {
                    if let Some(state) = response.clone() {
                        let _ = reply.send(state);
                    } else {
                        held_replies.push(reply);
                    }
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

fn retained_count_peer_handle(peer: IpAddr, count: usize) -> PeerHandle {
    let (commands, mut receiver) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(peer, SessionState::Established);
                    state.rejected_routes_retained = count;
                    let _ = reply.send(state);
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

#[tokio::test]
async fn retained_reject_counts_remain_scoped_to_each_peer_key() {
    let mut mgr = test_peer_manager();
    let peer = "fe80::2".parse().unwrap();
    for (interface, scope_id, session_id, count) in [("eth1", 3, 11, 7), ("eth0", 2, 12, 2)] {
        insert_test_scoped_managed_peer(
            &mut mgr,
            peer,
            interface,
            scope_id,
            session_id,
            retained_count_peer_handle(peer, count),
        );
    }

    let peers = mgr.list_peers().await;
    let mut scoped = peers
        .iter()
        .map(|info| {
            (
                info.address,
                info.interface.as_deref(),
                info.rejected_routes_retained,
            )
        })
        .collect::<Vec<_>>();
    scoped.sort_by(|left, right| left.1.cmp(&right.1));
    assert_eq!(
        scoped,
        [(peer, Some("eth0"), Some(2)), (peer, Some("eth1"), Some(7)),]
    );

    for (_, managed) in mgr.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn warm_checkpoint_capture_uses_live_actor_config_identity() {
    let mut mgr = test_peer_manager();
    let startup = mgr.current_config.effective_redacted_toml().unwrap();
    mgr.current_config.global.honor_blackhole = true;
    let addr: IpAddr = "10.0.0.2".parse().unwrap();
    let mut neighbor = config_neighbor(addr, 65002);
    neighbor.gr_restart_time = Some(17);
    neighbor.llgr_stale_time = Some(300);
    mgr.current_config.neighbors.push(neighbor);

    let capture = mgr.query_warm_checkpoint_capture().await.unwrap();
    assert_ne!(capture.effective_config_toml, startup);
    assert!(
        capture
            .effective_config_toml
            .contains("honor_blackhole = true")
    );
    assert_eq!(
        capture.restart_time_secs,
        Some(317),
        "the restart time and the long-lived stale time"
    );
}

#[tokio::test]
async fn warm_checkpoint_rejects_sighup_desired_live_global_identity_drift() {
    let mut mgr = test_peer_manager();

    // SIGHUP accepts restart-required global fields into the desired runtime
    // snapshot, but the listener/session actors retain their boot identity.
    mgr.current_config.global.asn = 65123;
    let error = mgr.query_warm_checkpoint_capture().await.unwrap_err();
    assert!(error.contains("restart-required local identity"), "{error}");
    assert!(error.contains("65123/10.0.0.1"), "{error}");
    assert!(error.contains("65001/10.0.0.1"), "{error}");

    mgr.current_config.global.asn = 65001;
    mgr.current_config.global.router_id = "192.0.2.99".to_string();
    let error = mgr.query_warm_checkpoint_capture().await.unwrap_err();
    assert!(error.contains("restart-required local identity"), "{error}");
    assert!(error.contains("65001/192.0.2.99"), "{error}");
    assert!(error.contains("65001/10.0.0.1"), "{error}");
}

#[tokio::test]
async fn warm_checkpoint_session_query_returns_current_negotiated_identity() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.2".parse().unwrap();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
        false,
    );
    let mut neighbor = config_neighbor(addr, 65002);
    neighbor.graceful_restart = Some(true);
    neighbor.gr_restart_time = Some(120);
    mgr.current_config.neighbors.push(neighbor);

    // Scoped peers are not checkpoint candidates, and their temporarily
    // absent interface must not exclude the eligible numbered peer.
    assert!(nix::net::if_::if_nametoindex("rbgp-missing").is_err());
    let scoped = PeerKey::new(
        "fe80::5".parse().unwrap(),
        Some("rbgp-missing".to_string()),
        None,
    );
    insert_test_managed_peer_for_key(
        &mut mgr,
        &scoped,
        65005,
        warm_checkpoint_peer_handle(None),
        false,
    );
    let mut neighbor = config_neighbor(scoped.address, 65005);
    neighbor.interface.clone_from(&scoped.interface);
    mgr.current_config.neighbors.push(neighbor);

    let capture = mgr.query_warm_checkpoint_capture().await.unwrap();
    assert_eq!(capture.local_asn, 65001);
    assert_eq!(capture.local_router_id, Ipv4Addr::new(10, 0, 0, 1));
    assert!(capture.effective_config_toml.contains("asn = 65001"));
    assert_eq!(capture.restart_time_secs, Some(120));
    let sessions = capture.sessions;
    assert_eq!(sessions.len(), 1);
    let session = &sessions[0];
    assert_eq!(session.peer, key(addr));
    assert_eq!(session.session_id, 1);
    assert_eq!(session.peer_asn, 65002);
    assert_eq!(session.peer_router_id, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(
        session.add_path_receive_families,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
    assert_eq!(
        session.canonical_import_policy,
        b"rustbgpd/policy-chain/warm-checkpoint/v1/implicit-permit\n"
    );
}

/// Warm checkpoints key restored routes by peer address (the MRT peer index
/// and the bundle's view inventory carry no interface), so two neighbors on
/// one link-local address must never both enter one. Capture admits neither:
/// scoped neighbors and any address two static neighbors share are skipped,
/// while an eligible numbered neighbor is still captured.
#[tokio::test]
async fn warm_checkpoint_capture_admits_no_same_address_neighbors() {
    let mut mgr = test_peer_manager();
    let numbered: IpAddr = "10.0.0.2".parse().unwrap();
    insert_test_managed_peer(
        &mut mgr,
        numbered,
        warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
        false,
    );
    for interface in ["eth0", "eth1"] {
        let scoped = PeerKey::new(
            "fe80::1".parse().unwrap(),
            Some(interface.to_string()),
            None,
        );
        insert_test_managed_peer_for_key(
            &mut mgr,
            &scoped,
            65005,
            warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
            false,
        );
    }

    let sessions = mgr.query_warm_checkpoint_capture().await.unwrap().sessions;
    let peers: Vec<_> = sessions
        .iter()
        .map(|session| session.peer.clone())
        .collect();
    assert_eq!(peers, [key(numbered)]);
}

#[tokio::test]
async fn warm_checkpoint_session_query_rejects_pending_collision() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.2".parse().unwrap();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
        false,
    );
    attach_test_pending_inbound(
        &mut mgr,
        addr,
        warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
        2,
    );

    let error = mgr.query_warm_checkpoint_capture().await.unwrap_err();
    assert!(error.contains("unresolved collision candidate"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn warm_checkpoint_session_query_timeout_rejects_complete_snapshot() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.2".parse().unwrap();
    insert_test_managed_peer(&mut mgr, addr, warm_checkpoint_peer_handle(None), false);

    let error = mgr.query_warm_checkpoint_capture().await.unwrap_err();
    assert!(error.contains("bounded checkpoint query"), "{error}");
}

#[tokio::test]
async fn warm_checkpoint_session_query_skips_unusable_gr_sessions() {
    let mut mgr = test_peer_manager();
    let no_family_addr: IpAddr = "10.0.0.2".parse().unwrap();
    let zero_restart_addr: IpAddr = "10.0.0.3".parse().unwrap();
    let mut no_family = eligible_warm_checkpoint_state();
    no_family.peer_gr_families.clear();
    let mut zero_restart = eligible_warm_checkpoint_state();
    zero_restart.peer_gr_restart_time = 0;
    insert_test_managed_peer(
        &mut mgr,
        no_family_addr,
        warm_checkpoint_peer_handle(Some(no_family)),
        false,
    );
    insert_test_managed_peer(
        &mut mgr,
        zero_restart_addr,
        warm_checkpoint_peer_handle(Some(zero_restart)),
        false,
    );

    assert_eq!(
        mgr.query_warm_checkpoint_capture()
            .await
            .unwrap()
            .sessions
            .len(),
        0
    );
}

#[tokio::test]
async fn unavailable_session_authentication_uses_durable_managed_protection() {
    // Mutation-red for min_hold_time: deleting snapshot propagation yields
    // None instead of the configured 30.
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.44".parse().unwrap();
    let handle = fake_peer_handle(
        addr,
        SessionState::Idle,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let peer_key = key(addr);

    {
        let managed = mgr.peers.get_mut(&peer_key).unwrap();
        managed.is_dynamic = true;
        managed.tcp_ao_protected = true;
        managed.transport_config.peer.min_hold_time = Some(30);
        assert!(managed.transport_config.tcp_ao.is_none());
        let info = super::snapshot::build_peer_info(&peer_key, managed, None, false);
        assert_eq!(info.authentication, "tcp_ao");
        assert_eq!(info.min_hold_time, Some(30));
        assert!(info.tcp_ao_info.is_none());
        assert!(info.stale);

        managed.is_dynamic = false;
        managed.tcp_ao_protected = true;
        assert_eq!(
            super::snapshot::build_peer_info(&peer_key, managed, None, false).authentication,
            "tcp_ao"
        );

        managed.tcp_ao_protected = false;
        assert_eq!(
            super::snapshot::build_peer_info(&peer_key, managed, None, false).authentication,
            "plaintext"
        );

        managed.transport_config.md5_password = Some("test-password".into());
        assert_eq!(
            super::snapshot::build_peer_info(&peer_key, managed, None, false).authentication,
            "md5"
        );
    }

    let managed = mgr.peers.remove(&peer_key).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// Load-bearing: sourcing this from unavailable session state, or omitting the
/// `ManagedPeer` copy, makes the asserted true intent disappear.
#[tokio::test]
async fn unavailable_session_preserves_graceful_shutdown_advertise_intent() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.45".parse().unwrap();
    let handle = fake_peer_handle(
        addr,
        SessionState::Idle,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let peer_key = key(addr);
    let managed = mgr.peers.get_mut(&peer_key).unwrap();
    managed.advertise_graceful_shutdown = true;

    let info = super::snapshot::build_peer_info(&peer_key, managed, None, false);
    assert!(info.graceful_shutdown_advertise_intent);
    assert!(info.stale);

    let managed = mgr.peers.remove(&peer_key).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

fn effective_posture(
    info: &rustbgpd_api::peer_types::PeerInfo,
) -> (bool, bool, bool, Option<IpAddr>) {
    (
        info.next_hop_ownership_strict_peer,
        info.interpret_rfc1997,
        info.rs_control_communities,
        info.orr_vantage,
    )
}

const EFFECTIVE_POSTURE_TOML: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[peer_groups.inherited_rs]
route_server_client = true
next_hop_ownership = "strict_peer"
interpret_rfc1997 = true
rs_control_communities = false
[peer_groups.rr_clients]
route_reflector_client = true
orr_vantage = "192.0.2.7"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
route_server_client = true
[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
route_server_client = true
next_hop_ownership = "strict_peer"
interpret_rfc1997 = true
rs_control_communities = false
[[neighbors]]
address = "10.0.0.5"
remote_asn = 65005
peer_group = "inherited_rs"
[[neighbors]]
address = "10.0.0.6"
remote_asn = 65001
peer_group = "rr_clients"
[[dynamic_neighbors]]
prefix = "127.0.0.0/8"
peer_group = "inherited_rs"
remote_asn = 0
"#;

/// Load-bearing snapshot proof across the supported resolution shapes:
/// deleting any `ManagedPeer.transport_config` posture assignment makes at
/// least one exact tuple fall back to the `PeerInfo` fixture defaults.
#[tokio::test]
async fn effective_posture_snapshot_reports_resolved_static_values() {
    let config = load_test_config(EFFECTIVE_POSTURE_TOML);
    let mut mgr = test_peer_manager();
    for (index, resolved) in config.resolved_neighbors().unwrap().into_iter().enumerate() {
        mgr.install_established_policy_test_peer(resolved, index as u64 + 1);
    }

    let snapshot = |address: &str| {
        let peer = key(address.parse().unwrap());
        super::snapshot::build_peer_info(&peer, mgr.peers.get(&peer).unwrap(), None, false)
    };
    let cases = [
        ("10.0.0.2", (false, true, false, None), "plain eBGP"),
        ("10.0.0.3", (false, false, true, None), "RS defaults"),
        ("10.0.0.4", (true, true, false, None), "neighbor override"),
        ("10.0.0.5", (true, true, false, None), "group inheritance"),
        (
            "10.0.0.6",
            (false, true, false, Some("192.0.2.7".parse().unwrap())),
            "ORR inheritance",
        ),
    ];
    for (address, expected, shape) in cases {
        assert_eq!(effective_posture(&snapshot(address)), expected, "{shape}");
    }

    for (_, managed) in mgr.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

/// Load-bearing accepted-dynamic parity proof: dropping resolved posture while
/// retaining the live inbound child makes its snapshot differ from the static
/// member inheriting the same peer group.
#[tokio::test]
async fn effective_posture_snapshot_keeps_dynamic_inheritance_at_static_parity() {
    let config = load_test_config(EFFECTIVE_POSTURE_TOML);
    let static_rs = config
        .resolved_neighbors()
        .unwrap()
        .into_iter()
        .find(|peer| {
            peer.transport_config.remote_addr.ip() == "10.0.0.5".parse::<IpAddr>().unwrap()
        })
        .unwrap();
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new_with_config(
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
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    mgr.handle_inbound(server_stream, sock(remote_addr.ip()), None, None)
        .await;
    mgr.install_established_policy_test_peer(static_rs, 99);

    let snapshot = |address: &str| {
        let peer = key(address.parse().unwrap());
        super::snapshot::build_peer_info(&peer, mgr.peers.get(&peer).unwrap(), None, false)
    };
    let static_rs = snapshot("10.0.0.5");
    let dynamic_rs = snapshot(&remote_addr.ip().to_string());
    assert_eq!(
        effective_posture(&static_rs),
        effective_posture(&dynamic_rs)
    );
    assert!(!static_rs.is_dynamic && dynamic_rs.is_dynamic);

    drop(client_stream);
    for (_, managed) in mgr.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

/// Load-bearing: sourcing live counts from config, dropping the actor's
/// inbound limit rows, or deriving stale rows from config makes at least one
/// exact snapshot assertion fail.
#[tokio::test]
async fn max_prefix_snapshot_uses_live_accounting_and_withholds_stale_headroom() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.46".parse().unwrap();
    let handle = fake_peer_handle(
        addr,
        SessionState::Idle,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let peer_key = key(addr);
    let managed = mgr.peers.get_mut(&peer_key).unwrap();
    managed.max_prefixes = Some(30);
    managed.transport_config.max_prefixes_ipv4 = Some(20);
    managed.transport_config.max_prefixes_ipv6 = Some(10);

    let mut state = policy_test_peer_state(addr, SessionState::Established);
    state.prefix_count = 11;
    state.rejected_routes_retained = 4;
    state.max_prefix.prefix_count_ipv4 = 7;
    state.max_prefix.prefix_count_ipv6 = 3;
    state.max_prefix.scopes = vec![
        rustbgpd_transport::handle::MaxPrefixScopeState {
            family: "aggregate",
            stage: "accepted",
            usage: 11,
            limit: 25,
            headroom: 14,
            blocking: false,
        },
        rustbgpd_transport::handle::MaxPrefixScopeState {
            family: "ipv4_unicast",
            stage: "received",
            usage: 7,
            limit: 15,
            headroom: 8,
            blocking: true,
        },
    ];

    let live = super::snapshot::build_peer_info(&peer_key, managed, Some(&state), false);
    assert_eq!(
        (
            live.prefix_count,
            live.prefix_count_ipv4,
            live.prefix_count_ipv6
        ),
        (11, 7, 3)
    );
    let rows: Vec<_> = live
        .inbound_prefix_limits
        .iter()
        .map(|row| {
            (
                row.family.as_str(),
                row.stage.as_str(),
                row.usage,
                row.limit,
                row.headroom,
                row.blocking,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("aggregate", "accepted", 11, 25, 14, false),
            ("ipv4_unicast", "received", 7, 15, 8, true)
        ]
    );
    assert_eq!(live.rejected_routes_retained, Some(4));

    let stale_info = super::snapshot::build_peer_info(&peer_key, managed, None, false);
    assert_eq!(stale_info.rejected_routes_retained, None);
    assert_eq!(stale_info.inbound_prefix_limits, Vec::new());

    let managed = mgr.peers.remove(&peer_key).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// Load-bearing proof: copying configured families or the `OpenConfirm` identity
/// fields when the actor snapshot is absent makes the stale assertion fail;
/// dropping the live actor projection makes the exact live assertion fail.
#[tokio::test]
async fn negotiated_snapshot_uses_only_fresh_established_actor_state() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.47".parse().unwrap();
    let handle = fake_peer_handle(
        addr,
        SessionState::Idle,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let peer_key = key(addr);
    let managed = mgr.peers.get_mut(&peer_key).unwrap();
    managed.transport_config.peer.families = vec![(Afi::Ipv4, Safi::Unicast)];

    let mut state = policy_test_peer_state(addr, SessionState::Established);
    state.four_octet_as = Some(true);
    state.remote_router_id = Some(Ipv4Addr::new(198, 51, 100, 1));
    state.negotiated_session = Some(rustbgpd_transport::NegotiatedSessionState {
        prepared_restart: rustbgpd_transport::PreparedRestartClose::default(),
        restart_negotiated: false,
        bmp_peer_up_pending: false,
        ipv6_unicast_withheld: false,
        local_address: Some("192.0.2.44".parse().unwrap()),
        import_next_hop_self: rustbgpd_transport::PrePolicyNextHopSelf {
            ipv4: Some("192.0.2.44".parse().unwrap()),
            ipv6: None,
        },
        hold_time: 33,
        keepalive_interval: 11,
        remote_router_id: Ipv4Addr::new(192, 0, 2, 7),
        four_octet_as: false,
        families: vec![(Afi::Ipv6, Safi::Unicast)],
        add_path_receive_families: Vec::new(),
        peer_route_refresh: true,
        import_replay_available: true,
        import_replay_awaits_end_of_rib: false,
        import_data_replay_available: true,
        peer_enhanced_route_refresh: true,
        peer_extended_message: true,
        outbound_max_message_bytes: rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN,
        notification_graceful_restart: false,
        graceful_restart: None,
    });

    state.peer_asn = Some(65047);
    let live = super::snapshot::build_peer_info(&peer_key, managed, Some(&state), false);
    assert_eq!(live.negotiated_session, state.negotiated_session);
    // Mutation-red: leaving it unset hides the session ASN of an external
    // neighbor, whose configured remote_asn reads 0.
    assert_eq!(live.negotiated_remote_asn, Some(65047));

    let stale_info = super::snapshot::build_peer_info(&peer_key, managed, None, false);
    assert!(stale_info.stale);
    assert!(stale_info.negotiated_session.is_none());

    state.fsm_state = SessionState::Idle;
    state.negotiated_session = None;
    let fresh_down = super::snapshot::build_peer_info(&peer_key, managed, Some(&state), false);
    assert!(!fresh_down.stale);
    assert!(fresh_down.negotiated_session.is_none());
    assert_eq!(fresh_down.negotiated_remote_asn, None, "no session, no ASN");

    let managed = mgr.peers.remove(&peer_key).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// The `(flap_count, notifications_received)` the neighbor row reports.
async fn neighbor_counter_row(mgr: &PeerManager, peer: &PeerKey) -> (u64, u64) {
    let row = mgr
        .list_peers()
        .await
        .into_iter()
        .find(|info| info.address == peer.address && info.interface == peer.interface)
        .expect("neighbor row");
    assert!(!row.stale, "the row must come from the live session");
    (row.flap_count, row.notifications_received)
}

fn record_reset(mgr: &PeerManager, peer: &PeerKey) {
    let counters = &mgr.peers[peer].transport_config.neighbor_counters;
    counters.record_flap();
    counters.record_notification_received();
}

/// Two neighbors on one link-local address but different interfaces are
/// different neighbors: a reset counted on one leaves the other at 0, even
/// though Prometheus labels both by the bare address.
#[tokio::test]
async fn neighbor_counters_are_scoped_to_the_interface_bound_key() {
    let mut mgr = test_peer_manager();
    let address: IpAddr = "fe80::1".parse().unwrap();
    for (interface, scope_id) in [("rustbgpd-test-a0", 41), ("rustbgpd-test-a1", 42)] {
        let mut config = make_config(address, 65002);
        config.interface = Some(interface.to_string());
        config.scope_id = Some(scope_id);
        mgr.add_peer_with_admin_state(config, false).await.unwrap();
    }
    let (reset, quiet) = (
        scoped_key(address, "rustbgpd-test-a0"),
        scoped_key(address, "rustbgpd-test-a1"),
    );
    record_reset(&mgr, &reset);

    assert_eq!(neighbor_counter_row(&mgr, &reset).await, (1, 1));
    assert_eq!(neighbor_counter_row(&mgr, &quiet).await, (0, 0));
    assert!(
        !mgr.peers[&reset]
            .transport_config
            .neighbor_counters
            .same_block(&mgr.peers[&quiet].transport_config.neighbor_counters)
    );
}

/// A reconfigure re-adds the neighbor and keeps counting, like its
/// Prometheus series; deleting it ends the block, so a re-add starts at 0.
#[tokio::test]
async fn neighbor_counters_survive_reconfigure_and_end_with_deletion() {
    let mut mgr = test_peer_manager();
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let peer = key(address);
    mgr.add_peer_with_admin_state(make_config(address, 65002), false)
        .await
        .unwrap();
    mgr.metrics.record_message_received("192.0.2.9", "update");
    mgr.metrics.record_message_sent("192.0.2.9", "update");
    record_reset(&mgr, &peer);
    assert_eq!(neighbor_counter_row(&mgr, &peer).await, (1, 1));

    let mut changed = make_config(address, 65002);
    changed.hold_time = Some(30);
    mgr.reconfigure_peer(changed).await.unwrap();
    assert_eq!(
        neighbor_counter_row(&mgr, &peer).await,
        (1, 1),
        "a reconfigure is not a deletion"
    );

    let row = mgr.get_peer_info(&peer).await.unwrap();
    assert_eq!((row.messages_received, row.messages_sent), (1, 1));
    mgr.delete_peer(peer.clone(), false).await.unwrap();
    mgr.add_peer_with_admin_state(make_config(address, 65002), false)
        .await
        .unwrap();
    let row = mgr.get_peer_info(&peer).await.unwrap();
    assert_eq!((row.messages_received, row.messages_sent), (0, 0));
    assert_eq!(neighbor_counter_row(&mgr, &peer).await, (0, 0));
}

/// Every lifetime counter the neighbor's counter block owns, as the only row
/// reports it, and whether the row is stale.
async fn lifetime_counter_row(mgr: &PeerManager) -> (bool, [u64; 10]) {
    let rows = mgr.list_peers().await;
    let [row] = rows.as_slice() else {
        panic!("expected one neighbor row, got {}", rows.len());
    };
    (
        row.stale,
        [
            row.flap_count,
            row.updates_received,
            row.updates_sent,
            row.notifications_received,
            row.notifications_sent,
            row.otc_routes_blocked,
            row.import_policy_routes_permitted,
            row.import_policy_routes_denied,
            row.export_policy_routes_permitted,
            row.export_policy_routes_denied,
        ],
    )
}

/// A neighbor that flapped reports the same lifetime counters once its
/// session stops answering. Each counter has its own value, so a zeroed or
/// swapped field fails.
#[tokio::test]
async fn a_stale_row_keeps_the_neighbor_lifetime_counters() {
    let mut mgr = test_peer_manager();
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let peer = key(address);
    mgr.add_peer_with_admin_state(make_config(address, 65002), false)
        .await
        .unwrap();
    let counters = &mgr.peers[&peer].transport_config.neighbor_counters;
    counters.record_flap();
    for _ in 0..2 {
        counters.record_update_received();
    }
    for _ in 0..3 {
        counters.record_update_sent();
    }
    for _ in 0..4 {
        counters.record_notification_received();
    }
    for _ in 0..5 {
        counters.record_notification_sent();
    }
    counters.record_otc_routes_blocked(6);
    counters.record_import_policy_routes(7, 8);
    record_exports(&mgr, &peer, 9, 10);
    for _ in 0..2 {
        mgr.metrics.record_message_received("192.0.2.9", "update");
    }
    for _ in 0..3 {
        mgr.metrics.record_message_sent("192.0.2.9", "update");
    }

    let expected = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    assert_eq!(lifetime_counter_row(&mgr).await, (false, expected));

    // The session task ends without running its teardown, as in a crash.
    mgr.peers[&peer].handle().abort_for_transport_safety();
    assert_eq!(lifetime_counter_row(&mgr).await, (true, expected));
    let single = mgr.get_peer_info(&peer).await.expect("neighbor row");
    assert!(single.stale);
    assert_eq!(single.flap_count, 1);
    let [listed] = mgr.list_peers().await.try_into().unwrap();
    for row in [single, listed] {
        assert_eq!((row.messages_received, row.messages_sent), (2, 3));
    }
}

/// The `(export_policy_routes_permitted, export_policy_routes_denied)` the
/// neighbor row reports.
async fn export_policy_row(mgr: &PeerManager, peer: &PeerKey) -> (u64, u64) {
    let row = mgr
        .list_peers()
        .await
        .into_iter()
        .find(|info| info.address == peer.address && info.interface == peer.interface)
        .expect("neighbor row");
    (
        row.export_policy_routes_permitted,
        row.export_policy_routes_denied,
    )
}

/// Count one export batch into a neighbor's totals, as the RIB does through
/// the handle the neighbor's session stages before `PeerUp`.
fn record_exports(mgr: &PeerManager, peer: &PeerKey, permitted: u64, denied: u64) {
    mgr.peers[peer]
        .transport_config
        .neighbor_counters
        .export_policy()
        .add(rustbgpd_rib::NeighborPolicyStats {
            export_policy_routes_permitted: permitted,
            export_policy_routes_denied: denied,
            ..Default::default()
        });
}

/// Export totals are keyed by the full neighbor identity. `fe80::1` on two
/// interfaces is two neighbors (the configuration guard rejects that pair
/// today, so this drives the peer manager directly): each keeps its own
/// totals, a reconfigure keeps them, deleting one leaves the other's intact,
/// and a re-add starts at 0.
#[tokio::test]
async fn export_policy_totals_follow_the_interface_bound_neighbor() {
    let mut mgr = test_peer_manager();
    let address: IpAddr = "fe80::1".parse().unwrap();
    let config_on = |interface: &str, scope_id| {
        let mut config = make_config(address, 65002);
        config.interface = Some(interface.to_string());
        config.scope_id = Some(scope_id);
        config
    };
    for (interface, scope_id) in [("rustbgpd-test-e0", 51), ("rustbgpd-test-e1", 52)] {
        mgr.add_peer_with_admin_state(config_on(interface, scope_id), false)
            .await
            .unwrap();
    }
    let (eth0, eth1) = (
        scoped_key(address, "rustbgpd-test-e0"),
        scoped_key(address, "rustbgpd-test-e1"),
    );
    record_exports(&mgr, &eth0, 3, 1);
    record_exports(&mgr, &eth1, 5, 2);
    assert_eq!(export_policy_row(&mgr, &eth0).await, (3, 1));
    assert_eq!(export_policy_row(&mgr, &eth1).await, (5, 2));

    let mut changed = config_on("rustbgpd-test-e0", 51);
    changed.hold_time = Some(30);
    mgr.reconfigure_peer(changed).await.unwrap();
    assert_eq!(
        export_policy_row(&mgr, &eth0).await,
        (3, 1),
        "a reconfigure is not a deletion"
    );

    for (deleted, kept, kept_totals) in [(&eth0, &eth1, (5, 2)), (&eth1, &eth0, (7, 4))] {
        mgr.delete_peer(deleted.clone(), false).await.unwrap();
        assert_eq!(
            export_policy_row(&mgr, kept).await,
            kept_totals,
            "deleting {deleted:?} must not touch {kept:?}"
        );
        let scope_id = if deleted == &eth0 { 51 } else { 52 };
        let interface = deleted.interface.as_deref().unwrap();
        mgr.add_peer_with_admin_state(config_on(interface, scope_id), false)
            .await
            .unwrap();
        assert_eq!(export_policy_row(&mgr, deleted).await, (0, 0));
        record_exports(&mgr, deleted, 7, 4);
    }
}

/// The session fan-out behind `ListPeers` is
/// bounded by one deadline measured from the start of the snapshot. Its
/// query tasks first run only when the runtime reaches them, which a
/// reload's export burst can delay; a timeout started at each task's first
/// poll let the snapshot outlast `PEER_QUERY_TIMEOUT` by that delay, and the
/// 200 ms health deadline built on it.
#[tokio::test(start_paused = true)]
async fn session_fan_out_bound_is_absolute_from_snapshot_start() {
    let mut mgr = test_peer_manager();
    for host in 1..=2 {
        insert_test_managed_peer(
            &mut mgr,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)),
            stalled_policy_query_handle(),
            false,
        );
    }
    let started = tokio::time::Instant::now();
    let rows = {
        let snapshot = mgr.list_peers();
        tokio::pin!(snapshot);
        // One poll spawns the per-session query tasks; none of them has run yet.
        tokio::select! {
            biased;
            _ = &mut snapshot => panic!("held sessions cannot answer"),
            () = std::future::ready(()) => {}
        }
        // A runtime busy with other work reaches the spawned tasks 60 ms later.
        tokio::time::advance(Duration::from_millis(60)).await;
        snapshot.await
    };

    assert!(rows.iter().all(|row| row.stale), "held sessions are stale");
    assert!(
        started.elapsed() <= PEER_QUERY_TIMEOUT + Duration::from_millis(1),
        "the fan-out must end {PEER_QUERY_TIMEOUT:?} after it started, not after its tasks \
         first ran: took {:?}",
        started.elapsed()
    );
    for (_, managed) in mgr.peers.drain() {
        let _ = managed.into_parts().0.shutdown().await;
    }
}

#[tokio::test]
async fn warm_checkpoint_excludes_peer_with_validation_dependent_import_policy() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "10.0.0.2".parse().unwrap();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().import_policy =
        Some(validation_policy_chain(ImportValidationDependency::Rpki));
    let capture = mgr.query_warm_checkpoint_capture().await.unwrap();
    assert!(
        capture.sessions.is_empty(),
        "a policy whose identity depends on external validation cannot enter a V1 checkpoint"
    );
}

#[tokio::test]
async fn detached_list_peers_includes_unbound_interface_only_row() {
    let mut mgr = test_peer_manager();
    mgr.current_config = toml::from_str(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[neighbors]]\ninterface = \"swp1\"\nremote_asn = \"external\"\n\
         families = [\"ipv6_unicast\"]\n",
    )
    .unwrap();
    let (discovery, _commands) = crate::ra_discovery::RaDiscovery::recording();
    let (_events_tx, events_rx) = crate::ra_discovery::event_channel();
    let mut mgr = mgr.with_unnumbered(Unnumbered::new(discovery, events_rx));
    let (_operator_tx, operator_rx) = mpsc::channel(4);
    mgr.operator_rx = Some(operator_rx);
    let (reply, rows) = oneshot::channel();
    assert!(mgr.detach_list_peers(reply).is_ok());
    let rows = rows.await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.interface.as_deref(), Some("swp1"));
    assert_eq!(row.state, SessionState::Idle);
    assert!(!row.stale);
}

#[tokio::test]
async fn warm_checkpoint_skips_dynamic_peer_and_hashes_explicit_import_policy() {
    let mut mgr = test_peer_manager();
    let static_addr: IpAddr = "10.0.0.2".parse().unwrap();
    insert_test_managed_peer(
        &mut mgr,
        static_addr,
        warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
        false,
    );
    mgr.peers.get_mut(&key(static_addr)).unwrap().import_policy = Some(deny_policy_chain());
    let dynamic_addr: IpAddr = "10.0.0.3".parse().unwrap();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        dynamic_addr,
        2,
        warm_checkpoint_peer_handle(Some(eligible_warm_checkpoint_state())),
        true,
        "10.0.0.0".parse().unwrap(),
        24,
        "test-dynamic",
    );
    let capture = mgr.query_warm_checkpoint_capture().await.unwrap();
    assert_eq!(capture.sessions.len(), 1);
    let session = &capture.sessions[0];
    assert_eq!(session.peer, key(static_addr));
    assert!(
        session
            .canonical_import_policy
            .starts_with(b"rustbgpd/policy-chain/warm-checkpoint/v1\n")
    );
    assert_ne!(
        session.canonical_import_policy,
        b"rustbgpd/policy-chain/warm-checkpoint/v1/implicit-permit\n"
    );
}
