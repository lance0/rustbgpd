use super::*;

/// Load-bearing proof: mapping any of these unsupported AFI/SAFI pairs to a
/// metric family makes its exact `None` assertion fail.
#[test]
fn exact_export_metric_family_mapping_rejects_unsupported_pairs() {
    for family in [
        (Afi::Ipv4, Safi::Multicast),
        (Afi::Ipv6, Safi::Multicast),
        (Afi::Ipv6, Safi::RtConstrain),
    ] {
        assert_eq!(configured_exact_export_family_label(family), None);
    }
}

/// Load-bearing proof: deleting the outbound-constructor initialization call,
/// or any supported-family mapping arm, removes at least one asserted zero
/// child from this fresh registry and makes the test fail.
#[test]
fn outbound_constructor_materializes_route_safety_counter_children() {
    let mut peer_config = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = exact_export_families()
        .into_iter()
        .map(|(family, _)| family)
        .collect();
    let config = TransportConfig::new(peer_config, "192.0.2.10:1179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(8);

    let _session = PeerSession::new(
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

    let exact = counter_samples(&metrics, "bgp_exact_export_rejections_total");
    // The label-count reason is materialized only for the four label-stack
    // families (labeled unicast and VPN, IPv4 and IPv6), and the missing
    // local IPv4 next hop only for IPv4 unicast.
    let label_stack_families = [
        "l3vpn_ipv4_unicast",
        "l3vpn_ipv6_unicast",
        "ipv4_labeled_unicast",
        "ipv6_labeled_unicast",
    ];
    assert_eq!(
        exact.len(),
        exact_export_families().len() * 4 + label_stack_families.len() + 1
    );
    for (_, family) in exact_export_families() {
        let label_count_reason = label_stack_families
            .contains(&family)
            .then_some("multiple_labels_not_negotiated");
        let ipv4_next_hop_reason = (family == "ipv4_unicast").then_some("missing_ipv4_next_hop");
        for reason in [
            "encoding",
            "missing_ipv6_next_hop",
            "ipv4_requires_extended_next_hop",
            "message_too_long",
        ]
        .into_iter()
        .chain(label_count_reason)
        .chain(ipv4_next_hop_reason)
        {
            assert_zero_counter_sample(
                &exact,
                &[
                    ("peer", "192.0.2.10"),
                    ("family", family),
                    ("reason", reason),
                ],
            );
        }
    }
    let malformed = counter_samples(&metrics, "bgp_update_malformed_total");
    assert_eq!(malformed.len(), 3);
    for disposition in ["attribute_discard", "treat_as_withdraw", "session_reset"] {
        assert_zero_counter_sample(
            &malformed,
            &[("peer", "192.0.2.10"), ("disposition", disposition)],
        );
    }
}

/// Load-bearing proof: deleting the accepted-session constructor's
/// initialization call leaves this independent fresh registry empty.
#[tokio::test]
async fn inbound_constructor_materializes_route_safety_counter_children() {
    let mut peer_config = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv6, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "192.0.2.20:2179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connect = TcpStream::connect(listener.local_addr().unwrap());
    let accept = listener.accept();
    let (client, accepted) = tokio::join!(connect, accept);
    let (_server, _) = accepted.unwrap();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(8);

    let _session = PeerSession::new_inbound_with_identity_and_lifecycle(
        config,
        metrics.clone(),
        cmd_rx,
        rib_tx,
        None,
        None,
        client.unwrap(),
        None,
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::default(),
        None,
        None,
        crate::TcpAoRotationGeneration::STARTUP,
    );

    let exact = counter_samples(&metrics, "bgp_exact_export_rejections_total");
    assert_eq!(exact.len(), 4);
    for reason in [
        "encoding",
        "missing_ipv6_next_hop",
        "ipv4_requires_extended_next_hop",
        "message_too_long",
    ] {
        assert_zero_counter_sample(
            &exact,
            &[
                ("peer", "192.0.2.20"),
                ("family", "ipv6_unicast"),
                ("reason", reason),
            ],
        );
    }

    let malformed = counter_samples(&metrics, "bgp_update_malformed_total");
    assert_eq!(malformed.len(), 3);
    for disposition in ["attribute_discard", "treat_as_withdraw", "session_reset"] {
        assert_zero_counter_sample(
            &malformed,
            &[("peer", "192.0.2.20"), ("disposition", disposition)],
        );
    }
}

/// The `peer` metric/log label is the bare neighbor address, never the
/// transport endpoint's `addr:port`.
///
/// Sessions are the only emitter that holds a `SocketAddr`, so this is
/// where the split used to be introduced: session-owned families said
/// `10.0.0.2:179` while RIB-owned families said `10.0.0.2`, and every
/// `by (peer)` join across the two returned empty. A non-179 port here
/// proves the port is dropped rather than merely absent.
#[test]
fn session_peer_label_is_the_bare_neighbor_address() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "10.0.0.2:29179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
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

    assert_eq!(session.peer_label, "10.0.0.2");

    // Construction alone seeds the route-safety series; drive a
    // session-owned counter too, then check the whole registry.
    metrics.record_message_sent(&session.peer_label, "update");
    assert_eq!(
        rustbgpd_telemetry::non_canonical_peer_labels(metrics.registry()),
        Vec::<(String, String)>::new()
    );
}

#[tokio::test]
async fn query_state_sorts_both_paths_limit_vectors_by_numeric_family() {
    let mut session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    for (family, peer_limit, effective_limit) in [
        ((Afi::BgpLs, Safi::BgpLs), 11_u16, 21_u32),
        ((Afi::Ipv4, Safi::FlowSpec), 12, 22),
        ((Afi::Ipv6, Safi::Unicast), 13, 23),
        ((Afi::Ipv4, Safi::Unicast), 14, 24),
    ] {
        negotiated.peer_paths_limits.insert(family, peer_limit);
        negotiated
            .effective_add_path_send_limits
            .insert(family, effective_limit);
    }
    session.negotiated = Some(Arc::new(negotiated));

    let (reply, state) = oneshot::channel();
    assert!(matches!(
        session
            .handle_command(PeerCommand::QueryState { reply })
            .await,
        ControlFlow::Continue(())
    ));
    let state = state.await.unwrap();

    assert_eq!(
        state.peer_paths_limits,
        vec![
            ((Afi::Ipv4, Safi::Unicast), 14),
            ((Afi::Ipv4, Safi::FlowSpec), 12),
            ((Afi::Ipv6, Safi::Unicast), 13),
            ((Afi::BgpLs, Safi::BgpLs), 11),
        ]
    );
    assert_eq!(
        state.effective_add_path_send_limits,
        vec![
            ((Afi::Ipv4, Safi::Unicast), 24),
            ((Afi::Ipv4, Safi::FlowSpec), 22),
            ((Afi::Ipv6, Safi::Unicast), 23),
            ((Afi::BgpLs, Safi::BgpLs), 21),
        ]
    );
}

/// Load-bearing: replacing any `QueryState` max-prefix assignment with a
/// default makes its exact count, finite limit, or headroom assertion fail.
#[tokio::test]
async fn query_state_reports_exact_max_prefix_counts_limits_and_headroom() {
    let mut session = make_test_session(65001, 65002);
    session.config.max_prefixes = Some(9);
    session.config.max_prefixes_ipv4 = Some(4);
    session.config.max_prefixes_ipv6 = Some(6);

    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    assert!(session.remember_known_path(v4, 0));
    assert!(session.remember_known_path(v6, 0));

    let (reply, state) = oneshot::channel();
    assert!(matches!(
        session
            .handle_command(PeerCommand::QueryState { reply })
            .await,
        ControlFlow::Continue(())
    ));
    let state = state.await.unwrap();

    assert_eq!(state.prefix_count, 2);
    assert_eq!(state.max_prefix.prefix_count_ipv4, 1);
    assert_eq!(state.max_prefix.prefix_count_ipv6, 1);
    let rows: Vec<_> = state
        .max_prefix
        .scopes
        .iter()
        .map(|row| (row.family, row.stage, row.usage, row.limit, row.headroom))
        .collect();
    assert_eq!(
        rows,
        [
            ("aggregate", "accepted", 2, 9, 7),
            ("ipv4_unicast", "accepted", 1, 4, 3),
            ("ipv6_unicast", "accepted", 1, 6, 5)
        ]
    );
}

#[tokio::test]
async fn warm_checkpoint_query_uses_current_gr_and_add_path_receive_direction() {
    let mut session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::Unicast),
        (Afi::L2Vpn, Safi::Evpn),
    ];
    negotiated.peer_gr_capable = true;
    negotiated.peer_restart_time = 120;
    negotiated.peer_gr_families = vec![rustbgpd_wire::GracefulRestartFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: true,
    }];
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Receive);
    negotiated
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Send);
    negotiated
        .add_path_families
        .insert((Afi::L2Vpn, Safi::Evpn), AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);

    let (reply, state) = oneshot::channel();
    assert!(matches!(
        session
            .handle_command(PeerCommand::QueryWarmCheckpointState { reply })
            .await,
        ControlFlow::Continue(())
    ));
    let state = state.await.unwrap();

    assert_eq!(state.peer_asn, Some(65002));
    assert_eq!(state.peer_router_id, Some(Ipv4Addr::new(10, 0, 0, 2)));
    assert!(state.peer_gr_capable);
    assert_eq!(state.peer_gr_restart_time, 120);
    assert_eq!(
        state.negotiated_families,
        vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::L2Vpn, Safi::Evpn),
        ]
    );
    assert_eq!(state.peer_gr_families, vec![(Afi::Ipv4, Safi::Unicast)]);
    assert_eq!(
        state.add_path_receive_families,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn),]
    );
}

/// Load-bearing proof: removing the Established-state gate, copying configured
/// families, omitting a negotiated capability, deriving the outbound limit
/// from our advertisement instead of the peer's, omitting the peer/local
/// restart-time cap, or projecting the raw GR capability families instead of
/// their usable intersection makes an exact field assertion below fail.
#[tokio::test]
async fn query_state_projects_established_negotiation_and_capped_gr_runtime() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv6, Safi::Unicast), (Afi::Ipv4, Safi::Unicast)];
    peer_config.add_path_receive = true;
    peer_config.graceful_restart = true;
    peer_config.gr_restart_time = 120;
    let mut session = make_test_session_with_peer_config(peer_config);
    session.config.gr_peer_restart_time_max = 300;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 87,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 7),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65002 },
                Capability::RouteRefresh,
                Capability::EnhancedRouteRefresh,
                Capability::ExtendedMessage,
                Capability::AddPath(vec![rustbgpd_wire::AddPathFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    send_receive: rustbgpd_wire::AddPathMode::Send,
                }]),
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: false,
                    restart_time: 777,
                    families: vec![
                        rustbgpd_wire::GracefulRestartFamily {
                            afi: Afi::Ipv6,
                            safi: Safi::Unicast,
                            forwarding_preserved: false,
                        },
                        rustbgpd_wire::GracefulRestartFamily {
                            afi: Afi::Ipv4,
                            safi: Safi::Unicast,
                            forwarding_preserved: true,
                        },
                        rustbgpd_wire::GracefulRestartFamily {
                            afi: Afi::L2Vpn,
                            safi: Safi::Evpn,
                            forwarding_preserved: true,
                        },
                    ],
                },
            ],
        }))
        .await;

    let (pre_reply, pre_state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply: pre_reply })
        .await;
    assert!(pre_state.await.unwrap().negotiated_session.is_none());

    session.drive_fsm(Event::KeepaliveReceived).await;
    let (reply, state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply })
        .await;
    let negotiated = state
        .await
        .unwrap()
        .negotiated_session
        .expect("Established session exposes negotiated values");
    assert_eq!(
        negotiated.local_address,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
    );
    assert_eq!(negotiated.hold_time, 87);
    assert_eq!(negotiated.keepalive_interval, 29);
    assert_eq!(negotiated.remote_router_id, Ipv4Addr::new(192, 0, 2, 7));
    assert!(negotiated.four_octet_as);
    assert_eq!(negotiated.families, vec![(Afi::Ipv4, Safi::Unicast)]);
    assert_eq!(
        negotiated.add_path_receive_families,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
    assert!(negotiated.peer_route_refresh);
    assert!(negotiated.peer_enhanced_route_refresh);
    assert!(negotiated.peer_extended_message);
    assert_eq!(
        negotiated.outbound_max_message_bytes,
        rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN
    );
    assert!(!negotiated.notification_graceful_restart);
    assert_eq!(
        negotiated.graceful_restart,
        Some(crate::NegotiatedGracefulRestartState {
            peer_families: vec![(Afi::Ipv4, Safi::Unicast)],
            peer_restart_time: 777,
            effective_retention_time: Some(300),
        })
    );
}

/// Load-bearing proof: deriving effective retention solely from peer GR
/// capability, inventing absent capabilities, or reporting the extended
/// outbound limit without the peer capability makes an exact assertion fail.
#[tokio::test]
async fn query_state_with_local_gr_helper_disabled_omits_effective_retention() {
    let mut session = make_test_session(65001, 65002);
    session.config.peer.graceful_restart = false;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 0,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 8),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: false,
                    restart_time: 0,
                    families: vec![rustbgpd_wire::GracefulRestartFamily {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        forwarding_preserved: false,
                    }],
                },
            ],
        }))
        .await;
    session.read_half = None;
    session.drive_fsm(Event::KeepaliveReceived).await;

    let (reply, state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply })
        .await;
    let negotiated = state.await.unwrap().negotiated_session.unwrap();
    assert_eq!(negotiated.local_address, None);
    assert_eq!(negotiated.hold_time, 0);
    assert_eq!(negotiated.keepalive_interval, 0);
    assert!(!negotiated.four_octet_as);
    assert!(!negotiated.peer_route_refresh);
    assert!(!negotiated.peer_enhanced_route_refresh);
    assert!(!negotiated.peer_extended_message);
    assert_eq!(
        negotiated.outbound_max_message_bytes,
        rustbgpd_wire::MAX_MESSAGE_LEN
    );
    assert!(!negotiated.notification_graceful_restart);
    assert_eq!(
        negotiated.graceful_restart,
        Some(crate::NegotiatedGracefulRestartState {
            peer_families: vec![(Afi::Ipv4, Safi::Unicast)],
            peer_restart_time: 0,
            effective_retention_time: None,
        })
    );
}

/// Load-bearing proof: this asserts the value the API reads from a real OPEN
/// exchange, not the peer's offer alone. Both OPENs advertise the RFC 8538 N
/// bit, so the Established session reports notification GR as negotiated.
#[tokio::test]
async fn query_state_reports_notification_gr_when_both_open_bits_are_set() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.graceful_restart = true;
    peer_config.gr_restart_time = 120;
    let mut session = make_test_session_with_peer_config(peer_config);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 7),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: true,
                    restart_time: 120,
                    families: vec![rustbgpd_wire::GracefulRestartFamily {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        forwarding_preserved: false,
                    }],
                },
            ],
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;

    let (reply, state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply })
        .await;
    let negotiated = state.await.unwrap().negotiated_session.unwrap();
    assert!(negotiated.notification_graceful_restart);
    assert!(negotiated.graceful_restart.is_some());
}

/// Load-bearing proof: taking the value from the peer's N bit instead of the
/// negotiated result reports true here and fails this assertion. The peer
/// offers notification GR, but the local helper is disabled, so no direction
/// negotiated it.
#[tokio::test]
async fn query_state_does_not_report_notification_gr_when_local_helper_is_disabled() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.graceful_restart = false;
    let mut session = make_test_session_with_peer_config(peer_config);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 0,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 8),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: true,
                    restart_time: 0,
                    families: vec![rustbgpd_wire::GracefulRestartFamily {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        forwarding_preserved: false,
                    }],
                },
            ],
        }))
        .await;
    session.read_half = None;
    session.drive_fsm(Event::KeepaliveReceived).await;

    let (reply, state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply })
        .await;
    let negotiated = state.await.unwrap().negotiated_session.unwrap();
    assert!(!negotiated.notification_graceful_restart);
}

/// A helper-only neighbor advertises the RFC 8538 N bit without listing any
/// GR family (FRR's default OPEN). It preserves rustbgpd's routes through a
/// planned stop, so the session-level value must be true even though
/// `graceful_restart` has no usable families.
#[tokio::test]
async fn query_state_reports_notification_gr_for_helper_only_peer_without_families() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.graceful_restart = true;
    peer_config.gr_restart_time = 120;
    let mut session = make_test_session_with_peer_config(peer_config);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 9),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: true,
                    restart_time: 120,
                    families: Vec::new(),
                },
            ],
        }))
        .await;

    let (pre_reply, pre_state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply: pre_reply })
        .await;
    assert!(pre_state.await.unwrap().negotiated_session.is_none());

    session.drive_fsm(Event::KeepaliveReceived).await;
    let (reply, state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply })
        .await;
    let negotiated = state.await.unwrap().negotiated_session.unwrap();
    assert!(negotiated.notification_graceful_restart);
    assert!(negotiated.graceful_restart.is_none());
}

/// The same helper-only OPEN without the N bit: rustbgpd's routes are not
/// preserved, so the session-level value is false.
#[tokio::test]
async fn query_state_reports_no_notification_gr_for_helper_only_peer_without_n() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.graceful_restart = true;
    peer_config.gr_restart_time = 120;
    let mut session = make_test_session_with_peer_config(peer_config);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(192, 0, 2, 9),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::GracefulRestart {
                    restart_state: false,
                    notification: false,
                    restart_time: 120,
                    families: Vec::new(),
                },
            ],
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;

    let (reply, state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryState { reply })
        .await;
    let negotiated = state.await.unwrap().negotiated_session.unwrap();
    assert!(!negotiated.notification_graceful_restart);
    assert!(negotiated.graceful_restart.is_none());
}

#[test]
fn connect_failure_is_retained_for_neighbor_diagnostics() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let error = std::io::Error::other(
        "failed to install TCP-AO key (send_id=7, recv_id=9, algorithm=hmac(sha256))",
    );
    session.record_connect_failure(&error);
    assert_eq!(session.last_error, error.to_string());
}

/// `ShutdownUnlessEstablished` decides in one actor turn: an `OpenConfirm`
/// session is shut down and ends the task, and an Established one is kept.
/// Load-bearing proof: dropping the Established check shuts the Established
/// session down; replying without ending the task leaves the not-Established
/// session running, free to establish.
#[tokio::test]
async fn shutdown_unless_established_decides_in_one_actor_turn() {
    async fn open_confirm_session() -> (
        PeerSession,
        tokio::net::TcpStream,
        mpsc::Receiver<RibUpdate>,
    ) {
        let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, server) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.drive_fsm(Event::ManualStart).await;
        session
            .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
            .await;
        assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
        (session, server, rib_rx)
    }

    let (mut session, _server, _rib_rx) = open_confirm_session().await;
    let (reply, shut_down) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::ShutdownUnlessEstablished {
            reply,
            ticket: crate::handle::CommandTicket::default(),
        })
        .await;
    assert!(
        shut_down.await.unwrap().unwrap(),
        "OpenConfirm is shut down"
    );
    assert_eq!(flow, std::ops::ControlFlow::Break(()), "the task ends");

    let (mut session, _server, _rib_rx) = open_confirm_session().await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let (reply, shut_down) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::ShutdownUnlessEstablished {
            reply,
            ticket: crate::handle::CommandTicket::default(),
        })
        .await;
    assert!(!shut_down.await.unwrap().unwrap(), "Established is refused");
    assert_eq!(flow, std::ops::ControlFlow::Continue(()));
    assert_eq!(session.fsm.state(), SessionState::Established, "kept");
}

/// `CollisionDumpUnlessEstablished` decides in one actor turn (RFC 4271
/// §6.8): an `OpenConfirm` collision loser sends Cease/7 and ends the task,
/// and an Established session keeps running with nothing sent.
/// Load-bearing proof: dumping without the Established check closes the
/// Established session with Cease/7.
#[tokio::test]
async fn collision_dump_unless_established_keeps_an_established_session() {
    async fn open_confirm_session() -> (
        PeerSession,
        tokio::net::TcpStream,
        mpsc::Receiver<RibUpdate>,
    ) {
        let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, server) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.drive_fsm(Event::ManualStart).await;
        session
            .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
            .await;
        assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
        (session, server, rib_rx)
    }

    let (mut session, _server, _rib_rx) = open_confirm_session().await;
    let (reply, dumped) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::CollisionDumpUnlessEstablished {
            reply,
            ticket: crate::handle::CommandTicket::default(),
        })
        .await;
    assert!(dumped.await.unwrap().unwrap(), "OpenConfirm is dumped");
    assert_eq!(flow, std::ops::ControlFlow::Break(()), "the task ends");
    assert!(session.stop_requested, "dumped as a collision loser");

    let (mut session, _server, _rib_rx) = open_confirm_session().await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let (reply, dumped) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::CollisionDumpUnlessEstablished {
            reply,
            ticket: crate::handle::CommandTicket::default(),
        })
        .await;
    assert!(!dumped.await.unwrap().unwrap(), "Established is kept");
    assert_eq!(flow, std::ops::ControlFlow::Continue(()));
    assert_eq!(session.fsm.state(), SessionState::Established, "kept");
    assert!(
        !session.stop_requested,
        "no Cease/7 for the Established session"
    );
}

/// Both `PeerCommand::Shutdown` and `PeerCommand::ShutdownUnlessEstablished`
/// must send Cease/2 (`ADMINISTRATIVE_SHUTDOWN`) before closing TCP in
/// `OpenSent` and `OpenConfirm`, and send nothing in `Connect` and `Active`.
#[tokio::test]
async fn shutdown_commands_send_cease_in_open_sent_and_open_confirm_only() {
    #[derive(Clone, Copy)]
    enum Kind {
        Shutdown,
        ShutdownUnlessEstablished,
    }
    #[derive(Clone, Copy)]
    enum State {
        Connect,
        Active,
        OpenSent,
        OpenConfirm,
    }

    for kind in [Kind::Shutdown, Kind::ShutdownUnlessEstablished] {
        for state in [
            State::Connect,
            State::Active,
            State::OpenSent,
            State::OpenConfirm,
        ] {
            let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
            let mut server = match state {
                State::Connect => {
                    session.drive_fsm(Event::ManualStart).await;
                    assert_eq!(session.fsm.state(), SessionState::Connect);
                    None
                }
                State::Active => {
                    session.drive_fsm(Event::ManualStart).await;
                    session.drive_fsm(Event::TcpConnectionFails).await;
                    assert_eq!(session.fsm.state(), SessionState::Active);
                    None
                }
                State::OpenSent => {
                    let (client, server) = connected_stream_pair().await;
                    session.test_install_stream(client);
                    session.drive_fsm(Event::ManualStart).await;
                    assert_eq!(session.fsm.state(), SessionState::OpenSent);
                    Some(server)
                }
                State::OpenConfirm => {
                    let (client, server) = connected_stream_pair().await;
                    session.test_install_stream(client);
                    session.drive_fsm(Event::ManualStart).await;
                    session
                        .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
                        .await;
                    assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
                    Some(server)
                }
            };

            let flow = match kind {
                Kind::Shutdown => session.handle_command(PeerCommand::Shutdown).await,
                Kind::ShutdownUnlessEstablished => {
                    let (reply, rx) = oneshot::channel();
                    let flow = session
                        .handle_command(PeerCommand::ShutdownUnlessEstablished {
                            reply,
                            ticket: crate::handle::CommandTicket::default(),
                        })
                        .await;
                    assert!(rx.await.unwrap().unwrap());
                    flow
                }
            };
            assert_eq!(flow, std::ops::ControlFlow::Break(()));
            session.join_closed_writer().await;

            if let Some(server) = server.as_mut() {
                let notif = read_until_notification(server).await;
                assert_eq!(notif.code, NotificationCode::Cease);
                assert_eq!(notif.subcode, cease_subcode::ADMINISTRATIVE_SHUTDOWN);
            } else {
                assert_eq!(
                    session.fsm.state(),
                    match state {
                        State::Connect => SessionState::Connect,
                        State::Active => SessionState::Active,
                        _ => unreachable!(),
                    }
                );
            }
        }
    }
}

/// `CollisionDump` and `CollisionDumpUnlessEstablished` send and count Cease/7
/// only when a BGP connection exists (`OpenSent`, `OpenConfirm`, or
/// `Established` for unconditional `CollisionDump`), and stay silent with zero
/// notification count in `Idle`, `Connect`, and `Active`.
#[tokio::test]
async fn collision_dump_sends_cease7_only_when_connected() {
    #[derive(Clone, Copy)]
    enum State {
        Idle,
        Connect,
        Active,
        OpenSent,
        OpenConfirm,
        Established,
    }

    for state in [
        State::Idle,
        State::Connect,
        State::Active,
        State::OpenSent,
        State::OpenConfirm,
        State::Established,
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let mut server = match state {
            State::Idle => {
                assert_eq!(session.fsm.state(), SessionState::Idle);
                None
            }
            State::Connect => {
                session.drive_fsm(Event::ManualStart).await;
                assert_eq!(session.fsm.state(), SessionState::Connect);
                None
            }
            State::Active => {
                session.drive_fsm(Event::ManualStart).await;
                session.drive_fsm(Event::TcpConnectionFails).await;
                assert_eq!(session.fsm.state(), SessionState::Active);
                None
            }
            State::OpenSent => {
                let (client, server) = connected_stream_pair().await;
                session.test_install_stream(client);
                session.drive_fsm(Event::ManualStart).await;
                assert_eq!(session.fsm.state(), SessionState::OpenSent);
                Some(server)
            }
            State::OpenConfirm => {
                let (client, server) = connected_stream_pair().await;
                session.test_install_stream(client);
                session.drive_fsm(Event::ManualStart).await;
                session
                    .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
                    .await;
                assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
                Some(server)
            }
            State::Established => {
                let (client, server) = connected_stream_pair().await;
                session.test_install_stream(client);
                session.drive_fsm(Event::ManualStart).await;
                session
                    .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
                    .await;
                session.drive_fsm(Event::KeepaliveReceived).await;
                assert_eq!(session.fsm.state(), SessionState::Established);
                Some(server)
            }
        };

        let flow = session.handle_command(PeerCommand::CollisionDump).await;
        assert_eq!(flow, std::ops::ControlFlow::Break(()));
        session.join_closed_writer().await;

        let sent = session.config.neighbor_counters.notifications_sent();
        if let Some(server) = server.as_mut() {
            let notif = read_until_notification(server).await;
            assert_eq!(notif.code, NotificationCode::Cease);
            assert_eq!(
                notif.subcode,
                cease_subcode::CONNECTION_COLLISION_RESOLUTION
            );
            assert_eq!(sent, 1, "connected collision dump must count Cease/7");
            let notifications = counter_samples(&session.metrics, "bgp_messages_sent_total")
                .into_iter()
                .find(|(labels, _)| {
                    labels.get("peer") == Some(&session.peer_label)
                        && labels.get("type").map(String::as_str) == Some("notification")
                });
            assert_eq!(notifications.map(|(_, count)| count), Some(1.0));
        } else {
            assert_eq!(
                sent, 0,
                "unconnected collision dump must not count a NOTIFICATION"
            );
        }
    }
}

/// A conditional retirement whose caller stopped waiting is withdrawn: the
/// session reaching it later neither dumps nor shuts down, whatever its
/// state, and keeps running.
/// Load-bearing proof: ignoring the ticket dumps the `OpenConfirm` session.
#[tokio::test]
async fn a_withdrawn_conditional_retirement_is_a_no_op() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
        .await;
    assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
    let withdrawn = || {
        let ticket = crate::handle::CommandTicket::default();
        assert!(ticket.claim(), "the caller withdraws it");
        ticket
    };
    for command in [
        |reply, ticket| PeerCommand::CollisionDumpUnlessEstablished { reply, ticket },
        |reply, ticket| PeerCommand::ShutdownUnlessEstablished { reply, ticket },
        |reply, ticket| PeerCommand::ShutdownUnlessConnected { reply, ticket },
    ] {
        let (reply, outcome) = oneshot::channel();
        let flow = session.handle_command(command(reply, withdrawn())).await;
        assert_eq!(flow, std::ops::ControlFlow::Continue(()), "keeps running");
        assert!(outcome.await.is_err(), "no outcome is reported");
        assert!(!session.stop_requested);
        assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
    }
}

/// `ShutdownUnlessConnected` also keeps a session mid-handshake, in the same
/// actor turn, and shuts down one with no connection past TCP.
/// Load-bearing proof: sparing only Established shuts the `OpenConfirm`
/// session down.
#[tokio::test]
async fn shutdown_unless_connected_keeps_a_handshake() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
        .await;
    assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
    let (reply, shut_down) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::ShutdownUnlessConnected {
            reply,
            ticket: crate::handle::CommandTicket::default(),
        })
        .await;
    assert!(!shut_down.await.unwrap().unwrap(), "OpenConfirm is kept");
    assert_eq!(flow, std::ops::ControlFlow::Continue(()));
    assert_eq!(session.fsm.state(), SessionState::OpenConfirm);

    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.drive_fsm(Event::ManualStart).await;
    assert!(matches!(
        session.fsm.state(),
        SessionState::Connect | SessionState::Active
    ));
    let (reply, shut_down) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::ShutdownUnlessConnected {
            reply,
            ticket: crate::handle::CommandTicket::default(),
        })
        .await;
    assert!(
        shut_down.await.unwrap().unwrap(),
        "no connection past TCP is shut down"
    );
    assert_eq!(flow, std::ops::ControlFlow::Break(()));
}

/// A session whose `PeerUp` is still held for a full RIB mailbox answers the
/// warm-checkpoint query as Established. The checkpoint still fails closed:
/// the RIB's session fence rejects an identity it has not registered.
#[tokio::test]
async fn warm_checkpoint_of_a_held_peer_up_fails_at_the_rib_session_fence() {
    let (mut session, _unregistered) = make_test_session_with_rib(65001, 65002);
    let (held_tx, _held_rx) = mpsc::channel(1);
    held_tx.try_send(placeholder_routes_received()).unwrap();
    session.rib_tx = held_tx;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert!(
        session
            .rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::PeerUp { .. })),
        "the RIB has not admitted this session's PeerUp"
    );
    let (reply, state) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::QueryWarmCheckpointState { reply })
        .await;
    let state = state.await.unwrap();
    assert_eq!(state.fsm_state, SessionState::Established);

    let (rib_tx, rib_rx) = mpsc::channel(8);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let manager_task = tokio::spawn(manager.run());
    let (reply, snapshot) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryWarmMrtSnapshot {
            views: vec![rustbgpd_rib::WarmMrtSnapshotView {
                peer: session.rib_peer(),
                session_id: session.session_identity.id,
                peer_asn: state.peer_asn.unwrap(),
                peer_router_id: state.peer_router_id.unwrap(),
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                add_path_receive: false,
            }],
            budget: rustbgpd_rib::WarmMrtSnapshotBudget {
                deadline: Instant::now() + Duration::from_secs(30),
                cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                max_materialized_bytes: usize::MAX,
            },
            reply,
        })
        .await
        .unwrap();
    let error = snapshot
        .await
        .unwrap()
        .map(|_| ())
        .expect_err("a checkpoint must not record a session the RIB has not registered");
    assert!(error.contains("changed active session"), "{error}");
    drop(rib_tx);
    manager_task.await.unwrap();
}
