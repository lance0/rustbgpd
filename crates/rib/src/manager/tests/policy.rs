use super::*;
use crate::PeerId;
use crate::test_support::peer_v4;

#[tokio::test]
async fn export_policy_counter_records_single_best_permit() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let update = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(update.announce.len(), 1);

    assert!(
        (policy_metric_value(&metrics, "10.0.0.2", "inline", "export", "permit") - 1.0).abs()
            < f64::EPSILON
    );
    let stats = query_neighbor_policy_stats(&tx, target).await;
    assert_eq!(stats.export_policy_routes_permitted, 1);
    assert_eq!(stats.export_policy_routes_denied, 0);

    // Peer-down drops the RIB's reference to the session's export totals
    // with the rest of the per-peer state, so the map stays bounded across
    // peer churn. The totals themselves live in the neighbor's handle (a
    // session without a staged handle, as here, counts into a fresh one);
    // `export_policy_totals_survive_a_session_reset` in the transport tests
    // pins that a neighbor's handle keeps counting across sessions.
    tx.send(RibUpdate::PeerDown {
        peer: target,
        session_id: 0,
    })
    .await
    .unwrap();
    let stats_after = query_neighbor_policy_stats(&tx, target).await;
    assert_eq!(
        stats_after.export_policy_routes_permitted, 0,
        "PeerDown must drop the RIB's export totals reference; saw {stats_after:?}"
    );
    assert_eq!(stats_after.export_policy_routes_denied, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn graceful_restart_clears_export_policy_stats() {
    // Mirror of the PeerDown cleanup assertion: a GR-driven teardown also
    // drops the RIB's reference to the session's export totals. The next
    // session stages its neighbor's handle again before `PeerUp`.
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = fixture_delivery(out_rx.recv()).await.unwrap();

    let stats = query_neighbor_policy_stats(&tx, target).await;
    assert_eq!(stats.export_policy_routes_permitted, 1);

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: target,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    let stats_after = query_neighbor_policy_stats(&tx, target).await;
    assert_eq!(
        stats_after.export_policy_routes_permitted, 0,
        "PeerGracefulRestart must drop the RIB's export totals reference; saw {stats_after:?}"
    );
    assert_eq!(stats_after.export_policy_routes_denied, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn explain_advertised_route_does_not_increment_export_policy_counter() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = fixture_delivery(out_rx.recv()).await.unwrap();

    let before = policy_metric_value(&metrics, "10.0.0.2", "inline", "export", "permit");
    let explain = query_explain_advertised_route(&tx, target, Prefix::V4(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    let after = policy_metric_value(&metrics, "10.0.0.2", "inline", "export", "permit");
    assert!((after - before).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn export_policy_blocks_denied() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let export_policy = PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(denied_prefix)),
            ge: None,
            le: None,
            action: PolicyAction::Deny,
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
        }],
        default_action: PolicyAction::Permit,
    }]);

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(export_policy),
        None,
        metrics.clone(),
    );
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    // This route matches the deny entry
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(denied_prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Force serialization
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    // Should NOT have received the denied route
    assert!(out_rx.try_recv().is_err());
    assert!(
        (policy_metric_value(&metrics, "10.0.0.2", "inline", "export", "deny") - 1.0).abs()
            < f64::EPSILON
    );
    let stats = query_neighbor_policy_stats(&tx, target).await;
    assert_eq!(stats.export_policy_routes_permitted, 0);
    assert_eq!(stats.export_policy_routes_denied, 1);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn query_advertised_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut _out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Wait for distribution
    let routes = collect_advertised_routes(&tx, target).await;
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn per_peer_export_policy() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let allowed_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Peer1 gets a deny policy on 10.0.0.0/8, peer2 has no per-peer policy
    let peer1_export = Some(PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(denied_prefix)),
            ge: None,
            le: None,
            action: PolicyAction::Deny,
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
        }],
        default_action: PolicyAction::Permit,
    }]));

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 3));

    let (send_filtered, mut recv_filtered) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: peer1,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: send_filtered,
        export_policy: peer1_export,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut recv_filtered).await;

    let (send_unfiltered, mut recv_unfiltered) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: peer2,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: send_unfiltered,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut recv_unfiltered).await;

    // Source peer sends both prefixes
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(super::lifecycle::test_routes_received(
        source,
        vec![
            make_route(denied_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(allowed_prefix, Ipv4Addr::new(10, 0, 0, 1)),
        ],
    ))
    .await
    .unwrap();

    // Peer1: should get only the allowed prefix (denied_prefix blocked)
    let filtered = fixture_delivery(recv_filtered.recv()).await.unwrap();
    assert_eq!(filtered.announce.len(), 1);
    assert_eq!(filtered.announce[0].prefix, Prefix::V4(allowed_prefix));

    // Peer2: should get both (no per-peer policy, no global policy)
    let unfiltered = fixture_delivery(recv_unfiltered.recv()).await.unwrap();
    assert_eq!(unfiltered.announce.len(), 2);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "scenario test keeps policy setup, stimulus, and assertions together"
)]
async fn replace_peer_export_policy_resyncs_outbound_state_and_emits_policy_filtered_event() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let deny_chain = Some(PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(denied_prefix)),
            ge: None,
            le: None,
            action: PolicyAction::Deny,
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
        }],
        default_action: PolicyAction::Permit,
    }]));

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    // The target session's accepted context names its interface; the event
    // records it as the target's scope.
    tx.send(RibUpdate::SetPeerSourceContext {
        peer: target,
        session_id: 0,
        context: Arc::new(crate::update::PeerSourceContext {
            exact_export_families: Vec::new(),
            dampening_admission: None,
            peer_interface: Some("eth1".into()),
            accepted_dynamic_range: None,
            route_server_client: false,
        }),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    // The source route records the interface it was learned on.
    let mut source_route = make_route(denied_prefix, Ipv4Addr::new(10, 0, 0, 1));
    source_route.aspa_context = crate::route::AspaContextId::intern_scoped(
        rustbgpd_wire::AspaValidationContext::default(),
        Some("eth0"),
    );
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![source_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let initial = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(initial.announce.len(), 1);
    assert_eq!(initial.unicast_withdrawals().count(), 0);

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: deny_chain.clone(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));

    let update = fixture_delivery(out_rx.recv()).await.unwrap();
    assert!(update.announce.is_empty());
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(denied_prefix), 0)]
    );

    // The target is scoped, so an unscoped peer filter would not match it.
    let history = query_route_event_history(
        &tx,
        None,
        Some(Afi::Ipv4),
        Some(Prefix::V4(denied_prefix)),
        10,
    )
    .await;
    let policy_filtered = history
        .iter()
        .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
        .collect::<Vec<_>>();
    assert_eq!(policy_filtered.len(), 1);
    assert_eq!(policy_filtered[0].peer, Some(source.addr()));
    assert_eq!(policy_filtered[0].target_peer, Some(target.addr()));
    assert_eq!(policy_filtered[0].reason, "policy_denied");
    assert_eq!(policy_filtered[0].peer_interface().as_deref(), Some("eth0"));
    assert_eq!(
        policy_filtered[0].target_peer_interface().as_deref(),
        Some("eth1")
    );

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: deny_chain,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert_eq!(reply_rx.await.unwrap(), Ok(()));
    // The target is scoped, so an unscoped peer filter would not match it.
    let history = query_route_event_history(
        &tx,
        None,
        Some(Afi::Ipv4),
        Some(Prefix::V4(denied_prefix)),
        10,
    )
    .await;
    assert_eq!(
        history
            .iter()
            .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
            .count(),
        1,
        "unchanged policy denial should not emit duplicate route events"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn export_policy_match_next_hop_filters_route() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    let export_policy = Some(PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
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
            match_next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }]));

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    assert!(
        out_rx.try_recv().is_err(),
        "export policy should filter the route by next-hop"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn explain_advertised_route_reports_no_best_route() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let explain = query_explain_advertised_route(&tx, target, prefix).await;
    assert_eq!(
        explain.decision,
        crate::update::ExplainDecision::NoBestRoute
    );
    assert_eq!(explain.reasons[0].code, "no_best_route");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn explain_advertised_route_reports_policy_deny_without_mutation() {
    let (tx, rx) = mpsc::channel(64);
    let deny_policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        default_action: rustbgpd_policy::PolicyAction::Deny,
        entries: vec![],
    }]);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(deny_policy),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
    );
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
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

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let explain = query_explain_advertised_route(&tx, target, prefix).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(explain.reasons[0].code, "policy_denied");

    let advertised = collect_advertised_routes(&tx, target).await;
    assert!(advertised.is_empty());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn export_as_path_regex_still_filters_through_distribution() {
    // Pins the lazy-AS_PATH-string gate on the RIB distribution path: an export
    // policy that denies on a `match_as_path` regex must still filter a matching
    // route (the gate has to render the string and run the regex) while permitting
    // a non-matching one. A broken gate that skipped the string when needed would
    // run the regex against "" and wrongly permit the matching route.
    assert_export_denies_65200(deny_as_path_65200()).await;
}

pub(super) fn deny_as_path_65200() -> rustbgpd_policy::PolicyChain {
    use rustbgpd_policy::{
        AsPathRegex, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
    };
    let deny_65200 = PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Deny,
        match_community: vec![],
        match_as_path: Some(AsPathRegex::new("_65200_").unwrap()),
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
    };
    PolicyChain::new(vec![Policy {
        entries: vec![deny_65200],
        default_action: PolicyAction::Permit,
    }])
}

#[tokio::test]
async fn export_as_path_regex_set_filters_through_distribution() {
    use rustbgpd_policy::{NamedPolicy, PolicyChain, rpol::compile_rpol, sets::SetStore};

    let compiled = compile_rpol(
        r#"as-path-set upstreams { "^65400_", "_65200$" }
           policy p { term block { if route.as-path in upstreams { reject } } }"#,
        &mut SetStore::new(),
    )
    .unwrap();
    let policy = NamedPolicy::from_rpol("p".into(), std::sync::Arc::new(compiled));
    assert_export_denies_65200(PolicyChain::from_named(vec![policy])).await;
}

async fn assert_export_denies_65200(export_policy: rustbgpd_policy::PolicyChain) {
    use rustbgpd_wire::{AsPath, AsPathSegment, PathAttribute};

    let with_as_path = |prefix: Ipv4Prefix, asns: Vec<u32>| Route {
        attributes: AttrSet::new(vec![PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(asns)],
        })]),
        ..make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))
    };
    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let permitted_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let denied = with_as_path(denied_prefix, vec![65100, 65200]);
    let permitted = with_as_path(permitted_prefix, vec![65100, 65300]);

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(export_policy),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![denied, permitted],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let advertised = collect_advertised_routes(&tx, target).await;
    let prefixes: Vec<_> = advertised.iter().map(|r| r.prefix).collect();

    assert!(
        prefixes.contains(&Prefix::V4(permitted_prefix)),
        "AS_PATH not matching the deny regex must be advertised; saw {prefixes:?}"
    );
    assert!(
        !prefixes.contains(&Prefix::V4(denied_prefix)),
        "AS_PATH matching the deny regex must be filtered (string rendered + regex \
         applied through the gated export path); saw {prefixes:?}"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one direct-export scenario pins route, explain, metric attribution, and scalar totals"
)]
async fn explain_advertised_route_reports_modifications() {
    let (tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let export_policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        default_action: rustbgpd_policy::PolicyAction::Permit,
        entries: vec![rustbgpd_policy::PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: rustbgpd_policy::RouteModifications {
                set_local_pref: Some(200),
                ..rustbgpd_policy::RouteModifications::default()
            },
            action: rustbgpd_policy::PolicyAction::Permit,
        }],
    }]);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(export_policy),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    drain_eor(&mut out_rx).await;

    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
    );
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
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

    let update = fixture_delivery(out_rx.recv())
        .await
        .expect("permitted route emitted");
    assert_eq!(update.announce.len(), 1);

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let explain = query_explain_advertised_route(&tx, target, prefix).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(explain.route_peer, Some(source));
    assert_eq!(
        explain.route_type,
        Some(rustbgpd_policy::RouteType::External)
    );
    assert_eq!(explain.modifications.set_local_pref, Some(200));
    assert_eq!(explain.reasons[0].code, "ebgp_route");
    assert_eq!(explain.reasons[1].code, "policy_permitted");
    assert!(
        explain.reasons[1]
            .message
            .contains(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
    );
    assert!(
        (policy_metric_value(
            &metrics,
            "10.0.0.2",
            rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION,
            "export",
            "permit"
        ) - 1.0)
            .abs()
            < f64::EPSILON
    );
    let stats = query_neighbor_policy_stats(&tx, target).await;
    assert_eq!(stats.export_policy_routes_permitted, 1);
    assert_eq!(stats.export_policy_routes_denied, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn explain_advertised_route_reports_ipv6_next_hop_override() {
    let (tx, rx) = mpsc::channel(64);
    let export_policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        default_action: rustbgpd_policy::PolicyAction::Permit,
        entries: vec![rustbgpd_policy::PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: rustbgpd_policy::RouteModifications {
                set_next_hop: Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V6(
                    "2001:db8::42".parse().unwrap(),
                ))),
                ..rustbgpd_policy::RouteModifications::default()
            },
            action: rustbgpd_policy::PolicyAction::Permit,
        }],
    }]);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(export_policy),
        sendable_families: vec![(Afi::Ipv6, Safi::Unicast)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let prefix = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_v6_route(prefix, "2001:db8::1".parse().unwrap())],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let explain = query_explain_advertised_route(&tx, target, Prefix::V6(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(
        explain.next_hop,
        Some(IpAddr::V6("2001:db8::42".parse().unwrap()))
    );

    drop(tx);
    handle.await.unwrap();
}

/// An IPv4 `set next-hop` does not apply to an IPv6 unicast route (RFC 2545
/// §3; as FRR's `set ip next-hop`): neither the staged route nor the
/// transport override carries it, so export never selects an IPv4 next hop
/// for an IPv6 `MP_REACH_NLRI`.
#[tokio::test]
async fn export_ipv4_next_hop_does_not_apply_to_an_ipv6_route() {
    let (tx, rx) = mpsc::channel(64);
    let export_policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        default_action: rustbgpd_policy::PolicyAction::Permit,
        entries: vec![rustbgpd_policy::PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: rustbgpd_policy::RouteModifications {
                set_next_hop: Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(
                    Ipv4Addr::new(192, 0, 2, 9),
                ))),
                ..rustbgpd_policy::RouteModifications::default()
            },
            action: rustbgpd_policy::PolicyAction::Permit,
        }],
    }]);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(export_policy),
        sendable_families: vec![(Afi::Ipv6, Safi::Unicast)],
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let received: IpAddr = "2001:db8::1".parse().unwrap();
    let prefix = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 64);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_v6_route(prefix, "2001:db8::1".parse().unwrap())],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let update = fixture_delivery(out_rx.recv())
        .await
        .expect("permitted route emitted");
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].next_hop, received);
    assert_eq!(update.next_hop_override.as_slice(), [None]);
    let explain = query_explain_advertised_route(&tx, target, Prefix::V6(prefix)).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(explain.next_hop, Some(received));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn peer_down_cleans_up_export_policy() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (out_tx, _out_rx) = mpsc::channel(64);
    let policy = Some(PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
            ge: None,
            le: None,
            action: PolicyAction::Deny,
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
        }],
        default_action: PolicyAction::Permit,
    }]));

    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    tx.send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .await
    .unwrap();

    // Query to confirm loop processed PeerDown
    let routes = collect_advertised_routes(&tx, peer).await;
    assert!(routes.is_empty());

    drop(tx);
    handle.await.unwrap();
}

/// ADR-0096 explain slice: an `.rpol` Deny names the deciding
/// `<chain-ref>:<term>`, while a Permit retains the chain-default label even
/// when a configured member has that literal name, and an anonymous Deny stays
/// `inline`. Live per-term hit counters remain queryable, and explain itself
/// does not count (side-effect-free).
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end walk: install, distribute, explain, query counters"
)]
async fn explain_disambiguates_literal_chain_default_name_and_reports_term_hits() {
    const RPOL: &str = r"
policy chain_default_permit {
    term block-doc {
        if route.prefix == 203.0.113.0/24 { reject }
    }
}
";
    let file = rustbgpd_policy::rpol::RpolFile::parse(RPOL).expect("clean rpol");
    let mut store = rustbgpd_policy::sets::SetStore::new();
    let compiled = file
        .compile_policy("chain_default_permit", &[], &mut store)
        .expect("policy exists");
    let compiled = Arc::new(compiled);
    let chain =
        rustbgpd_policy::PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy::from_rpol(
            "chain_default_permit".to_string(),
            Arc::clone(&compiled),
        )]);
    let anonymous_chain =
        rustbgpd_policy::PolicyChain::from_named(vec![rustbgpd_policy::NamedPolicy {
            name: None,
            policy: rustbgpd_policy::Policy {
                entries: Vec::new(),
                default_action: rustbgpd_policy::PolicyAction::Permit,
            },
            rpol: Some(compiled),
            honor_tail: false,
        }]);

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let roster = manager.export_roster();
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(chain),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // One route the rpol term rejects, one it falls through to permit.
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let explain = query_explain_advertised_route(&tx, target, prefix).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(explain.reasons[0].code, "policy_denied");
    assert_eq!(
        explain.reasons[0].message,
        "export policy \"chain_default_permit:block-doc\" denied this route"
    );

    let permitted_prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let permitted = query_explain_advertised_route(&tx, target, permitted_prefix).await;
    assert_eq!(
        permitted.decision,
        crate::update::ExplainDecision::Advertise
    );
    let permit_reason = permitted
        .reasons
        .iter()
        .find(|reason| reason.code == "policy_permitted")
        .expect("permitted export policy reason");
    assert_eq!(
        permit_reason.message, "export policy \"chain_default_permit\" permitted this route",
        "Permit attribution must not inherit the literal member's term suffix"
    );

    // Live counters: the two distributed routes evaluated once each;
    // the deny term matched exactly one. The explain above must not
    // have counted (side-effect-free read).
    let hits = published_export_rows(&tx, &roster, None).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].peer, Some(target));
    assert_eq!(hits[0].evals, 2);
    assert_eq!(hits[0].terms.len(), 1);
    assert_eq!(
        hits[0].terms[0].policy.as_deref(),
        Some("chain_default_permit")
    );
    assert_eq!(hits[0].terms[0].term.as_deref(), Some("block-doc"));
    assert_eq!(hits[0].terms[0].hits, 1);

    // The peer-filtered form answers the same; an unknown peer answers
    // empty.
    let filtered = published_export_rows(&tx, &roster, Some(target)).await;
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].terms[0].hits, 1);
    let missing =
        published_export_rows(&tx, &roster, Some(peer_v4(Ipv4Addr::new(192, 0, 2, 99)))).await;
    assert!(missing.is_empty());

    // An anonymous `.rpol` Deny has no stable member identity. Its term must
    // not escape into the operator label as `inline:<term>`.
    let anonymous_target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (anonymous_out_tx, mut anonymous_out_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: anonymous_target,
        peer_asn: 65003,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 3),
        outbound_tx: anonymous_out_tx,
        export_policy: Some(anonymous_chain),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    // Registration also emits the already-known permitted route before EOR;
    // keep the receiver live so initial staging cannot backpressure the actor.
    assert!(anonymous_out_rx.recv().await.is_some());
    let anonymous = query_explain_advertised_route(&tx, anonymous_target, prefix).await;
    assert_eq!(anonymous.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(
        anonymous.reasons[0].message,
        "export policy \"inline\" denied this route"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Chain for the export-memo manager test. First-match-wins: ASN 65001
/// takes the neighbor-set term (`mods.0`); everyone else takes the
/// AS_PATH-regex term (`mods.1` — the regex also forces the
/// `requires_as_path_string` / memoized-aspath evaluation path).
fn export_memo_test_chain() -> (
    rustbgpd_policy::PolicyChain,
    rustbgpd_policy::RouteModifications,
    rustbgpd_policy::RouteModifications,
) {
    use rustbgpd_policy::{
        AsPathRegex, NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement,
        RouteModifications,
    };

    let mods_asn65001 = RouteModifications {
        set_med: Some(100),
        communities_add: vec![0xFDE8_0001], // 65000:1
        ..Default::default()
    };
    let mods_everyone_else = RouteModifications {
        set_med: Some(200),
        communities_add: vec![0xFDE8_0002], // 65000:2
        ..Default::default()
    };
    let statement = |action| PolicyStatement {
        prefix: None,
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
    };
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![
            PolicyStatement {
                match_neighbor_set: Some(
                    NeighborSetMatch {
                        addresses: vec![],
                        remote_asns: vec![65001],
                        peer_groups: vec![],
                    }
                    .into(),
                ),
                modifications: mods_asn65001.clone(),
                ..statement(PolicyAction::Permit)
            },
            PolicyStatement {
                match_as_path: Some(AsPathRegex::new("_65100_").unwrap()),
                modifications: mods_everyone_else.clone(),
                ..statement(PolicyAction::Permit)
            },
        ],
        default_action: PolicyAction::Deny,
    }]);
    (chain, mods_asn65001, mods_everyone_else)
}

/// Export-memo equivalence at the manager level: peers whose chain
/// evaluation yields identical modifications must receive byte-identical
/// attributes backed by ONE shared allocation, while a peer-varying
/// match (neighbor-set) must land in its own correctly-modified set.
/// Expected attributes are derived through the pre-memo path
/// (private clone + `apply_modifications`) as the oracle.
#[tokio::test]
async fn export_memo_shares_identical_modified_attrs_and_keys_peer_varying_chains() {
    use rustbgpd_policy::{RouteModifications, apply_modifications};

    let (export_policy, mods_asn65001, mods_everyone_else) = export_memo_test_chain();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(export_policy),
        None,
        BgpMetrics::new(),
    );
    let handle = tokio::spawn(manager.run());

    // Peer A (ASN 65001) is the peer-varying case; B and C (ASN 65000)
    // share the everyone-else verdict.
    let mut receivers = Vec::new();
    for (host, asn) in [(2u8, 65001u32), (3, 65000), (4, 65000)] {
        let (out_tx, mut out_rx) = mpsc::channel(64);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer: peer_v4(Ipv4Addr::new(10, 0, 0, host)),
            peer_asn: asn,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        })
        .await
        .unwrap();
        drain_eor(&mut out_rx).await;
        receivers.push(out_rx);
    }

    // One route, flooded to all three peers in a single distribution pass.
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let route = make_route_with_as_path(prefix, Ipv4Addr::new(10, 0, 0, 1), vec![65100, 65200]);
    let source_attrs = Arc::clone(&route.attributes);

    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 0, 0, 1)), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(10, 0, 0, 1)),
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

    let updates: Vec<OutboundRouteUpdate> = {
        let mut v = Vec::new();
        for rx in &mut receivers {
            v.push(fixture_delivery(rx.recv()).await.unwrap());
        }
        v
    };
    for update in &updates {
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.next_hop_override.as_slice(), [None]);
    }

    // Oracle: the pre-memo private-clone path.
    let oracle = |mods: &RouteModifications| {
        let mut attrs = source_attrs.to_vec();
        assert!(apply_modifications(&mut attrs, mods).is_none());
        attrs
    };
    let a = &updates[0].announce[0];
    let b = &updates[1].announce[0];
    let c = &updates[2].announce[0];
    assert_eq!(*a.attributes, oracle(&mods_asn65001));
    assert_eq!(*b.attributes, oracle(&mods_everyone_else));
    assert_eq!(*c.attributes, oracle(&mods_everyone_else));

    // Structural proof of the fix: identical verdicts share ONE
    // allocation; the peer-varying verdict does not.
    assert!(Arc::ptr_eq(&b.attributes, &c.attributes));
    assert!(!Arc::ptr_eq(&a.attributes, &b.attributes));
    assert!(!Arc::ptr_eq(&a.attributes, &source_attrs));
    assert!(!Arc::ptr_eq(&b.attributes, &source_attrs));

    drop(tx);
    handle.await.unwrap();
}

/// A single-best export where the policy *adds* `NO_ADVERTISE` (permit +
/// `communities_add`) is a policy suppression: it must surface in the
/// policy-filtered view exactly like the deny arm. The multipath body
/// already recorded it; the single-best tail silently withheld the route
/// with no filtered-routes entry.
#[tokio::test]
async fn single_best_policy_added_no_advertise_emits_policy_filtered_event() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let chain = Some(PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(prefix)),
            ge: None,
            le: None,
            action: PolicyAction::Permit,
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
            modifications: RouteModifications {
                communities_add: vec![rustbgpd_wire::COMMUNITY_NO_ADVERTISE],
                ..RouteModifications::default()
            },
        }],
        default_action: PolicyAction::Permit,
    }]));

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: chain,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let history = query_route_event_history(
        &tx,
        Some(target),
        Some(Afi::Ipv4),
        Some(Prefix::V4(prefix)),
        10,
    )
    .await;
    let policy_filtered = history
        .iter()
        .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
        .collect::<Vec<_>>();
    assert_eq!(
        policy_filtered.len(),
        1,
        "policy-added NO_ADVERTISE must record a policy-filtered entry"
    );
    assert_eq!(policy_filtered[0].peer, Some(source.addr()));
    assert_eq!(policy_filtered[0].target_peer, Some(target.addr()));
    assert_eq!(policy_filtered[0].reason, "policy_denied");

    // The route itself was withheld — nothing was announced to the peer.
    assert!(
        out_rx.try_recv().is_err(),
        "NO_ADVERTISE-suppressed route must not be announced"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A member joining a converged update group inherits the group's recorded
/// export-policy denials exactly as a per-peer staging walk would record
/// them: the joiner's policy-filtered state and `PolicyFiltered` event come
/// from the group residue, which the join's prefix scope must cover.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the route batch literal carries every supported family as one transaction"
)]
async fn grouped_join_inherits_group_export_policy_denials() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let permitted_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let deny_chain = PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(denied_prefix)),
            ge: None,
            le: None,
            action: PolicyAction::Deny,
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
        }],
        default_action: PolicyAction::Permit,
    }]);

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let peer_up = |peer: PeerId, outbound_tx| RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: Some(deny_chain.clone()),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    };

    let founder = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (founder_tx, mut founder_rx) = mpsc::channel(64);
    tx.send(peer_up(founder, founder_tx)).await.unwrap();
    drain_eor(&mut founder_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(denied_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(permitted_prefix, Ipv4Addr::new(10, 0, 0, 1)),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let update = fixture_delivery(founder_rx.recv()).await.unwrap();
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].prefix, Prefix::V4(permitted_prefix));

    let joiner = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (joiner_tx, mut joiner_rx) = mpsc::channel(64);
    tx.send(peer_up(joiner, joiner_tx)).await.unwrap();
    let initial = fixture_delivery(joiner_rx.recv()).await.unwrap();
    assert_eq!(initial.announce.len(), 1);
    assert_eq!(initial.announce[0].prefix, Prefix::V4(permitted_prefix));
    drain_eor(&mut joiner_rx).await;

    let history = query_route_event_history(
        &tx,
        Some(joiner),
        Some(Afi::Ipv4),
        Some(Prefix::V4(denied_prefix)),
        10,
    )
    .await;
    let policy_filtered = history
        .iter()
        .filter(|event| {
            event.event_type == RouteEventType::PolicyFiltered
                && event.target_peer == Some(joiner.addr())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        policy_filtered.len(),
        1,
        "the joiner inherits the group denial"
    );
    assert_eq!(policy_filtered[0].peer, Some(source.addr()));

    drop(tx);
    handle.await.unwrap();
}
