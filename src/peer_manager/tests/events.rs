use super::*;

use rustbgpd_api::peer_types::{POLICY_EVENT_HISTORY_CAPACITY, SESSION_EVENT_HISTORY_CAPACITY};

mod drain_readiness;

#[cfg(target_pointer_width = "64")]
#[test]
fn event_storage_layout_savings_and_lazy_history_capacity_are_pinned() {
    use std::mem::size_of;

    assert_eq!(size_of::<SessionEvent>(), 152);
    assert_eq!(size_of::<SessionLifecycleEvent>(), 104);
    assert_eq!(size_of::<PolicyEvent>(), 144);
    assert_eq!(size_of::<Arc<SessionEvent>>(), 8);
    assert_eq!(size_of::<Arc<PolicyEvent>>(), 8);

    let manager = test_peer_manager();
    assert_eq!(manager.session_event_history.capacity(), 0);
    assert_eq!(manager.policy_event_history.capacity(), 0);

    let eager_history_bytes = (136 + 400 + 120 + 160) * 4096;
    assert_eq!(eager_history_bytes, 3_342_336);
    let broadcast_payload_savings = (136 + 400 + 168 + 160 - 4 * 8) * 4096;
    assert_eq!(broadcast_payload_savings, 3_407_872);
}

#[test]
fn connect_retry_is_not_a_promotion() {
    let mut manager = test_peer_manager();
    let mut live = manager.session_events_tx.subscribe();
    manager.publish_state_lifecycle_event(
        &key(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        rustbgpd_transport::SessionRole::Primary,
        Some(SessionState::Connect),
        SessionState::Connect,
        None,
    );
    let row = live.try_recv().unwrap();
    let SessionEvent::Lifecycle(event) = row.as_ref() else {
        panic!("expected lifecycle event");
    };
    assert_eq!(event.old_state, Some(SessionState::Connect));
    let retained = manager.session_event_history.back().unwrap();
    assert_eq!(retained.old_state, Some(SessionState::Connect));
    assert!(!retained.reason.contains("promoted"));
}

#[tokio::test]
async fn session_history_queries_return_owned_events() {
    let mut manager = test_peer_manager();
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    manager.publish_peer_lifecycle_event(
        &key(peer),
        SessionLifecycleEventType::PeerEnabled,
        "original".to_string(),
    );

    let mut queried = query_session_event_history(&manager, None, BTreeSet::new(), 0).await;
    queried[0].reason = "caller mutation".to_string();
    assert_eq!(
        manager.session_event_history.back().unwrap().reason,
        "original"
    );
}

/// Load-bearing: answering the operator-lane subscription with any receiver
/// other than one on the manager's session broadcast leaves it empty.
#[tokio::test]
async fn operator_lane_session_subscription_receives_published_events() {
    let mut manager = test_peer_manager();
    let (reply, receiver) = oneshot::channel();
    manager
        .answer_operator_query(
            rustbgpd_api::peer_types::PeerManagerOperatorQuery::SubscribeSessionEvents { reply },
        )
        .await;
    let mut events = receiver.await.unwrap();
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    manager.publish_peer_lifecycle_event(
        &key(peer),
        SessionLifecycleEventType::PeerEnabled,
        "enabled".to_string(),
    );
    let SessionEvent::Lifecycle(event) = events.try_recv().unwrap().as_ref().clone() else {
        panic!("expected a lifecycle event");
    };
    assert_eq!(event.peer, peer);
    assert_eq!(event.event_type, SessionLifecycleEventType::PeerEnabled);
}

#[tokio::test]
async fn operator_lane_policy_subscription_receives_published_events() {
    let mut manager = test_peer_manager();
    let (reply, receiver) = oneshot::channel();
    manager
        .answer_operator_query(
            rustbgpd_api::peer_types::PeerManagerOperatorQuery::SubscribePolicyEvents { reply },
        )
        .await;
    let mut events = receiver.await.unwrap();
    let expected = test_policy_event("edge-in", None);
    manager.publish_policy_event(expected.clone());
    assert_eq!(events.try_recv().unwrap().as_ref(), &expected);
}

fn test_policy_event(target: &str, peer: Option<IpAddr>) -> PolicyEvent {
    PolicyEvent {
        operation: "set",
        target_type: "policy",
        target: target.to_string(),
        peer,
        peer_label: None,
        affected_peer_count: usize::from(peer.is_some()),
        timestamp_unix_ms: 1_000,
        reason: format!("policy set policy {target}"),
    }
}

#[tokio::test]
async fn session_events_publish_state_changes() {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let handle = tokio::spawn(mgr.run());
    let mut events = subscribe_session_events(&tx).await;

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config: make_config(addr, 65002),
        sync_config_snapshot: false,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    let event = wait_for_session_event(&mut events, SessionLifecycleEventType::StateChanged).await;
    assert_eq!(event.peer, addr);
    assert_eq!(event.session_role.as_deref(), Some("primary"));
    assert!(event.old_state.is_some());
    assert!(event.new_state.is_some());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// The notice of an OPEN from `peer_asn` on primary session `session_id`.
fn open_received(session_id: u64, peer_addr: IpAddr, peer_asn: u32) -> SessionNotification {
    SessionNotification::OpenReceived {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 3),
        peer_asn,
        graceful_restart: false,
    }
}

#[tokio::test]
async fn dynamic_accept_any_peer_snapshot_learns_negotiated_asn() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer_with_asn(
        &mut mgr,
        addr,
        0,
        fake_peer_handle(
            addr,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().is_dynamic = true;

    mgr.handle_session_notification(open_received(1, addr, 65099))
        .await;

    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert_eq!(managed.remote_asn, 65099);
    assert_eq!(managed.transport_config.peer.remote_asn, 65099);
    assert_eq!(
        mgr.get_peer_info(&key(addr)).await.unwrap().remote_asn,
        65099
    );
}

#[tokio::test]
async fn lifecycle_notification_matches_scoped_static_peer_by_session_id() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );

    let peer = IpAddr::V6("fe80::2".parse().unwrap());
    insert_test_scoped_managed_peer(
        &mut mgr,
        peer,
        "eth0",
        10,
        1,
        fake_peer_handle(
            peer,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    insert_test_scoped_managed_peer(
        &mut mgr,
        peer,
        "eth1",
        11,
        2,
        fake_peer_handle(
            peer,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );

    let mut events = mgr.session_events_tx.subscribe();
    mgr.handle_session_lifecycle_notification(&SessionLifecycleNotification::StateChanged {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: peer,
        peer_asn: None,
        old: Some(SessionState::OpenConfirm),
        new: SessionState::Established,
        teardown_cause: None,
    });

    let event = tokio::time::timeout(Duration::from_millis(250), events.recv())
        .await
        .expect("session event timeout")
        .expect("session event channel closed");
    let SessionEvent::Lifecycle(event) = event.as_ref() else {
        panic!("expected lifecycle event");
    };
    assert_eq!(event.peer, peer);
    assert_eq!(event.peer_label.as_deref(), Some("fe80::2%eth1"));
    assert_eq!(event.session_role.as_deref(), Some("primary"));
}

#[tokio::test]
async fn session_events_publish_peer_enable_disable() {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let handle = tokio::spawn(mgr.run());

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config: make_config(addr, 65002),
        sync_config_snapshot: false,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    let mut events = subscribe_session_events(&tx).await;
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::DisablePeer {
        peer: key(addr),
        reason: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());
    let event = wait_for_session_event(&mut events, SessionLifecycleEventType::PeerDisabled).await;
    assert_eq!(event.peer, addr);

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::EnablePeer {
        peer: key(addr),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());
    let event = wait_for_session_event(&mut events, SessionLifecycleEventType::PeerEnabled).await;
    assert_eq!(event.peer, addr);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn session_event_history_records_events_without_subscriber() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    mgr.publish_peer_lifecycle_event(
        &key(addr),
        SessionLifecycleEventType::PeerEnabled,
        "peer enabled".to_string(),
    );

    let events = query_session_event_history(&mgr, None, BTreeSet::new(), 0).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].peer, addr);
    assert_eq!(events[0].event_type, SessionLifecycleEventType::PeerEnabled);
}

/// Load-bearing: omitting the bounded cause from notification-history
/// projection removes the exact suffix while changing the canonical BGP
/// description or shutdown reason breaks the remaining field assertions.
#[tokio::test]
async fn notification_event_reason_includes_bounded_failure_cause() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut events = mgr.session_events_tx.subscribe();
    assert!(mgr.session_event_history.is_empty());
    mgr.publish_notification_event(rustbgpd_transport::SessionNotificationEvent {
        session_id: 1,
        peer_addr: addr,
        peer_interface: None,
        role: rustbgpd_transport::SessionRole::Primary,
        direction: rustbgpd_transport::SessionNotificationDirection::Sent,
        code: rustbgpd_wire::notification::NotificationCode::Cease.as_u8(),
        subcode: rustbgpd_wire::notification::cease_subcode::OUT_OF_RESOURCES,
        description: "Out of Resources".to_string(),
        shutdown_reason: None,
        failure_cause: Some(rustbgpd_transport::handle::SessionFailureCause::OutboundSaturation),
    });

    let event = events.try_recv().unwrap();
    let rustbgpd_api::peer_types::SessionEvent::Notification(event) = event.as_ref() else {
        panic!("expected notification event");
    };
    assert!(
        mgr.session_event_history.is_empty(),
        "notifications must remain excluded from lifecycle history"
    );
    assert_eq!(
        event.reason,
        "BGP NOTIFICATION sent for peer 10.0.0.2: 6/8 (Out of Resources); transport failure: outbound writer queue saturated"
    );
    assert_eq!(event.code, 6);
    assert_eq!(event.subcode, 8);
    assert_eq!(event.description, "Out of Resources");
    assert_eq!(event.shutdown_reason, None);
}

/// Cross-stream correlation: notification events for interface-scoped
/// (link-local) peers must carry the same scoped peer label that lifecycle
/// events publish, not the bare address.
#[tokio::test]
async fn notification_event_uses_scoped_peer_label_for_interface_scoped_peer() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "fe80::2".parse().unwrap();
    insert_test_scoped_managed_peer(
        &mut mgr,
        addr,
        "eth0",
        10,
        7,
        fake_peer_handle(
            addr,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let mut events = mgr.session_events_tx.subscribe();
    mgr.publish_notification_event(rustbgpd_transport::SessionNotificationEvent {
        session_id: 7,
        peer_addr: addr,
        peer_interface: Some("eth0".into()),
        role: rustbgpd_transport::SessionRole::Primary,
        direction: rustbgpd_transport::SessionNotificationDirection::Received,
        code: rustbgpd_wire::notification::NotificationCode::Cease.as_u8(),
        subcode: rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_RESET,
        description: "Administrative Reset".to_string(),
        shutdown_reason: None,
        failure_cause: None,
    });

    let event = events.try_recv().unwrap();
    let rustbgpd_api::peer_types::SessionEvent::Notification(event) = event.as_ref() else {
        panic!("expected notification event");
    };
    assert!(
        event.reason.contains("fe80::2%eth0"),
        "notification reason must use the scoped peer label, got: {}",
        event.reason
    );
    assert_eq!(event.peer_label.as_deref(), Some("fe80::2%eth0"));
    assert_eq!(event.peer, addr);
    assert_eq!(event.session_role.as_deref(), Some("primary"));
}

#[tokio::test]
async fn delayed_notification_does_not_move_to_a_surviving_peer() {
    let mut mgr = test_peer_manager();
    let addr = "fe80::2".parse().unwrap();
    insert_test_scoped_managed_peer(
        &mut mgr,
        addr,
        "eth1",
        11,
        8,
        fake_peer_handle(
            addr,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
    );
    let mut events = mgr.session_events_tx.subscribe();
    mgr.publish_notification_event(rustbgpd_transport::SessionNotificationEvent {
        session_id: 7,
        peer_addr: addr,
        peer_interface: Some("eth0".into()),
        role: rustbgpd_transport::SessionRole::Primary,
        direction: rustbgpd_transport::SessionNotificationDirection::Received,
        code: 6,
        subcode: 2,
        description: "Administrative Shutdown".to_string(),
        shutdown_reason: None,
        failure_cause: None,
    });
    let event = events.try_recv().unwrap();
    let SessionEvent::Notification(event) = event.as_ref() else {
        panic!("expected notification")
    };
    assert_eq!(event.peer_label.as_deref(), Some("fe80::2%eth0"));
}

/// Policy events scoped to an interface-scoped peer carry the scoped label so
/// they correlate with the lifecycle stream, including when another neighbor
/// shares the link-local address on a second interface.
#[tokio::test]
async fn policy_event_uses_scoped_peer_label_for_interface_scoped_peer() {
    let mut mgr = test_peer_manager();
    let addr: IpAddr = "fe80::2".parse().unwrap();
    for (interface, ifindex, session_id) in [("eth0", 10, 7), ("eth1", 11, 8)] {
        insert_test_scoped_managed_peer(
            &mut mgr,
            addr,
            interface,
            ifindex,
            session_id,
            fake_peer_handle(
                addr,
                SessionState::Established,
                None,
                Arc::new(FakePeerCounters::default()),
            ),
        );
    }
    let mut events = mgr.policy_events_tx.subscribe();
    for interface in ["eth0", "eth1"] {
        mgr.publish_policy_config_event(
            &ConfigEvent::SetNeighborImportChain {
                address: addr,
                interface: Some(interface.to_string()),
                policy_names: Vec::new(),
                ack: None,
            },
            1,
        );

        let event = events.try_recv().unwrap();
        assert_eq!(event.peer, Some(addr));
        assert_eq!(
            event.peer_label.as_deref(),
            Some(format!("fe80::2%{interface}").as_str())
        );
    }
}

/// Successful configured-peer installs publish their current admin event only
/// after installation; failed duplicate adds must not fabricate one.
#[tokio::test]
async fn peer_presence_add_and_readd_publish_current_admin_state_without_failed_add_noise() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let metrics = mgr.metrics.clone();
    let admin_types = [
        SessionLifecycleEventType::PeerEnabled,
        SessionLifecycleEventType::PeerDisabled,
    ]
    .into_iter()
    .collect();

    mgr.add_peer(make_config(addr, 65002), false).await.unwrap();
    assert_eq!(
        peer_identity_gauge(&metrics, "bgp_peer_admin_enabled", "10.0.0.2", ""),
        Some(1.0)
    );
    assert_eq!(
        peer_identity_gauge(&metrics, "bgp_peer_session_established", "10.0.0.2", ""),
        Some(0.0)
    );
    assert!(mgr.add_peer(make_config(addr, 65002), false).await.is_err());
    mgr.disable_peer(key(addr), None).await.unwrap();
    mgr.delete_peer(key(addr), false).await.unwrap();
    mgr.add_peer(make_config(addr, 65002), false).await.unwrap();
    mgr.delete_peer(key(addr), false).await.unwrap();
    mgr.add_peer_with_admin_state(make_config(addr, 65002), false, false)
        .await
        .unwrap();

    let events = query_session_event_history(&mgr, Some(addr), admin_types, 0).await;
    assert_eq!(
        events
            .iter()
            .map(|event| event.event_type)
            .collect::<Vec<_>>(),
        vec![
            SessionLifecycleEventType::PeerEnabled,
            SessionLifecycleEventType::PeerDisabled,
            SessionLifecycleEventType::PeerEnabled,
            SessionLifecycleEventType::PeerDisabled,
        ]
    );
    assert!(!mgr.list_peers().await[0].enabled);

    let presence_types = [
        SessionLifecycleEventType::PeerAdded,
        SessionLifecycleEventType::PeerRemoved,
    ]
    .into_iter()
    .collect();
    let presence = query_session_event_history(&mgr, Some(addr), presence_types, 0).await;
    assert_eq!(
        presence
            .iter()
            .map(|event| (event.event_type, event.reason.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (SessionLifecycleEventType::PeerAdded, "peer 10.0.0.2 added"),
            (
                SessionLifecycleEventType::PeerRemoved,
                "peer 10.0.0.2 removed"
            ),
            (SessionLifecycleEventType::PeerAdded, "peer 10.0.0.2 added"),
            (
                SessionLifecycleEventType::PeerRemoved,
                "peer 10.0.0.2 removed"
            ),
        ]
    );
    assert_eq!(presence[0].old_state, None);
    assert_eq!(presence[0].new_state, Some(SessionState::Idle));
    assert_eq!(presence[1].old_state, None);
    assert_eq!(presence[1].new_state, None);
}

#[tokio::test]
async fn session_event_history_filters_peer_type_and_limit_in_order() {
    let mut mgr = test_peer_manager();
    let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    mgr.publish_peer_lifecycle_event(
        &key(peer1),
        SessionLifecycleEventType::PeerEnabled,
        "old match".to_string(),
    );
    mgr.publish_peer_lifecycle_event(
        &key(peer2),
        SessionLifecycleEventType::PeerEnabled,
        "wrong peer".to_string(),
    );
    mgr.publish_peer_lifecycle_event(
        &key(peer1),
        SessionLifecycleEventType::PeerDisabled,
        "wrong type".to_string(),
    );
    mgr.publish_peer_lifecycle_event(
        &key(peer1),
        SessionLifecycleEventType::PeerEnabled,
        "middle match".to_string(),
    );
    mgr.publish_peer_lifecycle_event(
        &key(peer1),
        SessionLifecycleEventType::PeerEnabled,
        "newest match".to_string(),
    );

    let events = query_session_event_history(
        &mgr,
        Some(peer1),
        [SessionLifecycleEventType::PeerEnabled]
            .into_iter()
            .collect(),
        2,
    )
    .await;
    let reasons: Vec<_> = events.iter().map(|event| event.reason.as_str()).collect();
    assert_eq!(reasons, vec!["middle match", "newest match"]);
}

#[tokio::test]
async fn session_event_history_capacity_evicts_oldest() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    for idx in 0..=SESSION_EVENT_HISTORY_CAPACITY {
        mgr.publish_peer_lifecycle_event(
            &key(addr),
            SessionLifecycleEventType::StateChanged,
            format!("event-{idx}"),
        );
    }

    let events = query_session_event_history(&mgr, None, BTreeSet::new(), 0).await;
    assert_eq!(events.len(), SESSION_EVENT_HISTORY_CAPACITY);
    assert_eq!(events[0].reason, "event-1");
    let expected_last = format!("event-{SESSION_EVENT_HISTORY_CAPACITY}");
    assert_eq!(
        events.last().map(|event| event.reason.as_str()),
        Some(expected_last.as_str())
    );
}

#[tokio::test]
async fn session_event_history_reports_eviction_and_keeps_transitions_over_retry_churn() {
    let mut mgr = test_peer_manager();
    let quiet = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let flapper = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));

    mgr.publish_peer_lifecycle_event(
        &key(quiet),
        SessionLifecycleEventType::Lost,
        "quiet-peer-lost".to_string(),
    );
    // Overfill by 10 with another peer's pre-Established retries.
    for idx in 0..SESSION_EVENT_HISTORY_CAPACITY + 9 {
        mgr.publish_peer_lifecycle_event(
            &key(flapper),
            SessionLifecycleEventType::StateChanged,
            format!("retry-{idx}"),
        );
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    mgr.handle_query_session_event_history(None, &BTreeSet::new(), 0, reply_tx);
    let history = reply_rx.await.unwrap();
    assert_eq!(history.evicted_total, 10);
    assert_eq!(history.events.len(), SESSION_EVENT_HISTORY_CAPACITY);
    assert!(
        history.events.iter().any(|e| e.reason == "quiet-peer-lost"),
        "retry churn must not evict another peer's transition"
    );
    assert_eq!(
        history.oldest_retained_unix_ms,
        history.events[0].timestamp_unix_ms
    );
    assert!(history.oldest_retained_unix_ms > 0);
    let evicted = mgr
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_session_event_history_evicted_total")
        .map(|family| family.get_metric()[0].get_counter().get_value());
    assert_eq!(evicted, Some(10.0));
}

#[tokio::test]
async fn policy_event_history_records_events_without_subscriber() {
    let mut mgr = test_peer_manager();

    mgr.publish_policy_event(test_policy_event("policy-a", None));

    let events = query_policy_event_history(&mgr, None, 0).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].target, "policy-a");
    assert_eq!(events[0].reason, "policy set policy policy-a");
}

#[tokio::test]
async fn policy_event_history_filters_peer_and_limit_in_order() {
    let mut mgr = test_peer_manager();
    let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    mgr.publish_policy_event(test_policy_event("old-match", Some(peer1)));
    mgr.publish_policy_event(test_policy_event("wrong-peer", Some(peer2)));
    mgr.publish_policy_event(test_policy_event("global", None));
    mgr.publish_policy_event(test_policy_event("middle-match", Some(peer1)));
    mgr.publish_policy_event(test_policy_event("newest-match", Some(peer1)));

    let events = query_policy_event_history(&mgr, Some(peer1), 2).await;
    let targets: Vec<_> = events.iter().map(|event| event.target.as_str()).collect();
    assert_eq!(targets, vec!["middle-match", "newest-match"]);
}

#[tokio::test]
async fn policy_event_history_capacity_evicts_oldest() {
    let mut mgr = test_peer_manager();

    for idx in 0..=POLICY_EVENT_HISTORY_CAPACITY {
        mgr.publish_policy_event(test_policy_event(&format!("policy-{idx}"), None));
    }

    let events = query_policy_event_history(&mgr, None, 0).await;
    assert_eq!(events.len(), POLICY_EVENT_HISTORY_CAPACITY);
    assert_eq!(events[0].target, "policy-1");
    let expected_last = format!("policy-{POLICY_EVENT_HISTORY_CAPACITY}");
    assert_eq!(
        events.last().map(|event| event.target.as_str()),
        Some(expected_last.as_str())
    );
}

/// Spawn a real primary session for `remote` on the manager's lifecycle lane.
/// The manager loop is not running, so lifecycle notifications stay queued
/// until the test drains them: that is the interleaving under test.
pub(super) fn spawn_real_primary(
    mgr: &mut PeerManager,
    remote: std::net::SocketAddr,
) -> mpsc::Receiver<RibUpdate> {
    let (rib_tx, rib_rx) = mpsc::channel(1024);
    let mut config = mgr.build_transport_config(&make_config(remote.ip(), 65002));
    config.remote_addr = remote;
    config.connect_timeout = Duration::from_millis(500);
    config.peer.connect_retry_secs = 1;
    let handle = PeerHandle::spawn_with_identity_and_lifecycle(
        config,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        Some(mgr.session_lifecycle_tx.clone()),
        None,
        None,
        false,
        rustbgpd_transport::SessionIdentity::primary(1),
    );
    insert_test_managed_peer(mgr, remote.ip(), handle, false);
    rib_rx
}

/// Complete the OPEN/KEEPALIVE exchange and wait until the session task
/// itself reports Established.
pub(super) async fn establish_real_session(mgr: &PeerManager, stream: &mut TcpStream) {
    establish_real_session_for(mgr, IpAddr::V4(Ipv4Addr::LOCALHOST), stream).await;
}

async fn establish_real_session_for(mgr: &PeerManager, peer: IpAddr, stream: &mut TcpStream) {
    use super::collision::{mock_open, read_bgp_message, send_bgp_message};

    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(stream, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(
        stream,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    assert!(matches!(
        read_bgp_message(stream, &mut buf).await,
        Message::Keepalive
    ));
    send_bgp_message(stream, &Message::Keepalive).await;
    session_state_of(mgr, peer, |state| {
        state.fsm_state == SessionState::Established
    })
    .await;
}

/// Poll the session task until `done` holds. Each answer comes from the
/// session task between FSM batches, so it also proves every lifecycle
/// notification of the batches before it has been queued.
pub(super) async fn session_state_where(
    mgr: &PeerManager,
    done: impl Fn(&PeerSessionState) -> bool,
) -> PeerSessionState {
    session_state_of(mgr, IpAddr::V4(Ipv4Addr::LOCALHOST), done).await
}

async fn session_state_of(
    mgr: &PeerManager,
    peer: IpAddr,
    done: impl Fn(&PeerSessionState) -> bool,
) -> PeerSessionState {
    let handle = mgr.peers[&key(peer)].handle();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(state) = handle.query_state_timeout(Duration::from_secs(1)).await
                && done(&state)
            {
                return state;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session reached the expected state")
}

async fn notify_real_primary(
    mgr: &PeerManager,
    listener: &TcpListener,
    (code, subcode): (rustbgpd_wire::notification::NotificationCode, u8),
) -> u64 {
    use super::collision::{read_bgp_message, send_bgp_message};

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("automatic redial")
        .unwrap();
    if subcode == 5 {
        assert!(matches!(
            read_bgp_message(&mut stream, &mut BytesMut::new()).await,
            Message::Open(_)
        ));
    } else {
        establish_real_session(mgr, &mut stream).await;
    }
    let notification = rustbgpd_wire::NotificationMessage::new(code, subcode, bytes::Bytes::new());
    send_bgp_message(&mut stream, &Message::Notification(notification)).await;
    let idle = session_state_where(mgr, |s| s.fsm_state == SessionState::Idle).await;
    assert!(idle.reconnect_in_secs > 0);
    assert!(idle.last_error.starts_with(&format!(
        "received NOTIFICATION {}/{subcode} ",
        code.as_u8()
    )));
    idle.reconnect_in_secs
}

/// Drive the real redial timer between NOTIFICATIONs. Before the last wait
/// expires, the first inbound attempt must get an OPEN unless an error loop
/// still holds the peer. A 6/5 can arrive before the peer even sends OPEN.
#[tokio::test]
async fn received_cease_backoff_controls_the_first_inbound_connection() {
    use super::collision::read_bgp_message;
    use rustbgpd_wire::notification::NotificationCode;

    let error = (NotificationCode::UpdateMessage, 9);
    for (prior_errors, cause, repeats, held) in [
        (0, (NotificationCode::Cease, 3), 10, false),
        (0, (NotificationCode::Cease, 4), 10, false),
        (0, (NotificationCode::Cease, 5), 10, false),
        (2, (NotificationCode::Cease, 2), 1, false),
        (2, (NotificationCode::Cease, 3), 1, false),
        (2, (NotificationCode::Cease, 4), 1, false),
        (2, (NotificationCode::Cease, 6), 1, false),
        (2, (NotificationCode::Cease, 5), 1, true),
        (0, (NotificationCode::Cease, 1), 10, true),
        (0, error, 10, true),
    ] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let remote = listener.local_addr().unwrap();
        let mut mgr = test_peer_manager();
        let _ = mgr.allocate_session_id();
        let _rib = spawn_real_primary(&mut mgr, remote);
        let peer = key(remote.ip());
        mgr.peers[&peer].handle().start().await.unwrap();
        for i in 0..prior_errors + repeats - 1 {
            let next = if i < prior_errors { error } else { cause };
            let wait = notify_real_primary(&mgr, &listener, next).await;
            // Only skip the wait, not the socket I/O or the OPEN handshake.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(wait + 1)).await;
            tokio::time::resume();
        }
        // A redial would test collision handling instead of Idle admission.
        // A blocking watchdog keeps paused time from auto-advancing during
        // loopback I/O and bounds the exchange in real time.
        tokio::time::pause();
        let frozen = tokio::time::Instant::now();
        let (done, rx) = std::sync::mpsc::channel::<()>();
        let watchdog =
            tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(10)));
        let (wait, mut client) = tokio::select! {
            result = async {
                let wait = notify_real_primary(&mgr, &listener, cause).await;
                let (server, client) = super::inbound_admission::localhost_inbound_stream().await;
                let addr = server.peer_addr().unwrap();
                mgr.handle_inbound(server, addr, None, None).await;
                (wait, client)
            } => result,
            _ = watchdog => panic!("inbound admission timed out after {cause:?}"),
        };
        assert_eq!(tokio::time::Instant::now(), frozen);
        tokio::time::resume();
        drop(done);
        let managed = &mgr.peers[&peer];
        assert_eq!(
            managed.session_id() == 1,
            held,
            "{prior_errors} errors then {cause:?}"
        );
        if held {
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            if repeats == 10 {
                assert!((225..=300).contains(&wait));
            }
        } else {
            assert!(wait <= if cause.1 == 4 { 1 } else { 60 });
            assert!(matches!(
                read_bgp_message(&mut client, &mut BytesMut::new()).await,
                Message::Open(_)
            ));
            assert_eq!(
                managed
                    .handle()
                    .query_state()
                    .await
                    .unwrap()
                    .notification_idle_failures,
                0
            );
        }
        mgr.peers
            .remove(&peer)
            .unwrap()
            .into_parts()
            .0
            .shutdown()
            .await
            .unwrap()
            .unwrap();
    }
}

/// Send Cease/2 with an RFC 9003 communication that needs sanitizing, then
/// read to EOF: the session has processed the NOTIFICATION and closed TCP.
async fn send_shutdown_and_wait_for_close(stream: &mut TcpStream) {
    use super::collision::send_bgp_message;

    let text = b"maint\nwindow";
    let mut data = vec![u8::try_from(text.len()).unwrap()];
    data.extend_from_slice(text);
    send_bgp_message(
        stream,
        &Message::Notification(rustbgpd_wire::NotificationMessage::new(
            rustbgpd_wire::notification::NotificationCode::Cease,
            rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_SHUTDOWN,
            bytes::Bytes::from(data),
        )),
    )
    .await;
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
}

async fn lost_row_summaries(mgr: &mut PeerManager) -> Vec<String> {
    mgr.drain_ready_session_lifecycle_notifications();
    query_session_event_history(
        mgr,
        Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        BTreeSet::from([SessionLifecycleEventType::Lost]),
        0,
    )
    .await
    .into_iter()
    // The exact conversion `ListSessionEvents` applies to each row.
    .map(|event| {
        rustbgpd_api::event_converters::session_event_to_bgp_event(SessionEvent::Lifecycle(event))
            .summary
    })
    .collect()
}

#[tokio::test]
async fn a_released_disabled_member_reports_its_loss() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = listener.local_addr().unwrap();
    let mut mgr = test_peer_manager();
    let _rib_rx = spawn_real_primary(&mut mgr, remote);
    mgr.peers[&key(remote.ip())].handle().start().await.unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    establish_real_session(&mgr, &mut stream).await;
    let managed = mgr.peers.get_mut(&key(remote.ip())).unwrap();
    managed.is_dynamic = true;
    mgr.dynamic_peer_count = 1;

    // The disable is acknowledged once its stop is queued, and no range
    // admits the member any more.
    mgr.disable_peer(key(remote.ip()), None).await.unwrap();
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);

    let rows = lost_row_summaries(&mut mgr).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(mgr.retiring_sessions.is_empty());
    assert!(mgr.peer_key_for_session(1).is_none());
}

/// The establishment can still be queued when its neighbor is deleted. The
/// history then has both rows, before the removal.
#[tokio::test]
async fn a_deleted_neighbor_reports_establishment_loss_and_removal_in_order() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = listener.local_addr().unwrap();
    let mut mgr = test_peer_manager();
    let _rib_rx = spawn_real_primary(&mut mgr, remote);
    mgr.peers[&key(remote.ip())].handle().start().await.unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    establish_real_session(&mgr, &mut stream).await;

    mgr.delete_peer(key(remote.ip()), false).await.unwrap();

    mgr.drain_ready_session_lifecycle_notifications();
    let rows = query_session_event_history(&mgr, Some(remote.ip()), BTreeSet::new(), 0).await;
    let types: Vec<_> = rows.iter().map(|row| row.event_type).collect();
    assert_eq!(
        types,
        [
            SessionLifecycleEventType::Established,
            SessionLifecycleEventType::Lost,
            SessionLifecycleEventType::PeerRemoved,
        ],
        "{rows:?}"
    );
}

#[tokio::test]
async fn lost_row_survives_detach_before_session_shutdown() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = listener.local_addr().unwrap();
    let mut mgr = test_peer_manager();
    let _rib_rx = spawn_real_primary(&mut mgr, remote);
    mgr.peers[&key(remote.ip())].handle().start().await.unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    establish_real_session(&mgr, &mut stream).await;
    mgr.drain_ready_session_lifecycle_notifications();

    mgr.delete_peer(key(remote.ip()), false).await.unwrap();

    let rows = lost_row_summaries(&mut mgr).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].contains("established -> idle"), "{rows:?}");
}

const SHUTDOWN_LOST_ROW: &str = "session lost for peer 127.0.0.1: established -> idle; \
     received NOTIFICATION 6/2 (Administrative Shutdown): \"maint\\nwindow\"";

/// Load-bearing: the loss is queued before connect retries overwrite
/// `last_error` and is only consumed afterwards. Deriving the cause from
/// `last_error`, at the transition or when the row is read, loses the RFC 9003
/// text or reports the connect failure.
#[tokio::test]
async fn lost_row_keeps_notification_cause_after_failed_reconnects() {
    let refuser = crate::test_support::reserve_loopback_port();
    let remote = refuser.local_addr().unwrap();
    let listener = TcpListener::bind(remote).await.unwrap();
    let mut mgr = test_peer_manager();
    let _rib_rx = spawn_real_primary(&mut mgr, remote);
    mgr.peers[&key(remote.ip())].handle().start().await.unwrap();

    let (mut stream, _) = listener.accept().await.unwrap();
    establish_real_session(&mgr, &mut stream).await;
    send_shutdown_and_wait_for_close(&mut stream).await;
    drop(stream);
    drop(listener); // Only the non-listening refuser remains.

    let state = session_state_where(&mgr, |state| {
        !state.last_error.is_empty() && !state.last_error.contains("NOTIFICATION")
    })
    .await;
    assert_ne!(state.fsm_state, SessionState::Established);

    assert_eq!(lost_row_summaries(&mut mgr).await, [SHUTDOWN_LOST_ROW]);
    let managed = mgr.peers.remove(&key(remote.ip())).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// Load-bearing: a clean remote close leaves the previous flap's NOTIFICATION
/// in `last_error`; the second loss row must not inherit it.
#[tokio::test]
async fn lost_row_reports_clean_close_after_notification_flap() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = listener.local_addr().unwrap();
    let mut mgr = test_peer_manager();
    let _rib_rx = spawn_real_primary(&mut mgr, remote);
    mgr.peers[&key(remote.ip())].handle().start().await.unwrap();

    let (mut stream, _) = listener.accept().await.unwrap();
    establish_real_session(&mgr, &mut stream).await;
    send_shutdown_and_wait_for_close(&mut stream).await;
    drop(stream);

    let (mut stream, _) = listener.accept().await.unwrap();
    establish_real_session(&mgr, &mut stream).await;
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    let state =
        session_state_where(&mgr, |state| state.fsm_state != SessionState::Established).await;
    assert_eq!(
        state.last_error, "received NOTIFICATION 6/2 (Administrative Shutdown)",
        "precondition: the clean close leaves the earlier cause in last_error"
    );

    assert_eq!(
        lost_row_summaries(&mut mgr).await,
        [
            SHUTDOWN_LOST_ROW,
            "session lost for peer 127.0.0.1: established -> idle; closed without NOTIFICATION",
        ]
    );
    let managed = mgr.peers.remove(&key(remote.ip())).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// `GetHealth`'s active-peer count reads the state each session publishes.
/// It must equal the count of sessions that answer `QueryState` as
/// Established (what `GetHealth` used to fan out for) after every lifecycle
/// transition: add, up, remote down, reconnect, operator reset, a session
/// that ends while its peer stays configured (the TCP-AO rotation abort), and
/// delete. Each step changes exactly one of two real sessions, so a
/// transition the published state misses leaves the counts unequal.
#[tokio::test]
async fn active_peer_count_matches_session_state_across_lifecycle() {
    async fn assert_counts(mgr: &PeerManager, expected: usize, step: &str) {
        let session_derived = mgr
            .list_peers()
            .await
            .iter()
            .filter(|peer| !peer.stale && peer.state == SessionState::Established)
            .count();
        assert_eq!(
            session_derived, expected,
            "{step}: sessions answering Established"
        );
        assert_eq!(
            mgr.active_peer_count(),
            expected,
            "{step}: GetHealth active peers"
        );
    }
    async fn not_established(mgr: &PeerManager, peer: IpAddr) {
        session_state_of(mgr, peer, |state| {
            state.fsm_state != SessionState::Established
        })
        .await;
    }

    let mut mgr = test_peer_manager();
    let listener_a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_b = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .unwrap();
    let a = listener_a.local_addr().unwrap();
    let b = listener_b.local_addr().unwrap();
    let _rib_a = spawn_real_primary(&mut mgr, a);
    let _rib_b = spawn_real_primary(&mut mgr, b);
    assert_counts(&mgr, 0, "added, Idle").await;

    mgr.peers[&key(a.ip())].handle().start().await.unwrap();
    let (mut stream_a, _) = listener_a.accept().await.unwrap();
    establish_real_session_for(&mgr, a.ip(), &mut stream_a).await;
    assert_counts(&mgr, 1, "a up").await;
    mgr.peers[&key(b.ip())].handle().start().await.unwrap();
    let (mut stream_b, _) = listener_b.accept().await.unwrap();
    establish_real_session_for(&mgr, b.ip(), &mut stream_b).await;
    assert_counts(&mgr, 2, "b up").await;

    send_shutdown_and_wait_for_close(&mut stream_a).await;
    drop(stream_a);
    not_established(&mgr, a.ip()).await;
    assert_counts(&mgr, 1, "a down by remote NOTIFICATION").await;
    let (mut stream_a, _) = listener_a.accept().await.unwrap();
    establish_real_session_for(&mgr, a.ip(), &mut stream_a).await;
    assert_counts(&mgr, 2, "a reconnected").await;

    mgr.reset_peer(key(b.ip()), None).await.unwrap();
    not_established(&mgr, b.ip()).await;
    assert_counts(&mgr, 1, "b operator reset").await;
    drop(stream_b);
    let (mut stream_b, _) = listener_b.accept().await.unwrap();
    establish_real_session_for(&mgr, b.ip(), &mut stream_b).await;
    assert_counts(&mgr, 2, "b reconnected").await;

    // TCP-AO rotation aborts a session in place: the peer stays configured
    // with a session that ended while Established.
    let handle = mgr.peers[&key(a.ip())].handle();
    handle.abort_for_transport_safety();
    while !handle.is_finished() {
        tokio::task::yield_now().await;
    }
    assert_counts(&mgr, 1, "a session aborted in place").await;

    mgr.delete_peer(key(b.ip()), false).await.unwrap();
    assert_counts(&mgr, 0, "b deleted").await;
    drop((stream_a, stream_b));
}

/// The manager can still see the wildcard before OPEN or after the
/// session establishes with its lifecycle notifications queued.
#[tokio::test]
async fn hot_remove_private_as_reaches_an_external_session() {
    for established in [true, false] {
        let (_tx, rx) = mpsc::channel(16);
        let (rib_tx, mut rib_rx) = mpsc::channel(64);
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
            make_dynamic_manager_config(),
        );
        let rib = tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (mut client, (server, remote)) = (client.unwrap(), accepted.unwrap());
        mgr.accept_inbound(server, remote, None, None).await;
        let peer = key(remote.ip());
        assert!(mgr.peers[&peer].is_dynamic);
        if established {
            establish_real_session(&mgr, &mut client).await;
        }
        assert_eq!(mgr.peers[&peer].remote_asn, 0, "nothing learned yet");

        let mut definition = crate::policy_admin::config_peer_group_to_api(
            &mgr.current_config.peer_groups["ix-members"],
        );
        definition.remove_private_as = Some("all".into());
        mgr.apply_peer_group_change(
            rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
                name: "ix-members".into(),
                definition,
                ack: None,
            },
            Vec::new(),
        )
        .await
        .expect("the edit reports success");

        if !established {
            establish_real_session(&mgr, &mut client).await;
        }
        mgr.drain_ready_session_lifecycle_notifications();
        mgr.drain_ready_session_notifications(None).await;
        assert_eq!(mgr.peers[&peer].remote_asn, 65002, "a real eBGP session");
        assert_eq!(
            mgr.peers[&peer].transport_config.remove_private_as,
            rustbgpd_transport::RemovePrivateAs::All,
            "established before the edit: {established}"
        );
        rib.abort();
    }
}

/// Collision candidates must match the original OPEN, not just the range.
#[tokio::test]
async fn learned_external_member_keeps_its_asn_pinned() {
    use rustbgpd_wire::{Capability, OpenMessage};
    let mut mgr = dynamic_test_manager();
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .route_server_client = Some(true);
    let addr: IpAddr = "127.0.0.91".parse().unwrap();
    let (handle, _caps) = recording_runtime_config_handle();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        91,
        handle,
        true,
        "127.0.0.0".parse().unwrap(),
        8,
        "ix-members",
    );
    let resolved = mgr
        .current_config
        .resolve_dynamic_neighbor(
            addr,
            0,
            "ix",
            &mgr.current_config.peer_groups["ix-members"],
            "ix-members",
            false,
        )
        .unwrap();
    mgr.peers.get_mut(&key(addr)).unwrap().remote_asn = 0;
    mgr.peers
        .set_transport_config(&key(addr), resolved.transport_config);
    mgr.register_session(91, &key(addr));
    mgr.handle_session_notification(open_received(91, addr, 65002))
        .await;
    let open = OpenMessage {
        version: 4,
        my_as: 65003,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 3),
        capabilities: vec![Capability::FourOctetAs { asn: 65003 }],
    };
    let config = &mgr.peers[&key(addr)].transport_config.peer;
    assert!(
        rustbgpd_fsm::negotiation::validate_open(&open, config).is_err(),
        "AS 65003 accepted as a candidate of AS 65002"
    );
    let same_as = OpenMessage {
        my_as: 65002,
        capabilities: vec![Capability::FourOctetAs { asn: 65002 }],
        ..open
    };
    rustbgpd_fsm::negotiation::validate_open(&same_as, config).unwrap();
}
