use super::*;

pub(super) fn mock_open(router_id: Ipv4Addr) -> OpenMessage {
    OpenMessage {
        version: 4,
        my_as: 65002,
        hold_time: 90,
        bgp_identifier: router_id,
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: 65002 },
        ],
    }
}

pub(super) async fn read_bgp_message(stream: &mut TcpStream, buf: &mut BytesMut) -> Message {
    loop {
        if let Ok(Some(len)) = peek_message_length(buf, rustbgpd_wire::MAX_MESSAGE_LEN) {
            let len = usize::from(len);
            if buf.len() >= len {
                let frame = buf.split_to(len);
                let mut bytes = frame.freeze();
                return decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN)
                    .expect("valid BGP message");
            }
        }
        let n = stream.read_buf(buf).await.expect("TCP read");
        assert!(n > 0, "unexpected EOF from peer");
    }
}

/// Read through the final UPDATEs and check the entire Cease, including
/// any Hard Reset envelope and shutdown communication.
pub(super) async fn expect_cease(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    subcode: u8,
    data: &[u8],
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Message::Notification(n) = read_bgp_message(stream, buf).await {
                assert_eq!(n.code, rustbgpd_wire::NotificationCode::Cease);
                assert_eq!((n.subcode, n.data.as_ref()), (subcode, data));
                return;
            }
        }
    })
    .await
    .expect("the peer receives a Cease");
}

pub(super) async fn send_bgp_message(stream: &mut TcpStream, msg: &Message) {
    let encoded = encode_message(msg).expect("encode BGP message");
    stream.write_all(&encoded).await.expect("TCP write");
    stream.flush().await.expect("TCP flush");
}

#[tokio::test]
async fn collision_notifications_flush_ready_lifecycle_events_first() {
    let (tx, rx) = mpsc::channel(16);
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
    let (session_tx, mut session_rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        // Exit on Shutdown: `PeerHandle::shutdown` keeps its command
        // sender alive while awaiting the task, so a drain-forever loop
        // here never sees `None` and deadlocks the join.
        while let Some(cmd) = session_rx.recv().await {
            if matches!(
                cmd,
                rustbgpd_transport::PeerCommand::Shutdown
                    | rustbgpd_transport::PeerCommand::Stop { .. }
            ) {
                break;
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(session_tx, task),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().is_dynamic = true;

    let lifecycle_tx = mgr.session_lifecycle_tx.clone();
    let notify_tx = mgr.session_notify_tx.clone();
    let mut events = mgr.session_events_tx.subscribe();
    let handle = tokio::spawn(mgr.run());

    lifecycle_tx
        .send(SessionLifecycleNotification::StateChanged {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: addr,
            peer_asn: None,
            old: Some(SessionState::Established),
            new: SessionState::Idle,
            teardown_cause: Some("closed without NOTIFICATION".to_string()),
        })
        .await
        .unwrap();
    notify_tx
        .send(SessionNotification::BackToIdle {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: addr,
        })
        .unwrap();

    let event = wait_for_session_event(&mut events, SessionLifecycleEventType::Lost).await;
    assert_eq!(event.peer, addr);
    assert_eq!(event.old_state, Some(SessionState::Established));
    assert_eq!(event.new_state, Some(SessionState::Idle));

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[test]
fn collision_local_wins() {
    // Local router-id 10.0.0.10 (higher) vs remote 10.0.0.2 (lower)
    // → local wins, inbound should be dropped
    let local_id = u32::from(Ipv4Addr::new(10, 0, 0, 10));
    let remote_id = u32::from(Ipv4Addr::new(10, 0, 0, 2));
    assert!(local_id > remote_id, "local should win collision");
}

#[test]
fn collision_remote_wins() {
    // Local router-id 10.0.0.1 (lower) vs remote 10.0.0.10 (higher)
    // → remote wins, existing session should be dumped
    let local_id = u32::from(Ipv4Addr::new(10, 0, 0, 1));
    let remote_id = u32::from(Ipv4Addr::new(10, 0, 0, 10));
    assert!(local_id < remote_id, "remote should win collision");
}

#[expect(
    clippy::too_many_lines,
    reason = "the active-open regression keeps both candidate paths and fencing assertions together"
)]
#[tokio::test]
async fn simultaneous_active_open_runs_inbound_candidate_before_primary_idle() {
    use rustbgpd_transport::PeerCommand;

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

    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let collision_dumps = Arc::new(AtomicU32::new(0));
    let dumps = collision_dumps.clone();
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let fake_primary = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::OpenSent,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: None,
                        remote_router_id: None,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 0,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::CollisionDump => {
                    dumps.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::CollisionDumpUnlessEstablished { reply, .. } => {
                    let _ = reply.send(Ok(true));
                    dumps.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        PeerHandle::from_parts(session_tx, fake_primary),
        false,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client_stream = client.await.unwrap();

    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_some()),
        "inbound socket should become a live collision candidate"
    );

    let mut buf = BytesMut::with_capacity(4096);
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client_stream, &mut buf),
    )
    .await
    .expect("candidate must send OPEN before primary goes idle");
    assert!(matches!(msg, Message::Open(_)));

    send_bgp_message(
        &mut client_stream,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;

    let notification = tokio::time::timeout(Duration::from_secs(2), mgr.session_notify_rx.recv())
        .await
        .expect("candidate should notify OpenReceived")
        .expect("notification channel should stay open");
    match &notification {
        SessionNotification::OpenReceived {
            role,
            remote_router_id,
            peer_asn,
            ..
        } => {
            assert_eq!(*role, rustbgpd_transport::SessionRole::InboundCandidate);
            assert_eq!(*remote_router_id, Ipv4Addr::new(10, 0, 0, 2));
            assert_eq!(*peer_asn, 65002);
        }
        other @ (SessionNotification::BackToIdle { .. }
        | SessionNotification::MaxPrefixExceeded { .. }
        | SessionNotification::MaxPrefixWarning { .. }
        | SessionNotification::TaskExited { .. }) => {
            panic!("expected OpenReceived from candidate, got {other:?}");
        }
    }
    mgr.handle_session_notification(notification).await;

    for _ in 0..20 {
        if collision_dumps.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        collision_dumps.load(Ordering::SeqCst),
        1,
        "remote-higher router-id must dump the local-initiated primary"
    );
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none()),
        "candidate should be promoted, not left pending"
    );

    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client_stream, &mut buf),
    )
    .await
    .expect("candidate should send KEEPALIVE after OPEN");
    assert!(matches!(msg, Message::Keepalive));
    send_bgp_message(&mut client_stream, &Message::Keepalive).await;

    let managed = mgr.peers.get(&key(peer_addr)).expect("promoted peer");
    for _ in 0..20 {
        let state = managed.handle().query_state().await.expect("query state");
        if state.fsm_state == SessionState::Established {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("promoted inbound candidate did not reach Established");
}

/// Load-bearing cross-channel ordering proof: removing the pre-accept drain
/// allows this already-queued latch to lose to `AcceptInbound`, which queries the
/// old `OpenSent` session and spawns a live collision candidate.
#[tokio::test]
async fn queued_max_prefix_latch_fences_inbound_before_collision_handling() {
    let mut mgr = test_peer_manager();
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer_addr,
        fake_peer_handle(peer_addr, SessionState::OpenSent, None, counters.clone()),
        false,
    );
    mgr.session_notify_tx
        .send(SessionNotification::MaxPrefixExceeded {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr,
            count: 501,
            bound: 500,
            family: None,
            received: false,
            path_limit: false,
        })
        .unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client_stream = client.await.unwrap();
    mgr.accept_inbound(server_stream, remote_addr, None, None, None)
        .await;

    let managed = mgr.peers.get(&key(peer_addr)).unwrap();
    assert_eq!(managed.session_id(), 1);
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert_eq!(
        counters.query_state.load(Ordering::SeqCst),
        0,
        "queued lossless latch must run before collision state query"
    );
    let mut byte = [0_u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0,
        "disabled peer must drop the passive socket"
    );
}

/// Load-bearing query-race proof: the fake session queues `MaxPrefixExceeded`
/// before replying Idle. Removing the post-query drain/recheck replaces that
/// breached generation with the inbound socket before the manager sees it.
#[tokio::test]
async fn max_prefix_latch_arriving_during_idle_query_blocks_inbound_replace() {
    use rustbgpd_transport::PeerCommand;

    let mut mgr = test_peer_manager();
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let notify_tx = mgr.session_notify_tx.clone();
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    notify_tx
                        .send(SessionNotification::MaxPrefixExceeded {
                            session_id: 1,
                            role: rustbgpd_transport::SessionRole::Primary,
                            peer_addr,
                            count: 501,
                            bound: 500,
                            family: Some((Afi::Ipv4, Safi::Unicast)),
                            received: false,
                            path_limit: false,
                        })
                        .unwrap();
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Idle,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: Some(65002),
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: None,
                        remote_router_id: None,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 0,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        PeerHandle::from_parts(session_tx, task),
        false,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client_stream = client.await.unwrap();
    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;

    let managed = mgr.peers.get(&key(peer_addr)).unwrap();
    assert_eq!(managed.session_id(), 1);
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert!(mgr.max_prefix_latches.contains_key(&key(peer_addr)));
    let mut byte = [0_u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0,
        "latched peer must drop the racing passive socket"
    );
}

/// RFC 4271 §6.8 regression: a state query that merely times out (the
/// session task is wedged on TCP back-pressure but may be Established)
/// must NOT be treated as Idle. Before the fix, the timeout mapped to
/// `SessionState::Idle` and routed through `replace_with_inbound`,
/// shutting down a possibly-Established session because of a transient
/// stall. The conservative behavior is to drop the inbound connection
/// and keep the existing session: if it is genuinely dead, hold-timer
/// expiry tears it down and the remote's retry lands in the genuine
/// Idle arm.
#[tokio::test]
async fn inbound_state_query_timeout_keeps_existing_session() {
    use rustbgpd_transport::PeerCommand;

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

    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let counters = Arc::new(FakePeerCounters::default());
    let task_counters = counters.clone();
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    // Simulate a TCP-back-pressure wedge: the task holds the command
    // channel open but services nothing until well past
    // PEER_QUERY_TIMEOUT (100ms). Commands sent meanwhile sit buffered.
    // It eventually drains and answers Shutdown so a buggy
    // replace-the-session path fails the assertions below instead of
    // deadlocking the test in `PeerHandle::shutdown`.
    let task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    task_counters.query_state.fetch_add(1, Ordering::SeqCst);
                    // Stale answer — the manager's deadline has long expired.
                    drop(reply);
                }
                PeerCommand::Shutdown => {
                    task_counters.shutdown.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        PeerHandle::from_parts(session_tx, task),
        false,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client_stream = client.await.unwrap();

    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;

    let managed = mgr.peers.get(&key(peer_addr)).expect("peer still managed");
    assert_eq!(
        counters.shutdown.load(Ordering::SeqCst),
        0,
        "the wedged (possibly-Established) session must NOT be shut down \
         because a state query timed out"
    );
    assert_eq!(
        managed.session_id(),
        1,
        "the existing session must NOT be replaced on a state-query timeout"
    );
    assert!(
        managed.pending_inbound.is_none(),
        "no collision candidate may be spawned while the existing session's \
         state is unknown"
    );

    // The inbound connection itself must have been dropped: the client
    // observes EOF, not a BGP OPEN from a freshly-started session.
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), client_stream.read(&mut buf))
        .await
        .expect("inbound socket must be closed promptly")
        .expect("clean EOF expected");
    assert_eq!(read, 0, "inbound connection must be dropped, got data");
    assert_eq!(
        inbound_drop_metric(&mgr.metrics, "session_state_unknown"),
        Some(1.0)
    );
}

/// Companion to `inbound_state_query_timeout_keeps_existing_session`:
/// a genuinely dead session task (command channel closed because the
/// task exited) still takes the accept path — `query_state_outcome`
/// reports `SessionGone`, which maps to Idle and replaces the dead
/// session with the inbound connection.
#[tokio::test]
async fn inbound_after_session_task_exit_takes_accept_path() {
    use rustbgpd_transport::PeerCommand;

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

    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    // Burn session id 1 so the helper-inserted peer's hardcoded
    // `session_id: 1` differs from whatever a replacement allocates.
    let _ = mgr.allocate_session_id();
    // Dead session task: receiver dropped, task already exited.
    let (session_tx, session_rx) = mpsc::channel::<PeerCommand>(8);
    drop(session_rx);
    let task = tokio::spawn(async move { Ok(()) });
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        PeerHandle::from_parts(session_tx, task),
        false,
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client_stream = client.await.unwrap();

    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;

    let managed = mgr.peers.get(&key(peer_addr)).expect("peer still managed");
    assert_ne!(
        managed.session_id(),
        1,
        "a dead session task must be replaced by the inbound connection"
    );
    assert!(managed.pending_inbound.is_none());

    // The replacement is a live inbound session that was started:
    // TcpConnectionConfirmed sends our OPEN to the remote.
    let mut buf = BytesMut::with_capacity(4096);
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client_stream, &mut buf),
    )
    .await
    .expect("accepted inbound session must send OPEN");
    assert!(matches!(msg, Message::Open(_)));
}

#[tokio::test]
async fn collision_local_wins_drops_inbound_candidate() {
    assert_local_initiator_survives(Ipv4Addr::new(10, 0, 0, 10), Ipv4Addr::new(10, 0, 0, 2)).await;
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_collision_uses_unsigned_identifier_in_network_octet_order() {
    // Signed comparison and comparing the low octet first both reverse this pair.
    assert_local_initiator_survives(Ipv4Addr::new(128, 0, 0, 1), Ipv4Addr::new(1, 0, 0, 254)).await;
}

async fn assert_local_initiator_survives(local: Ipv4Addr, remote: Ipv4Addr) {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(cmd_rx, 65001, local, None, None, metrics, rib_tx, None);
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let primary = Arc::new(FakePeerCounters::default());
    let pending = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(remote),
            primary.clone(),
        ),
        false,
    );
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(remote),
            pending.clone(),
        ),
        2,
    );

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: remote,
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;

    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 1);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "local-wins collision must keep the primary session"
    );
}

#[tokio::test]
async fn collision_equal_router_ids_larger_remote_as_promotes_dynamic_inbound() {
    // Mutation-red: deleting the AS tie-break, reversing it, or consulting the
    // configured wildcard ASN 0 leaves the primary session in place.
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 2),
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
        0,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 4_200_000_001,
        graceful_restart: false,
    })
    .await;

    wait_counter(&primary.collision_dump, 1).await;
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 2),
        "the larger remote four-octet AS must preserve its inbound connection; \
         using ManagedPeer.remote_asn would read the dynamic wildcard 0 and fail"
    );
}

#[tokio::test]
async fn collision_equal_router_ids_larger_local_four_octet_as_drops_inbound() {
    // Mutation-red: reversing the AS comparison promotes the pending inbound
    // connection even though the larger local AS initiated the primary.
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        cmd_rx,
        4_200_000_001,
        Ipv4Addr::new(10, 0, 0, 2),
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
        0,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;

    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 1);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "the larger local four-octet AS must preserve its outbound connection"
    );
}

#[tokio::test]
async fn collision_equal_router_id_and_as_drops_inbound_defensively() {
    // Mutation-red: treating an impossible equal identity as remote-wins
    // replaces the primary session instead of failing closed.
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 2),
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
        0,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65001,
        graceful_restart: false,
    })
    .await;

    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 1);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "equal AS and router ID is invalid iBGP identity and must not promote inbound"
    );
}

#[tokio::test]
async fn primary_back_to_idle_promotes_pending_inbound_candidate() {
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
        fake_peer_handle(peer_addr, SessionState::OpenSent, None, primary.clone()),
        false,
    );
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

    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(
        pending.activate_max_prefix_metrics.load(Ordering::SeqCst),
        1,
        "BackToIdle promotion must transfer capacity-metric ownership"
    );
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 2),
        "pending inbound candidate should be promoted when the primary idles"
    );
}

fn max_prefix_capacity_gauge(
    metrics: &BgpMetrics,
    family: &str,
    peer: &str,
    scope: &str,
) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|metric_family| metric_family.name() == family)
        .and_then(|metric_family| {
            metric_family.get_metric().iter().find_map(|metric| {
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

/// Load-bearing production ordering proof: deleting `PeerManager`'s activation
/// leaves the gauge absent after primary termination; moving activation before
/// `quiesce_retiring_session` makes the primary's final reap erase the exact
/// candidate value and sets `activated_before_termination`.
#[expect(
    clippy::too_many_lines,
    reason = "the candidate fake answers the promotion sync, claim and activation in one ordered proof"
)]
#[tokio::test]
async fn production_collision_promotion_transfers_capacity_after_primary_termination() {
    use rustbgpd_transport::PeerCommand;

    let mut mgr = test_peer_manager();
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer_label = sock(peer_addr).to_string();
    let terminated = Arc::new(AtomicBool::new(false));
    let activated_before_termination = Arc::new(AtomicBool::new(false));
    let activation_count = Arc::new(AtomicU32::new(0));

    mgr.metrics
        .set_max_prefix_capacity(&peer_label, "aggregate", "accepted", 2, Some(10));
    let (primary_tx, mut primary_rx) = mpsc::channel::<PeerCommand>(8);
    let primary_metrics = mgr.metrics.clone();
    let primary_peer_label = peer_label.clone();
    let primary_terminated = terminated.clone();
    let primary_task = tokio::spawn(async move {
        while let Some(command) = primary_rx.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                primary_metrics.reap_max_prefix_capacity(&primary_peer_label);
                primary_terminated.store(true, Ordering::SeqCst);
                break;
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut mgr,
        peer_addr,
        PeerHandle::from_parts(primary_tx, primary_task),
        false,
    );

    let (candidate_tx, mut candidate_rx) = mpsc::channel::<PeerCommand>(8);
    let candidate_metrics = mgr.metrics.clone();
    let candidate_peer_label = peer_label.clone();
    let candidate_terminated = terminated.clone();
    let candidate_early = activated_before_termination.clone();
    let candidate_activations = activation_count.clone();
    let candidate_task = tokio::spawn(async move {
        while let Some(command) = candidate_rx.recv().await {
            match command {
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
                PeerCommand::ActivateMaxPrefixMetrics { reply, .. } => {
                    if !candidate_terminated.load(Ordering::SeqCst) {
                        candidate_early.store(true, Ordering::SeqCst);
                    }
                    candidate_metrics.set_max_prefix_capacity(
                        &candidate_peer_label,
                        "aggregate",
                        "accepted",
                        1,
                        Some(10),
                    );
                    candidate_activations.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(());
                }
                PeerCommand::Shutdown => {
                    candidate_metrics.reap_max_prefix_capacity(&candidate_peer_label);
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        PeerHandle::from_parts(candidate_tx, candidate_task),
        2,
    );

    assert_eq!(
        max_prefix_capacity_gauge(
            &mgr.metrics,
            "bgp_max_prefix_usage",
            &peer_label,
            "aggregate"
        ),
        Some(2.0),
        "inactive candidate must not overwrite the primary"
    );

    mgr.resolve_collision(
        key(peer_addr),
        Ipv4Addr::new(10, 0, 0, 2),
        65002,
        true,
        false,
    )
    .await;

    assert!(terminated.load(Ordering::SeqCst));
    assert!(!activated_before_termination.load(Ordering::SeqCst));
    assert_eq!(activation_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        max_prefix_capacity_gauge(
            &mgr.metrics,
            "bgp_max_prefix_usage",
            &peer_label,
            "aggregate"
        ),
        Some(1.0)
    );
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|managed| managed.session_id() == 2 && managed.pending_inbound.is_none())
    );
}

#[tokio::test]
async fn stale_collision_notifications_do_not_mutate_current_peer() {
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
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 99,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 99,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;

    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_some() && m.session_id() == 1),
        "stale notifications must not drop or promote live sessions"
    );
}

/// The published detail spells the bound with the metric labels, so an
/// event correlates with `bgp_max_prefix_*{family,stage}` without a rejoin.
#[tokio::test]
async fn max_prefix_warning_event_names_the_metric_family_and_stage() {
    let mut mgr = test_peer_manager();
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer_addr,
        fake_peer_handle(peer_addr, SessionState::Established, None, counters),
        false,
    );
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    mgr.register_session(session_id, &key(peer_addr));
    let mut live_events = mgr.session_events_tx.subscribe();

    mgr.handle_session_notification(SessionNotification::MaxPrefixWarning {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
        family: "ipv4_unicast",
        stage: "received",
        usage: 80,
        bound: 100,
        percent: 80,
        crossings: 1,
    })
    .await;

    let event = live_events.try_recv().expect("the warning is published");
    assert!(live_events.try_recv().is_err(), "one event per warning");
    let rustbgpd_api::peer_types::SessionEvent::Lifecycle(event) = event.as_ref() else {
        panic!("expected a lifecycle event, got {event:?}");
    };
    assert_eq!(
        event.event_type,
        SessionLifecycleEventType::MaxPrefixWarning
    );
    // A single crossing keeps the reason text exactly as before.
    assert_eq!(
        event.reason,
        "max-prefix warning for peer 10.0.0.2: family ipv4_unicast stage received usage 80 of bound 100 (threshold 80%)"
    );
}

/// A warning that stands for crossings made while it was queued publishes
/// one event, whose reason gives the count.
#[tokio::test]
async fn a_coalesced_max_prefix_warning_publishes_one_event_with_its_count() {
    let mut mgr = test_peer_manager();
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer_addr,
        fake_peer_handle(peer_addr, SessionState::Established, None, counters),
        false,
    );
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    mgr.register_session(session_id, &key(peer_addr));
    let mut live_events = mgr.session_events_tx.subscribe();

    mgr.handle_session_notification(SessionNotification::MaxPrefixWarning {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
        family: "ipv4_unicast",
        stage: "accepted",
        usage: 80,
        bound: 100,
        percent: 80,
        crossings: 150,
    })
    .await;

    let event = live_events.try_recv().expect("the warning is published");
    assert!(live_events.try_recv().is_err(), "one event per warning");
    let rustbgpd_api::peer_types::SessionEvent::Lifecycle(event) = event.as_ref() else {
        panic!("expected a lifecycle event, got {event:?}");
    };
    assert_eq!(
        event.reason,
        "max-prefix warning for peer 10.0.0.2: family ipv4_unicast stage accepted usage 80 of bound 100 (threshold 80%); 150 threshold crossings since the last report"
    );
}

#[tokio::test]
async fn stale_max_prefix_warnings_are_not_published() {
    let mut mgr = test_peer_manager();
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        peer_addr,
        fake_peer_handle(peer_addr, SessionState::Established, None, counters),
        false,
    );
    let mut live_events = mgr.session_events_tx.subscribe();
    mgr.register_session(99, &key(peer_addr));

    for session_id in [99, 100] {
        mgr.handle_session_notification(SessionNotification::MaxPrefixWarning {
            session_id,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr,
            family: "ipv4_unicast",
            stage: "accepted",
            usage: 80,
            bound: 100,
            percent: 80,
            crossings: 1,
        })
        .await;
    }

    assert!(live_events.try_recv().is_err());
    assert_eq!(
        query_session_event_history(
            &mgr,
            Some(peer_addr),
            [SessionLifecycleEventType::MaxPrefixWarning]
                .into_iter()
                .collect(),
            0,
        )
        .await
        .len(),
        0
    );
}

#[tokio::test]
async fn disable_peer_drains_pending_inbound_candidate() {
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
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );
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

    mgr.disable_peer(key(peer_addr), None).await.unwrap();

    wait_counter(&primary.stop, 1).await;
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 1);
    assert_eq!(primary.stop.load(Ordering::SeqCst), 1);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && !m.enabled),
        "disable must clear the pending candidate"
    );
}

#[tokio::test]
async fn collision_existing_goes_idle_accepts_pending() {
    // Verify the PeerManager correctly handles notifications via its
    // select! loop (session_notify channel is wired).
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

    // Add peer
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config: make_config(addr, 65002),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    // Verify the peer exists
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::GetPeerState {
        peer: key(addr),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let info = reply_rx.await.unwrap();
    assert!(info.is_some());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn disable_peer_stays_disabled() {
    // Verify that disabling a peer keeps it disabled even after
    // the session goes idle (BackToIdle should not re-enable).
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

    // Add peer
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config: make_config(addr, 65002),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    // Disable peer
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::DisablePeer {
        peer: key(addr),
        reason: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    // Give time for the session to process Stop and go Idle
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Verify the peer is still disabled
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::GetPeerState {
        peer: key(addr),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let info = reply_rx.await.unwrap().unwrap();
    assert!(!info.enabled, "peer should remain disabled");

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// Load-bearing capacity telemetry proof: removing the constructor seed, the
/// successful-accept refresh, or the ordinary `BackToIdle` removal refresh
/// breaks the exact 0 → 1 → 0 process-global gauge sequence.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one lifecycle fixture verifies the complete presence-event order and capacity gauge sequence"
)]
async fn peer_presence_dynamic_inbound_added_then_back_to_idle_removed_fifo() {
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
    assert_dynamic_neighbor_capacity(&metrics_view, 0.0, 100.0, 100.0, 0.0);

    mgr.tcp_ao_rotation = TcpAoRotationStatus {
        desired: rustbgpd_transport::TcpAoRotationGeneration::STARTUP
            .next()
            .unwrap(),
        applied: rustbgpd_transport::TcpAoRotationGeneration::STARTUP,
        phase: rustbgpd_transport::TcpAoRotationPhase::Selecting,
        last_error: None,
    };

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    let peer_addr = remote_addr.ip();

    mgr.handle_inbound(server_stream, sock(peer_addr), None, None)
        .await;

    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_dynamic_neighbor_capacity(&metrics_view, 1.0, 100.0, 99.0, 0.0);
    let info = mgr.get_peer_info(&key(peer_addr)).await.unwrap();
    assert!(info.is_dynamic, "peer should be marked dynamic");
    assert_eq!(info.peer_group.as_deref(), Some("ix-members"));
    assert_eq!(info.description, "ix-auto");
    assert_eq!(
        mgr.peers[&key(peer_addr)].tcp_ao_rotation,
        TcpAoRotationStatus::default(),
        "plaintext dynamic accepts must not inherit an unrelated TCP-AO rollout"
    );

    let peers = mgr.list_peers().await;
    assert_eq!(peers.len(), 1);
    assert!(peers[0].is_dynamic);

    mgr.publish_state_lifecycle_event(
        &key(peer_addr),
        rustbgpd_transport::SessionRole::Primary,
        Some(SessionState::Idle),
        SessionState::Connect,
        None,
    );

    let accepted = mgr.peers[&key(peer_addr)]
        .transport_config
        .accepted_dynamic_range
        .clone();
    assert!(accepted.is_some());
    let session_id = mgr.peers.get(&key(peer_addr)).unwrap().session_id();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;

    assert_eq!(mgr.dynamic_peer_count, 0);
    assert!(
        mgr.get_peer_info(&key(peer_addr)).await.is_none(),
        "dynamic peer should be removed when it goes idle"
    );
    assert!(mgr.peers.is_empty(), "dynamic peer table should be empty");
    assert_dynamic_neighbor_capacity(&metrics_view, 0.0, 100.0, 100.0, 0.0);
    let presence = query_session_event_history(&mgr, Some(peer_addr), BTreeSet::new(), 0).await;
    // The handler publishes the session's queued transitions before it takes
    // the notification, as the run loop does: the inbound session's own
    // Idle -> Connect -> OpenSent follow the transition published above, and
    // all of them precede the removal.
    assert_eq!(
        presence
            .iter()
            .map(|event| (event.event_type, event.old_state, event.new_state))
            .collect::<Vec<_>>(),
        vec![
            (
                SessionLifecycleEventType::PeerAdded,
                None,
                Some(SessionState::Idle)
            ),
            (
                SessionLifecycleEventType::StateChanged,
                Some(SessionState::Idle),
                Some(SessionState::Connect)
            ),
            (
                SessionLifecycleEventType::StateChanged,
                Some(SessionState::Idle),
                Some(SessionState::Connect)
            ),
            (
                SessionLifecycleEventType::StateChanged,
                Some(SessionState::Connect),
                Some(SessionState::OpenSent)
            ),
            (SessionLifecycleEventType::PeerRemoved, None, None),
        ]
    );

    drop(client_stream);
    let reconnect = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let reconnect_stream = reconnect.await.unwrap();
    mgr.handle_inbound(server_stream, sock(remote_addr.ip()), None, None)
        .await;
    let managed = &mgr.peers[&key(peer_addr)];
    assert_ne!(managed.session_id(), session_id);
    assert_eq!(
        managed.transport_config.accepted_dynamic_range, accepted,
        "dynamic auto-removal and reconnect retain accepted range provenance"
    );
    drop(reconnect_stream);
}

/// Load-bearing saturated-drop proof: removing the rejection increment leaves
/// the counter at zero; mutating capacity or installing the rejected peer
/// breaks the unchanged gauge and peer-table assertions.
#[tokio::test]
async fn saturated_dynamic_neighbor_accept_counts_rejection_without_consuming_capacity() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut config = make_dynamic_manager_config();
    config.global.dynamic_neighbor_limit = Some(1);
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
    let (first_stream, first_addr) = listener.accept().await.unwrap();
    let first_client = client.await.unwrap();
    mgr.handle_inbound(first_stream, first_addr, None, None)
        .await;
    assert_dynamic_neighbor_capacity(&metrics_view, 1.0, 1.0, 0.0, 0.0);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (rejected_stream, _) = listener.accept().await.unwrap();
    let rejected_client = client.await.unwrap();
    let rejected_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    mgr.handle_inbound(rejected_stream, sock(rejected_addr), None, None)
        .await;

    assert_dynamic_neighbor_capacity(&metrics_view, 1.0, 1.0, 0.0, 1.0);
    assert_eq!(
        inbound_drop_metric(&metrics_view, "dynamic_limit"),
        Some(1.0),
        "slot saturation must also count under the bounded drop-reason vocabulary"
    );
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.peers.len(), 1);
    assert!(!mgr.peers.contains_key(&key(rejected_addr)));
    drop(first_client);
    drop(rejected_client);
}

/// RFC 4271 §6.8: "a connection collision cannot be detected with connections
/// that are in Idle, Connect, or Active states." A candidate that has received
/// the peer's OPEN while the primary has no connection is the only live
/// connection, so it is promoted even when the local identifier is higher.
/// Dropping it instead livelocks against a peer that keeps connecting in.
async fn assert_candidate_promoted_over_connectionless_primary(primary_state: SessionState) {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 10),
        None,
        None,
        BgpMetrics::new(),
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
        fake_peer_handle(peer_addr, primary_state, None, primary.clone()),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;

    // Resolution joins the retired primary before returning, so the counters
    // are final here.
    assert_eq!(
        pending.collision_dump.load(Ordering::SeqCst),
        0,
        "{primary_state:?} primary: the only live connection must not be dumped"
    );
    assert_eq!(
        primary.collision_dump.load(Ordering::SeqCst),
        1,
        "{primary_state:?} primary retires via collision dump (silent unless connected)"
    );
    assert_eq!(
        primary.shutdown.load(Ordering::SeqCst),
        0,
        "{primary_state:?} primary must never be retired with Administrative Shutdown"
    );
    assert_eq!(
        pending.activate_max_prefix_metrics.load(Ordering::SeqCst),
        1,
        "promotion must transfer metric ownership"
    );
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 2),
        "{primary_state:?} primary: the candidate must become the primary"
    );
    assert_eq!(
        mgr.peer_key_for_session(1),
        None,
        "retired primary unregistered"
    );

    // Late signals from the retired primary (its outbound connect completing
    // and reading an OPEN, or its Idle transition) must not start a second
    // collision round against the promoted session.
    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;
    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 2),
        "stale signals from the retired primary must not touch the promoted session"
    );
}

#[tokio::test]
async fn collision_primary_active_promotes_inbound_despite_higher_local_id() {
    assert_candidate_promoted_over_connectionless_primary(SessionState::Active).await;
}

#[tokio::test]
async fn collision_primary_connect_promotes_inbound_despite_higher_local_id() {
    assert_candidate_promoted_over_connectionless_primary(SessionState::Connect).await;
}

#[tokio::test]
async fn collision_primary_idle_promotes_inbound_despite_higher_local_id() {
    // Reachable when the primary has dropped to Idle but its BackToIdle
    // notification is still queued behind the candidate's OpenReceived.
    assert_candidate_promoted_over_connectionless_primary(SessionState::Idle).await;
}

#[tokio::test]
async fn collision_primary_established_keeps_primary_even_when_remote_id_higher() {
    // RFC 4271 §6.8: a collision with an Established connection closes the
    // newly created one, whatever the identifiers say.
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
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
            primary.clone(),
        ),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;

    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "an Established primary must survive a late candidate OPEN"
    );
}

/// RFC 4271 §6.8 race: the primary reports `OpenConfirm` when the
/// candidate's OPEN is resolved, and the remote's higher identifier picks
/// the candidate, but the primary's peer KEEPALIVE lands before the dump
/// reaches it. The primary, now Established, wins: it is kept and the
/// claimed candidate is closed with Cease/7.
/// Load-bearing proof: dumping the primary unconditionally after the claim
/// replaces the Established primary with the candidate.
#[tokio::test]
async fn collision_primary_established_during_resolution_keeps_primary() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let primary = Arc::new(FakePeerCounters::default());
    primary
        .established_before_dump
        .store(true, Ordering::SeqCst);
    let pending = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;

    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "the primary that established during resolution stays the session"
    );
}

/// An inbound connection finds the primary Idle, but the primary's own dial
/// establishes before the manager replaces it. RFC 4271 section 6.8 keeps the
/// Established session, so the inbound connection is closed instead.
#[tokio::test]
async fn primary_established_before_its_inbound_replacement_is_kept() {
    let (mut mgr, _rib_tx, _rib_rx) = replacement_residual_manager(SessionState::Idle);
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let primary = Arc::new(FakePeerCounters::default());
    primary
        .established_before_dump
        .store(true, Ordering::SeqCst);
    let kept = mgr.peers[&key(peer_addr)].session_id();
    let handle = fake_peer_handle(peer_addr, SessionState::Idle, None, primary.clone());
    mgr.peers.replace_handle(&key(peer_addr), handle, kept);

    let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    mgr.handle_inbound(server, sock(peer_addr), None, None)
        .await;

    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(mgr.peers[&key(peer_addr)].session_id(), kept);
    let mut buf = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await;
    assert_eq!(
        read.unwrap().unwrap(),
        0,
        "the inbound connection is closed"
    );
}

/// The primary answered Idle but is then busy past the reply deadline for its
/// conditional end, as behind a shared encode, and may have established. It is
/// kept, and the inbound connection is closed.
#[tokio::test]
async fn primary_too_busy_to_confirm_its_inbound_replacement_is_kept() {
    let (mut mgr, _rib_tx, _rib_rx) = replacement_residual_manager(SessionState::Idle);
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let primary = Arc::new(FakePeerCounters::default());
    primary.hold_retirement.store(true, Ordering::SeqCst);
    let kept = mgr.peers[&key(peer_addr)].session_id();
    let handle = fake_peer_handle(peer_addr, SessionState::Idle, None, primary.clone());
    mgr.peers.replace_handle(&key(peer_addr), handle, kept);

    let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    mgr.handle_inbound(server, sock(peer_addr), None, None)
        .await;

    assert_eq!(mgr.peers[&key(peer_addr)].session_id(), kept);
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    let mut buf = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await;
    assert_eq!(
        read.unwrap().unwrap(),
        0,
        "the inbound connection is closed"
    );
}

/// The primary is busy past the manager's reply deadline for the dump. The
/// manager keeps it and closes the candidate, and the timed-out dump must
/// then never act: a primary that reads it later keeps running, so the
/// enabled peer is not left without a session to redial.
/// Load-bearing proof: not withdrawing the command on timeout lets the late
/// dump end the kept primary.
#[tokio::test(start_paused = true)]
async fn a_timed_out_collision_dump_never_ends_the_kept_primary() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let primary = Arc::new(FakePeerCounters::default());
    primary.hold_retirement.store(true, Ordering::SeqCst);
    let pending = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );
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

    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;
    wait_counter(&pending.collision_dump, 1).await;
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "the unanswering primary is kept"
    );

    // The primary reads the dump only now, after the deadline.
    primary.release_retirement.notify_one();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        primary.collision_dump.load(Ordering::SeqCst),
        0,
        "late dump did nothing"
    );
    let managed = mgr.peers.get(&key(peer_addr)).unwrap();
    assert!(
        !managed.handle().is_finished(),
        "the kept primary still runs"
    );
    assert!(
        matches!(
            managed
                .handle()
                .query_state_outcome(Duration::from_secs(1))
                .await,
            rustbgpd_transport::StateQueryOutcome::State(_)
        ),
        "and answers"
    );
}

/// The manager stops polling after the claim but before the primary answers
/// the conditional dump. The candidate must close without registering.
#[tokio::test]
async fn uncommitted_claimed_candidate_does_not_establish_while_primary_retirement_stalls() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    primary
        .established_before_dump
        .store(true, Ordering::SeqCst);
    primary.hold_retirement.store(true, Ordering::SeqCst);
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            primary.clone(),
        ),
        false,
    );

    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    let candidate_id = mgr.peers[&key(peer_addr)]
        .pending_inbound
        .as_ref()
        .expect("candidate pending")
        .session_id;
    let mut buf = BytesMut::with_capacity(4096);
    let notification = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;

    tokio::time::pause();
    let mut promotion = Box::pin(mgr.handle_session_notification(notification));
    tokio::select! {
        () = primary.retirement_started.notified() => {}
        () = &mut promotion => panic!("promotion finished before the primary answered"),
    }

    // Advance only the session task; leave the manager's reply wait unpolled.
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::time::resume();
    let wire = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client, &mut buf),
    )
    .await
    .expect("the claimed candidate must decide its expired verdict");
    assert!(
        matches!(&wire, Message::Notification(n)
            if n.code == rustbgpd_wire::notification::NotificationCode::HoldTimerExpired),
        "uncommitted candidate sent {wire:?}"
    );

    // The fake answers `Ok(false)` before the manager polls its timeout again,
    // so the manager consumes the reply rather than withdrawing the command.
    primary.release_retirement.notify_one();
    primary.retirement_answered.notified().await;
    promotion.await;

    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, RibUpdate::PeerUp { session_id, .. } if session_id == candidate_id),
            "candidate registered before promotion"
        );
    }
    let managed = &mgr.peers[&key(peer_addr)];
    assert_eq!(managed.session_id(), 1);
    assert!(managed.pending_inbound.is_none());
    assert!(!managed.handle().is_finished());
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
}

/// Accept a real inbound connection for `peer_addr` (loopback) and return the
/// remote end after the manager has started it as a live collision candidate.
async fn accept_real_candidate(mgr: &mut PeerManager, peer_addr: IpAddr) -> TcpStream {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let client_stream = client.await.unwrap();
    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_some()),
        "inbound socket should become a live collision candidate"
    );
    client_stream
}

async fn next_candidate_open_received(mgr: &mut PeerManager) -> SessionNotification {
    let notification = tokio::time::timeout(Duration::from_secs(2), mgr.session_notify_rx.recv())
        .await
        .expect("candidate should notify OpenReceived")
        .expect("notification channel should stay open");
    assert!(
        matches!(
            notification,
            SessionNotification::OpenReceived {
                role: rustbgpd_transport::SessionRole::InboundCandidate,
                ..
            }
        ),
        "expected candidate OpenReceived, got {notification:?}"
    );
    notification
}

/// Send the peer's OPEN and its KEEPALIVE together, as a peer that already
/// has our OPEN does, and wait until the candidate has reported the OPEN.
pub(super) async fn candidate_open_exchange(
    mgr: &mut PeerManager,
    client: &mut TcpStream,
    buf: &mut BytesMut,
) -> SessionNotification {
    let msg = tokio::time::timeout(Duration::from_secs(2), read_bgp_message(client, buf))
        .await
        .expect("candidate must send OPEN");
    assert!(matches!(msg, Message::Open(_)));
    let mut bytes = encode_message(&Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)))).unwrap();
    bytes.extend(encode_message(&Message::Keepalive).unwrap());
    client.write_all(&bytes).await.unwrap();
    next_candidate_open_received(mgr).await
}

async fn pending_candidate_state(mgr: &PeerManager, peer_addr: IpAddr) -> SessionState {
    mgr.peers[&key(peer_addr)]
        .pending_inbound
        .as_ref()
        .expect("candidate still pending")
        .handle
        .query_state()
        .await
        .unwrap()
        .fsm_state
}

/// The M81 interleaving end to end: the primary sits in Active with no
/// connection and the peer connects in. The candidate holds in `OpenConfirm`
/// until the manager resolves its OPEN, then promotion completes the
/// handshake. With a higher local identifier the candidate must still be kept.
#[tokio::test]
async fn inbound_candidate_held_while_primary_active_is_promoted() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    // The helper-inserted primary is session 1; keep the candidate distinct.
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Active, None, primary.clone()),
        false,
    );

    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    let mut buf = BytesMut::with_capacity(4096);
    let notification = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;
    assert_eq!(
        pending_candidate_state(&mgr, peer_addr).await,
        SessionState::OpenConfirm,
        "the candidate must wait for the verdict despite the peer KEEPALIVE"
    );

    mgr.handle_session_notification(notification).await;

    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client, &mut buf),
    )
    .await
    .expect("promotion must release the held KEEPALIVE");
    assert!(matches!(msg, Message::Keepalive));
    let managed = &mgr.peers[&key(peer_addr)];
    assert!(managed.pending_inbound.is_none() && managed.session_id() != 1);
    assert!(
        managed
            .handle()
            .rib_registration_state()
            .promotion_committed(),
        "promotion must publish the handoff even when activation succeeds"
    );
    assert_eq!(
        managed.handle().query_state().await.unwrap().fsm_state,
        SessionState::Established,
        "the promoted inbound session consumes the buffered KEEPALIVE"
    );
    mgr.drain_ready_session_lifecycle_notifications();
    let primary: Vec<_> = mgr
        .session_event_history
        .iter()
        .filter(|event| event.session_role.as_deref() == Some("primary"))
        .filter_map(|event| event.new_state.map(|state| (event.old_state, state)))
        .collect();
    assert!(
        primary.ends_with(&[
            (None, SessionState::OpenConfirm),
            (Some(SessionState::OpenConfirm), SessionState::Established),
        ]),
        "{primary:?}"
    );
}

/// A winning candidate is still promoted when the RIB mailbox is full with
/// another sender queued on it: its export-policy sync waits for admission
/// inside the manager's bound instead of being refused, which closed the
/// candidate with Cease/7.
#[tokio::test]
async fn winning_candidate_is_promoted_while_another_sender_waits_on_the_rib_mailbox() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Active, None, primary.clone()),
        false,
    );
    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    let mut buf = BytesMut::with_capacity(4096);
    let notification = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;

    let filler = || RibUpdate::QueryLocRibCount {
        reply: oneshot::channel().0,
    };
    while rib_rx.try_recv().is_ok() {}
    while rib_tx.try_send(filler()).is_ok() {}
    // Handshake: another sender is queued on the full mailbox.
    let mut other = Box::pin(rib_tx.clone().reserve_owned());
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(other.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    // Controlled time: the mailbox is released only once every task is
    // waiting, so the candidate has met it full, and before any manager
    // deadline can run out.
    tokio::time::pause();
    let release = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1)).await;
        rib_rx.recv().await;
        other.await.unwrap().send(filler());
        while rib_rx.recv().await.is_some() {}
    });

    mgr.handle_session_notification(notification).await;
    tokio::time::resume();

    let managed = &mgr.peers[&key(peer_addr)];
    assert!(
        managed.pending_inbound.is_none() && managed.session_id() != 1,
        "the candidate must be promoted, not closed for a contended mailbox"
    );
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client, &mut buf),
    )
    .await
    .expect("promotion must release the held KEEPALIVE");
    assert!(matches!(msg, Message::Keepalive));
    release.abort();
}

/// A true simultaneous open that the local identifier wins: the candidate has
/// the peer's OPEN and KEEPALIVE, the primary is in `OpenConfirm`. The
/// candidate is never Established, never registers with the RIB, and is
/// closed with Cease 6/7 before it ever sends a KEEPALIVE.
#[tokio::test]
async fn collision_loser_is_closed_from_open_confirm_without_keepalive() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::OpenSent, None, primary.clone()),
        false,
    );
    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    // The primary's own connection reaches OpenConfirm before the verdict.
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    let (accept_handle, _) = mgr
        .peers
        .replace_handle(
            &key(peer_addr),
            fake_peer_handle(
                peer_addr,
                SessionState::OpenConfirm,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                primary.clone(),
            ),
            session_id,
        )
        .unwrap();
    let _ = accept_handle.shutdown().await;

    let mut buf = BytesMut::with_capacity(4096);
    let notification = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;
    assert_eq!(
        pending_candidate_state(&mgr, peer_addr).await,
        SessionState::OpenConfirm
    );

    mgr.handle_session_notification(notification).await;

    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "the OpenConfirm primary with the higher local identifier must win"
    );
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client, &mut buf),
    )
    .await
    .expect("the loser must be closed");
    let Message::Notification(notification) = msg else {
        panic!("the loser sent {msg:?} before its Cease; the peer saw a KEEPALIVE");
    };
    assert_eq!(
        notification.code,
        rustbgpd_wire::notification::NotificationCode::Cease
    );
    assert_eq!(
        notification.subcode,
        rustbgpd_wire::notification::cease_subcode::CONNECTION_COLLISION_RESOLUTION
    );
    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, rustbgpd_rib::RibUpdate::PeerUp { .. }),
            "the collision loser must never register with the RIB"
        );
    }
}

/// A real inbound candidate in `OpenConfirm` dropped because the primary's
/// state query timed out after `BackToIdle` must close with Cease 6/7
/// (Connection Collision Resolution), never Cease 6/2 (Administrative Shutdown).
#[tokio::test]
async fn timed_out_primary_query_after_back_to_idle_closes_candidate_with_cease7() {
    Box::pin(timed_out_primary_query_closes_candidate(false)).await;
}

/// The same, when the query that times out resolves the candidate's OPEN.
#[tokio::test]
async fn timed_out_primary_query_at_open_closes_candidate_with_cease7() {
    Box::pin(timed_out_primary_query_closes_candidate(true)).await;
}

async fn timed_out_primary_query_closes_candidate(at_open: bool) {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let accept_time = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Active, None, accept_time),
        false,
    );
    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;

    let mut buf = BytesMut::with_capacity(4096);
    let open = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;
    assert_eq!(
        pending_candidate_state(&mgr, peer_addr).await,
        SessionState::OpenConfirm
    );

    // Replace the primary with a handle that never answers a state query.
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    let (accept_handle, _) = mgr
        .peers
        .replace_handle(&key(peer_addr), stalled_policy_query_handle(), session_id)
        .unwrap();
    let _ = accept_handle.shutdown().await;

    let notification = if at_open {
        open
    } else {
        SessionNotification::BackToIdle {
            session_id,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr,
        }
    };
    mgr.handle_session_notification(notification).await;

    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == session_id),
        "primary keeps ownership when its state query times out"
    );
    assert_eq!(
        inbound_drop_metric(&mgr.metrics, "session_state_unknown"),
        Some(1.0)
    );
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client, &mut buf),
    )
    .await
    .expect("dropped candidate must close with a NOTIFICATION");
    let Message::Notification(notification) = msg else {
        panic!("expected Cease/7 NOTIFICATION, got {msg:?}");
    };
    assert_eq!(
        notification.code,
        rustbgpd_wire::notification::NotificationCode::Cease
    );
    assert_eq!(
        notification.subcode,
        rustbgpd_wire::notification::cease_subcode::CONNECTION_COLLISION_RESOLUTION
    );
    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, rustbgpd_rib::RibUpdate::PeerUp { .. }),
            "dropped candidate must never register with the RIB"
        );
    }
}

/// The resolution rule reads the primary's state when the OPEN arrives, not
/// the state seen when the connection was accepted: a primary that was Active
/// at accept time but has since reached `OpenConfirm` on its own connection is a
/// real collision, and the higher local identifier keeps it.
#[tokio::test]
async fn collision_rule_uses_primary_state_at_resolution_not_accept() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let accept_time = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Active, None, accept_time.clone()),
        false,
    );
    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    assert_eq!(accept_time.query_state.load(Ordering::SeqCst), 1);

    // The primary's own outbound connection completes its OPEN exchange
    // before the candidate's OPEN arrives.
    let resolution_time = Arc::new(FakePeerCounters::default());
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    let (accept_handle, _) = mgr
        .peers
        .replace_handle(
            &key(peer_addr),
            fake_peer_handle(
                peer_addr,
                SessionState::OpenConfirm,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                resolution_time.clone(),
            ),
            session_id,
        )
        .unwrap();
    let _ = accept_handle.shutdown().await;

    let mut buf = BytesMut::with_capacity(4096);
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut client, &mut buf),
    )
    .await
    .expect("candidate must send OPEN");
    assert!(matches!(msg, Message::Open(_)));
    send_bgp_message(
        &mut client,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    let notification = next_candidate_open_received(&mut mgr).await;
    mgr.handle_session_notification(notification).await;

    assert_eq!(resolution_time.collision_dump.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer_addr))
            .is_some_and(|m| m.pending_inbound.is_none() && m.session_id() == 1),
        "an OpenConfirm primary with the higher local identifier must win"
    );
    loop {
        let msg = tokio::time::timeout(
            Duration::from_secs(2),
            read_bgp_message(&mut client, &mut buf),
        )
        .await
        .expect("dropped candidate must send a NOTIFICATION");
        if let Message::Notification(notification) = msg {
            assert_eq!(
                notification.code,
                rustbgpd_wire::notification::NotificationCode::Cease
            );
            assert_eq!(
                notification.subcode,
                rustbgpd_wire::notification::cease_subcode::CONNECTION_COLLISION_RESOLUTION
            );
            break;
        }
    }
}

/// A candidate whose collision verdict times out while `PeerManager` is busy
/// elsewhere falls to Idle and queues `BackToIdle` behind its own, still
/// unprocessed `OpenReceived`. When the manager resumes, that stale report must
/// not promote the dead candidate over the primary: the primary would be
/// retired and a closed session left in its place.
#[tokio::test]
async fn stale_open_received_after_verdict_timeout_does_not_promote_candidate() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    // An Active primary has no connection, so a live candidate would be
    // promoted by the no-primary-connection rule.
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Active, None, primary.clone()),
        false,
    );
    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    let mut buf = BytesMut::with_capacity(4096);
    let stale = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;

    // The manager is blocked: `stale` is held while the candidate's verdict
    // timer (10 s in the transport) expires on the paused clock.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    // Handshake: the candidate has closed from OpenConfirm. Its Idle
    // transition, and so its `BackToIdle`, ran in the same batch as this
    // NOTIFICATION, before the writer task could send it.
    loop {
        if let Message::Notification(notification) = read_bgp_message(&mut client, &mut buf).await {
            assert_eq!(
                notification.code,
                rustbgpd_wire::notification::NotificationCode::HoldTimerExpired
            );
            break;
        }
    }

    mgr.handle_session_notification(stale).await;

    assert_eq!(
        primary.shutdown.load(Ordering::SeqCst),
        0,
        "the primary must not be retired for a dead candidate"
    );
    let managed = &mgr.peers[&key(peer_addr)];
    assert!(
        managed.pending_inbound.is_none(),
        "the dead candidate is dropped"
    );
    assert_eq!(managed.session_id(), 1, "the primary keeps ownership");
}

/// The drain before promotion is not an ownership fence: a candidate whose
/// verdict timer fires after the drain, but before promotion commits, is Idle
/// by the time it would become primary. The interleaving is fixed by holding
/// back its `BackToIdle` until after the manager has handled the OPEN, which is
/// what the drain sees when the timer fires just after it. The candidate's
/// claim reply must keep the primary in place.
/// With `redial`, the candidate's reconnect timer also dials the peer again
/// and receives a fresh OPEN before the claim, so it is back in `OpenConfirm`
/// on a connection that is not the one the manager resolved.
async fn candidate_idle_after_drain_keeps_primary(
    local_id: Ipv4Addr,
    primary_state: SessionState,
    redial: bool,
) {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        local_id,
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, primary_state, None, primary.clone()),
        false,
    );
    let redial_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    mgr.peers
        .get_mut(&key(peer_addr))
        .unwrap()
        .transport_config
        .remote_addr = redial_listener.local_addr().unwrap();
    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    let mut buf = BytesMut::with_capacity(4096);
    let open_received = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    loop {
        if let Message::Notification(notification) = read_bgp_message(&mut client, &mut buf).await {
            assert_eq!(
                notification.code,
                rustbgpd_wire::notification::NotificationCode::HoldTimerExpired
            );
            break;
        }
    }
    // Everything the candidate queued arrives after the manager's drain.
    let mut late = Vec::new();
    while let Ok(notification) = mgr.session_notify_rx.try_recv() {
        late.push(notification);
    }
    assert!(
        late.iter()
            .any(|n| matches!(n, SessionNotification::BackToIdle { session_id: 2, .. })),
        "the candidate fell to Idle before promotion: {late:?}"
    );
    if redial {
        tokio::time::advance(Duration::from_secs(6)).await;
        let (mut redialed, _) = redial_listener.accept().await.unwrap();
        let mut redial_buf = BytesMut::with_capacity(4096);
        late.push(candidate_open_exchange(&mut mgr, &mut redialed, &mut redial_buf).await);
    }

    mgr.handle_session_notification(open_received).await;
    for notification in late {
        mgr.handle_session_notification(notification).await;
    }

    assert_eq!(
        primary.shutdown.load(Ordering::SeqCst),
        0,
        "the primary must not be retired for a candidate that is already Idle"
    );
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    let managed = &mgr.peers[&key(peer_addr)];
    assert!(
        managed.pending_inbound.is_none(),
        "the Idle candidate is dropped"
    );
    assert_eq!(managed.session_id(), 1, "the primary keeps ownership");
}

/// Remote wins against a primary in `OpenConfirm`.
#[tokio::test]
async fn candidate_idle_after_drain_does_not_replace_open_confirm_primary() {
    candidate_idle_after_drain_keeps_primary(
        Ipv4Addr::new(10, 0, 0, 1),
        SessionState::OpenConfirm,
        false,
    )
    .await;
}

/// The candidate falls to Idle after the drain and its reconnect timer redials
/// the peer before the claim: the redialed session must not be promoted.
#[tokio::test]
async fn redialed_candidate_does_not_replace_open_confirm_primary() {
    candidate_idle_after_drain_keeps_primary(
        Ipv4Addr::new(10, 0, 0, 1),
        SessionState::OpenConfirm,
        true,
    )
    .await;
}

/// The no-primary-connection rule against a primary in `Active`.
#[tokio::test]
async fn candidate_idle_after_drain_does_not_replace_active_primary() {
    candidate_idle_after_drain_keeps_primary(
        Ipv4Addr::new(10, 255, 0, 1),
        SessionState::Active,
        false,
    )
    .await;
}

/// A candidate whose task exits before answering the claim (its reply is
/// dropped) is not promoted: the primary is neither dumped nor shut down.
#[tokio::test]
async fn candidate_dropping_claim_reply_keeps_primary() {
    use rustbgpd_transport::PeerCommand;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::OpenConfirm, None, primary.clone()),
        false,
    );
    let (candidate_tx, mut candidate_rx) = mpsc::channel::<PeerCommand>(8);
    let claims = Arc::new(AtomicU32::new(0));
    let candidate_claims = claims.clone();
    let candidate_task = tokio::spawn(async move {
        while let Some(command) = candidate_rx.recv().await {
            match command {
                // The promotion sync precedes the claim.
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::ClaimCollisionPromotion { reply } => {
                    candidate_claims.fetch_add(1, Ordering::SeqCst);
                    drop(reply);
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        PeerHandle::from_parts(candidate_tx, candidate_task),
        2,
    );
    queue_candidate_open(&mgr, 2, peer_addr);

    mgr.drain_ready_session_notifications(None).await;

    assert_eq!(
        claims.load(Ordering::SeqCst),
        1,
        "promotion asked the candidate"
    );
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    let managed = &mgr.peers[&key(peer_addr)];
    assert!(managed.pending_inbound.is_none());
    assert_eq!(managed.session_id(), 1, "the primary keeps ownership");
}

/// A startup burst queues one collision OPEN per peer while each primary is
/// still in `Active`. Every promotion drains the queue before it transfers
/// ownership; that drain must not resolve the other peers' collisions inside
/// itself, or nesting grows with the burst and overflows the worker stack.
/// Mutation-red: handling every peer's notification inside a nested drain
/// aborts this test with a stack overflow.
#[test]
fn collision_promotion_burst_does_not_nest_one_level_per_peer() {
    const PEERS: u8 = 128;
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(async {
                    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
                    let (rib_tx, _rib_rx) = mpsc::channel(1024);
                    let mut mgr = PeerManager::new(
                        cmd_rx,
                        65001,
                        Ipv4Addr::new(10, 0, 0, 1),
                        None,
                        None,
                        BgpMetrics::new(),
                        rib_tx,
                        None,
                    );
                    let addrs: Vec<IpAddr> = (1..=PEERS)
                        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 1, 0, i)))
                        .collect();
                    for (&peer_addr, candidate) in addrs.iter().zip(1001_u64..) {
                        let counters = Arc::new(FakePeerCounters::default());
                        insert_test_managed_peer_with_asn(
                            &mut mgr,
                            peer_addr,
                            65002,
                            fake_peer_handle(
                                peer_addr,
                                SessionState::Active,
                                None,
                                counters.clone(),
                            ),
                            false,
                        );
                        attach_test_pending_inbound(
                            &mut mgr,
                            peer_addr,
                            fake_peer_handle(
                                peer_addr,
                                SessionState::OpenConfirm,
                                Some(Ipv4Addr::new(10, 0, 0, 2)),
                                counters,
                            ),
                            candidate,
                        );
                        mgr.session_notify_tx
                            .send(SessionNotification::OpenReceived {
                                session_id: candidate,
                                role: rustbgpd_transport::SessionRole::InboundCandidate,
                                peer_addr,
                                remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
                                peer_asn: 65002,
                                graceful_restart: false,
                            })
                            .expect("notification queued");
                    }

                    mgr.drain_ready_session_notifications(Some(&key(addrs[0])))
                        .await;

                    for (peer_addr, candidate) in addrs.iter().zip(1001_u64..) {
                        assert!(
                            mgr.peers.get(&key(*peer_addr)).is_some_and(|m| {
                                m.pending_inbound.is_none() && m.session_id() == candidate
                            }),
                            "every queued candidate must be promoted: {peer_addr}"
                        );
                    }
                    assert!(mgr.deferred_session_notifications.is_empty());
                });
        })
        .expect("spawn burst thread")
        .join()
        .expect("burst thread");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the actor fixture establishes queued collision ordering and checks real inbound creation on the same worker stack"
)]
fn run_loop_accepts_inbound_during_collision_burst_on_reduced_stack() {
    const PEERS: u8 = 8;
    std::thread::Builder::new()
        .stack_size(1_572_864)
        .spawn(|| {
            let subscriber = tracing_subscriber::fmt()
                .json()
                .with_writer(std::io::sink)
                .finish();
            let _subscriber = tracing::subscriber::set_default(subscriber);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(async {
                    let (commands, command_rx) = mpsc::channel(4);
                    let (rib_tx, _rib_rx) = mpsc::channel(1024);
                    let mut mgr = PeerManager::new(
                        command_rx,
                        65001,
                        Ipv4Addr::new(10, 0, 0, 1),
                        None,
                        None,
                        BgpMetrics::new(),
                        rib_tx,
                        None,
                    );
                    let addrs: Vec<IpAddr> = (1..=PEERS)
                        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 1, 0, i)))
                        .collect();
                    let mut counters = Vec::new();
                    for (&peer_addr, candidate) in addrs.iter().zip(1001_u64..) {
                        let observed = Arc::new(FakePeerCounters::default());
                        insert_test_managed_peer_with_asn(
                            &mut mgr,
                            peer_addr,
                            65002,
                            fake_peer_handle(
                                peer_addr,
                                SessionState::Active,
                                None,
                                observed.clone(),
                            ),
                            false,
                        );
                        attach_test_pending_inbound(
                            &mut mgr,
                            peer_addr,
                            fake_peer_handle(
                                peer_addr,
                                SessionState::OpenConfirm,
                                Some(Ipv4Addr::new(10, 0, 0, 2)),
                                observed.clone(),
                            ),
                            candidate,
                        );
                        counters.push(observed);
                    }
                    let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
                    insert_test_managed_peer_with_asn(
                        &mut mgr,
                        localhost,
                        65002,
                        fake_peer_handle(
                            localhost,
                            SessionState::Active,
                            None,
                            Arc::new(FakePeerCounters::default()),
                        ),
                        false,
                    );
                    let notifications = mgr.session_notify_tx.clone();
                    mgr.test_command_hook = Some(Arc::new(move |_, command| {
                        if matches!(command, PeerManagerCommand::AcceptInbound { .. }) {
                            // Queue after selection so AcceptInbound owns the drain.
                            for (&peer_addr, candidate) in addrs.iter().zip(1001_u64..) {
                                notifications
                                    .send(SessionNotification::OpenReceived {
                                        session_id: candidate,
                                        role: rustbgpd_transport::SessionRole::InboundCandidate,
                                        peer_addr,
                                        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
                                        peer_asn: 65002,
                                        graceful_restart: false,
                                    })
                                    .unwrap();
                            }
                        }
                    }));
                    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                    let mut remote = TcpStream::connect(listener.local_addr().unwrap())
                        .await
                        .unwrap();
                    let (stream, peer_addr) = listener.accept().await.unwrap();
                    let actor = tokio::spawn(Box::pin(mgr.run()));
                    commands
                        .send(PeerManagerCommand::AcceptInbound {
                            stream,
                            peer_addr,
                            tcp_ao_info: None,
                            tcp_ao_generation: None,
                            vrf: None,
                        })
                        .await
                        .unwrap();
                    let (reply, response) = oneshot::channel();
                    commands
                        .send(PeerManagerCommand::Ping { reply })
                        .await
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(5), response)
                        .await
                        .expect("inbound command settles")
                        .unwrap();
                    for observed in &counters {
                        assert_eq!(
                            observed.activate_max_prefix_metrics.load(Ordering::SeqCst),
                            1
                        );
                    }
                    let message = tokio::time::timeout(
                        Duration::from_secs(5),
                        read_bgp_message(&mut remote, &mut BytesMut::new()),
                    )
                    .await
                    .expect("real inbound session sends OPEN");
                    assert!(matches!(message, Message::Open(_)));
                    commands.send(PeerManagerCommand::Shutdown).await.unwrap();
                    actor.await.unwrap();
                }));
        })
        .unwrap()
        .join()
        .unwrap();
}

/// A startup collision nests one handler chain per notice its peer has
/// queued, because each promotion first drains that peer's notices: the
/// primary's OPEN, its fall to Idle, the candidate's OPEN, and the exit of
/// the primary's task, replaced at the innermost level. From either an
/// inbound accept or a reload's Prepare wait the chain must fit in half
/// of a runtime worker's 2 MiB stack in an unoptimized build.
///
/// LOAD-BEARING: with the command arms, the notification round or the
/// collision steps awaited in place (no `boxed`), their futures are slots of
/// every enclosing poll frame and this test aborts with a stack overflow.
#[test]
fn run_loop_resolves_nested_collision_notices_on_half_a_worker_stack() {
    nested_collision_on_half_stack(false);
}

#[test]
fn prestage_resolves_nested_collision_notices_on_half_a_worker_stack() {
    nested_collision_on_half_stack(true);
}

#[expect(
    clippy::too_many_lines,
    reason = "one actor fixture queues the same four nested notices inside either command"
)]
fn nested_collision_on_half_stack(during_prepare: bool) {
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(async {
                    let (commands, command_rx) = mpsc::channel(4);
                    let (rib_tx, mut rib_rx) = mpsc::channel(1024);
                    let metrics = BgpMetrics::new();
                    let mut mgr = PeerManager::new(
                        command_rx,
                        65001,
                        Ipv4Addr::new(10, 0, 0, 1),
                        None,
                        None,
                        metrics.clone(),
                        rib_tx,
                        None,
                    );
                    // The replacement session dials a closed local port.
                    let peer_addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
                    let counters = Arc::new(FakePeerCounters::default());
                    insert_test_managed_peer_with_asn(
                        &mut mgr,
                        peer_addr,
                        65002,
                        fake_peer_handle(peer_addr, SessionState::Idle, None, counters.clone()),
                        false,
                    );
                    let managed = mgr.peers.get_mut(&key(peer_addr)).unwrap();
                    managed.transport_config.remote_addr = SocketAddr::new(peer_addr, 9);
                    let primary = mgr.peers[&key(peer_addr)].session_id();
                    let candidate = 1001;
                    mgr.next_session_id = candidate + 1;
                    attach_test_pending_inbound(
                        &mut mgr,
                        peer_addr,
                        fake_peer_handle(
                            peer_addr,
                            SessionState::OpenConfirm,
                            Some(Ipv4Addr::new(10, 0, 0, 2)),
                            counters.clone(),
                        ),
                        candidate,
                    );
                    let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
                    insert_test_managed_peer_with_asn(
                        &mut mgr,
                        localhost,
                        65002,
                        fake_peer_handle(
                            localhost,
                            SessionState::Active,
                            None,
                            Arc::new(FakePeerCounters::default()),
                        ),
                        false,
                    );
                    let notifications = mgr.session_notify_tx.clone();
                    // Each notice runs inside the promotion the one before it started.
                    let queue = move || {
                        let role = rustbgpd_transport::SessionRole::Primary;
                        let open = |session_id| SessionNotification::OpenReceived {
                            session_id,
                            role,
                            peer_addr,
                            remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
                            peer_asn: 65002,
                            graceful_restart: false,
                        };
                        for notification in [
                            open(primary),
                            SessionNotification::BackToIdle {
                                session_id: primary,
                                role,
                                peer_addr,
                            },
                            open(candidate),
                            SessionNotification::TaskExited {
                                session_id: primary,
                                role,
                                peer_addr,
                                cause: "panicked".to_owned(),
                            },
                        ] {
                            notifications.send(notification).unwrap();
                        }
                    };
                    let _remote;
                    let actor = if during_prepare {
                        let peers = [1, 2].map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 0, i)));
                        for peer in peers {
                            insert_test_managed_peer(
                                &mut mgr,
                                peer,
                                fake_peer_handle(
                                    peer,
                                    SessionState::Established,
                                    None,
                                    Arc::default(),
                                ),
                                false,
                            );
                        }
                        let actor = tokio::spawn(mgr.run());
                        let (reply, response) = oneshot::channel();
                        commands
                            .send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
                                static_targets: super::walk_events::cohort_targets(&peers),
                                dynamic_ranges: Vec::new(),
                                reply,
                            })
                            .await
                            .unwrap();
                        let held = rib_rx.recv().await.unwrap();
                        assert!(matches!(
                            held,
                            RibUpdate::PrepareExportPolicyDestination { .. }
                        ));
                        queue();
                        // Promotion must finish before we let Prepare answer.
                        wait_counter(&counters.activate_max_prefix_metrics, 1).await;
                        super::walk_events::answer(held);
                        let rib = tokio::spawn(async move {
                            while let Some(update) = rib_rx.recv().await {
                                super::walk_events::answer(update);
                            }
                        });
                        response.await.unwrap().unwrap();
                        rib.abort();
                        actor
                    } else {
                        mgr.test_command_hook = Some(Arc::new(move |_, command| {
                            if matches!(command, PeerManagerCommand::AcceptInbound { .. }) {
                                queue();
                            }
                        }));
                        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                        _remote = TcpStream::connect(listener.local_addr().unwrap())
                            .await
                            .unwrap();
                        let (stream, accepted_from) = listener.accept().await.unwrap();
                        let actor = tokio::spawn(mgr.run());
                        commands
                            .send(PeerManagerCommand::AcceptInbound {
                                stream,
                                peer_addr: accepted_from,
                                tcp_ao_info: None,
                                tcp_ao_generation: None,
                                vrf: None,
                            })
                            .await
                            .unwrap();
                        let (reply, response) = oneshot::channel();
                        commands
                            .send(PeerManagerCommand::Ping { reply })
                            .await
                            .unwrap();
                        tokio::time::timeout(Duration::from_secs(5), response)
                            .await
                            .expect("inbound command settles")
                            .unwrap();
                        actor
                    };
                    assert_eq!(
                        counters.activate_max_prefix_metrics.load(Ordering::SeqCst),
                        1,
                        "the candidate is promoted"
                    );
                    let crashes: f64 = metrics
                        .registry()
                        .gather()
                        .iter()
                        .filter(|family| family.name() == "bgp_session_task_crashes_total")
                        .flat_map(prometheus::proto::MetricFamily::get_metric)
                        .map(|metric| metric.get_counter().get_value())
                        .sum();
                    assert!(
                        (crashes - 1.0).abs() < f64::EPSILON,
                        "the exited primary is replaced inside the nested drain: {crashes}"
                    );
                    commands.send(PeerManagerCommand::Shutdown).await.unwrap();
                    actor.await.unwrap();
                }));
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Dequeueing a max-prefix warning frees its scope's slot in the session
/// channel, so a nested drain that defers another peer's warnings can take
/// the same scope's next warning before the first is handled. The deferred
/// list keeps one warning per session scope, counting the crossings.
/// Mutation-red: deferring every warning separately grows the list by one per
/// crossing for as long as the drain lasts.
#[tokio::test]
async fn nested_drain_coalesces_deferred_max_prefix_warnings_per_scope() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let addr: IpAddr = "fe80::2".parse().unwrap();
    let (eth0, eth1, eth2) = (
        scoped_key(addr, "eth0"),
        scoped_key(addr, "eth1"),
        scoped_key(addr, "eth2"),
    );
    for (peer_key, candidate) in [(&eth0, 11), (&eth1, 12), (&eth2, 13)] {
        insert_active_peer_with_candidate(&mut mgr, peer_key, candidate);
    }
    let warning = |session_id, family, stage, crossings| SessionNotification::MaxPrefixWarning {
        session_id,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr: addr,
        family,
        stage,
        usage: 1,
        bound: 2,
        percent: 50,
        crossings,
    };

    // Inside a handler, fencing eth0: each drain dequeues the other peers'
    // warnings, freeing each scope's slot before its next crossing queues
    // another. A scope is the session, family and stage together.
    mgr.session_notification_depth = 1;
    for queued in [
        warning(12, "aggregate", "accepted", 1),
        warning(12, "aggregate", "accepted", 2),
        warning(12, "aggregate", "received", 1),
        warning(12, "ipv4_unicast", "accepted", 1),
        warning(13, "aggregate", "accepted", 1),
        warning(12, "aggregate", "accepted", 1),
        warning(13, "aggregate", "accepted", 2),
    ] {
        mgr.session_notify_tx.send(queued).unwrap();
        mgr.drain_ready_session_notifications(Some(&eth0)).await;
    }

    let deferred: Vec<_> = mgr
        .deferred_session_notifications
        .iter()
        .map(|(owner, notification)| match notification {
            SessionNotification::MaxPrefixWarning {
                session_id,
                family,
                stage,
                ..
            } => (
                owner.clone(),
                *family,
                *stage,
                mgr.deferred_warning_crossings[&(*session_id, *family, *stage)],
            ),
            other => panic!("unexpected deferred notification {other:?}"),
        })
        .collect();
    assert_eq!(
        deferred,
        [
            (Some(eth1.clone()), "aggregate", "accepted", 4),
            (Some(eth1.clone()), "aggregate", "received", 1),
            (Some(eth1.clone()), "ipv4_unicast", "accepted", 1),
            (Some(eth2.clone()), "aggregate", "accepted", 3),
        ],
        "one deferred warning per session scope, counting every crossing"
    );
    assert_eq!(
        mgr.deferred_session_notification_counts.get(&eth1),
        Some(&3)
    );
    assert_eq!(
        mgr.deferred_session_notification_counts.get(&eth2),
        Some(&1)
    );

    // Each peer's own fence takes its warnings back, each carrying its
    // scope's crossings.
    let mut live_events = mgr.session_events_tx.subscribe();
    mgr.drain_ready_session_notifications(Some(&eth2)).await;
    mgr.drain_ready_session_notifications(Some(&eth1)).await;
    assert!(mgr.deferred_session_notifications.is_empty());
    assert!(mgr.deferred_session_notification_counts.is_empty());
    assert!(mgr.deferred_warning_crossings.is_empty());
    let events: Vec<String> = std::iter::from_fn(|| live_events.try_recv().ok())
        .map(|event| format!("{event:?}"))
        .collect();
    let crossings = |n| format!("(threshold 50%); {n} threshold crossings");
    assert_eq!(events.len(), 4, "{events:?}");
    assert!(events[0].contains(&crossings(3)), "{events:?}");
    assert!(events[1].contains(&crossings(4)), "{events:?}");
}

/// Link-local neighbors on different interfaces share an address. A fence
/// for one must not handle the other's notification: the owner is resolved
/// through the session, not the address.
/// Mutation-red: matching nested drains on `peer_addr` promotes eth1's
/// candidate inside eth0's fence.
#[tokio::test]
async fn nested_drain_defers_same_address_peer_on_another_interface() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let addr: IpAddr = "fe80::2".parse().unwrap();
    let (eth0, eth1) = (scoped_key(addr, "eth0"), scoped_key(addr, "eth1"));
    for (peer_key, candidate) in [(&eth0, 11), (&eth1, 12)] {
        insert_active_peer_with_candidate(&mut mgr, peer_key, candidate);
    }
    queue_candidate_open(&mgr, 12, addr);

    // Inside a handler, fencing eth0.
    mgr.session_notification_depth = 1;
    mgr.drain_ready_session_notifications(Some(&eth0)).await;
    assert!(
        mgr.peers[&eth1].pending_inbound.is_some(),
        "eth0's fence must not resolve eth1's collision"
    );
    assert_eq!(mgr.deferred_session_notifications.len(), 1);
    assert_eq!(
        mgr.deferred_session_notification_counts.get(&eth1),
        Some(&1)
    );

    // The fence for eth1 takes its deferred notice back, after the lifecycle
    // events queued before it, as a notice taken from the channel would be.
    queue_state_changed(&mgr, 11, addr);
    mgr.drain_ready_session_notifications(Some(&eth1)).await;
    assert!(
        mgr.session_lifecycle_rx.is_empty(),
        "a deferred notice is handled after the ready lifecycle events"
    );
    assert!(mgr.deferred_session_notifications.is_empty());
    assert!(mgr.deferred_session_notification_counts.is_empty());
    assert!(
        mgr.peers[&eth1].pending_inbound.is_none() && mgr.peers[&eth1].session_id() == 12,
        "eth1's own fence handles its notification"
    );
    mgr.session_notification_depth = 0;

    // The outermost handler drains ready lifecycle events before each
    // deferred notice too. MaxPrefixWarning from an unknown session returns
    // without draining anything itself.
    let (eth2, eth3) = (scoped_key(addr, "eth2"), scoped_key(addr, "eth3"));
    for (peer_key, candidate) in [(&eth2, 21), (&eth3, 22)] {
        insert_active_peer_with_candidate(&mut mgr, peer_key, candidate);
    }
    mgr.session_notification_depth = 1;
    queue_candidate_open(&mgr, 22, addr);
    mgr.drain_ready_session_notifications(Some(&eth2)).await;
    assert_eq!(mgr.deferred_session_notifications.len(), 1);
    mgr.session_notification_depth = 0;
    queue_state_changed(&mgr, 21, addr);
    mgr.handle_session_notification(SessionNotification::MaxPrefixWarning {
        session_id: 999,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: addr,
        family: "aggregate",
        stage: "accepted",
        usage: 1,
        bound: 2,
        percent: 50,
        crossings: 1,
    })
    .await;
    assert!(mgr.deferred_session_notifications.is_empty());
    assert!(
        mgr.peers[&eth3].pending_inbound.is_none() && mgr.peers[&eth3].session_id() == 22,
        "the outermost handler handles the deferred notice"
    );
    assert!(
        mgr.session_lifecycle_rx.is_empty(),
        "the outermost handler drains lifecycle events before a deferred notice"
    );
}

fn queue_state_changed(mgr: &PeerManager, session_id: u64, peer_addr: IpAddr) {
    mgr.session_lifecycle_tx
        .try_send(
            rustbgpd_transport::SessionLifecycleNotification::StateChanged {
                session_id,
                role: rustbgpd_transport::SessionRole::Primary,
                peer_addr,
                peer_asn: None,
                old: Some(SessionState::Idle),
                new: SessionState::Connect,
                teardown_cause: None,
            },
        )
        .unwrap();
}

fn insert_active_peer_with_candidate(mgr: &mut PeerManager, peer_key: &PeerKey, candidate: u64) {
    let addr = peer_key.address;
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_for_key(
        mgr,
        peer_key,
        65002,
        fake_peer_handle(addr, SessionState::Active, None, counters.clone()),
        false,
    );
    mgr.peers.get_mut(peer_key).unwrap().pending_inbound = Some(PendingInbound {
        recovery_reset: None,
        restart_reconnect: false,
        handle: fake_peer_handle(
            addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            counters,
        ),
        session_id: candidate,
    });
    mgr.register_session(candidate, peer_key);
}

fn queue_candidate_open(mgr: &PeerManager, session_id: u64, peer_addr: IpAddr) {
    mgr.session_notify_tx
        .send(SessionNotification::OpenReceived {
            session_id,
            role: rustbgpd_transport::SessionRole::InboundCandidate,
            peer_addr,
            remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
            peer_asn: 65002,
            graceful_restart: false,
        })
        .unwrap();
}

/// Handle session notifications until the current primary reports
/// `BackToIdle`, so the reset is fully settled before the next accept.
async fn handle_until_primary_idle(mgr: &mut PeerManager) {
    loop {
        let notification =
            tokio::time::timeout(Duration::from_secs(5), mgr.session_notify_rx.recv())
                .await
                .expect("the reset primary should report BackToIdle")
                .expect("notification channel should stay open");
        let idle = matches!(notification, SessionNotification::BackToIdle { .. });
        mgr.handle_session_notification(notification).await;
        if idle {
            return;
        }
    }
}

/// Accept a real inbound connection for `peer_addr` and drive it to
/// Established, whichever path the manager takes: promotion of a collision
/// candidate, or direct replacement of an Idle primary. The RIB `PeerUp` the
/// new session sends on Established is the handshake.
async fn establish_inbound(
    mgr: &mut PeerManager,
    rib_rx: &mut mpsc::Receiver<rustbgpd_rib::RibUpdate>,
    peer_addr: IpAddr,
) -> (TcpStream, mpsc::Sender<rustbgpd_rib::OutboundRouteUpdate>) {
    let (client, outbound_tx, _) = establish_inbound_superseding(mgr, rib_rx, peer_addr).await;
    (client, outbound_tx)
}

/// As [`establish_inbound`], also returning the session its `PeerUp` named
/// as superseded.
async fn establish_inbound_superseding(
    mgr: &mut PeerManager,
    rib_rx: &mut mpsc::Receiver<rustbgpd_rib::RibUpdate>,
    peer_addr: IpAddr,
) -> (
    TcpStream,
    mpsc::Sender<rustbgpd_rib::OutboundRouteUpdate>,
    Option<u64>,
) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client = client.await.unwrap();
    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;
    let mut buf = BytesMut::with_capacity(4096);
    if mgr.peers[&key(peer_addr)].pending_inbound.is_some() {
        let notification = candidate_open_exchange(mgr, &mut client, &mut buf).await;
        mgr.handle_session_notification(notification).await;
    } else {
        let msg = tokio::time::timeout(
            Duration::from_secs(2),
            read_bgp_message(&mut client, &mut buf),
        )
        .await
        .expect("the replacement session must send OPEN");
        assert!(matches!(msg, Message::Open(_)));
        let mut bytes =
            encode_message(&Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)))).unwrap();
        bytes.extend(encode_message(&Message::Keepalive).unwrap());
        client.write_all(&bytes).await.unwrap();
    }
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    let (outbound_tx, supersedes) = loop {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the new session must establish")
            .expect("RIB channel open");
        if let rustbgpd_rib::RibUpdate::PeerUp {
            session_id: id,
            supersedes,
            outbound_tx,
            sole_neighbor,
            ..
        } = update
            && id == session_id
        {
            assert!(sole_neighbor, "the new connection decides again");
            break (outbound_tx, supersedes.map(std::num::NonZeroU64::get));
        }
    };
    assert_eq!(
        mgr.peers[&key(peer_addr)]
            .handle()
            .query_state()
            .await
            .unwrap()
            .fsm_state,
        SessionState::Established
    );
    (client, outbound_tx, supersedes)
}

/// eBGP UPDATE from AS 65002 announcing `prefix`, plus `extra` attributes.
pub(super) fn peer_update(prefix: [u8; 4], extra: Option<rustbgpd_wire::PathAttribute>) -> Message {
    use rustbgpd_wire::{
        AsPath, AsPathSegment, Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode, Origin, PathAttribute,
        UpdateMessage,
    };
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    attrs.extend(extra);
    Message::Update(UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::from(prefix), 24),
        }],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// Import chain that denies 198.51.100.0/24 and permits everything else.
pub(super) fn deny_one_prefix_chain() -> PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyStatement, RouteModifications};
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, 100, 0),
                24,
            ))),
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
    }])
}

/// Drive every traffic counter on an Established session: one permitted and
/// one denied announcement (under [`deny_one_prefix_chain`]), one
/// announcement blocked by a malformed OTC attribute (RFC 9234
/// `malformed_length`, no Role needed), and one End-of-RIB sent. Returns the
/// session's [`traffic_counters`] once all of them have landed.
async fn drive_session_traffic(
    (stream, outbound): &mut (TcpStream, mpsc::Sender<rustbgpd_rib::OutboundRouteUpdate>),
    handle: &PeerHandle,
) -> (u64, u64, u64, u64, u64) {
    let malformed_otc = rustbgpd_wire::PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
        flags: rustbgpd_wire::constants::attr_flags::OPTIONAL
            | rustbgpd_wire::constants::attr_flags::TRANSITIVE,
        type_code: rustbgpd_wire::constants::attr_type::ONLY_TO_CUSTOMER,
        data: bytes::Bytes::from_static(&[0, 0, 0]),
    });
    for update in [
        peer_update([203, 0, 113, 0], None),
        peer_update([198, 51, 100, 0], None),
        peer_update([192, 0, 2, 0], Some(malformed_otc)),
    ] {
        send_bgp_message(stream, &update).await;
    }
    outbound
        .send(rustbgpd_rib::OutboundRouteUpdate {
            end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let counters = traffic_counters(&handle.query_state().await.unwrap());
            if counters == (3, 1, 1, 1, 1) {
                return counters;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("three UPDATEs in, one out, one OTC block, one permit, one deny")
}

/// The five neighbor counters [`drive_session_traffic`] drives:
/// `(updates_received, updates_sent, otc_routes_blocked,
/// import_policy_routes_permitted, import_policy_routes_denied)`.
fn traffic_counters(state: &PeerSessionState) -> (u64, u64, u64, u64, u64) {
    (
        state.updates_received,
        state.updates_sent,
        state.otc_routes_blocked,
        state.import_policy_routes_permitted,
        state.import_policy_routes_denied,
    )
}

/// Sum of one counter family's series for a `peer` label.
fn prometheus_peer_total(metrics: &BgpMetrics, family: &str, peer: &str) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .filter(|metric_family| metric_family.name() == family)
        .flat_map(prometheus::proto::MetricFamily::get_metric)
        .filter(|metric| {
            metric
                .get_label()
                .iter()
                .any(|pair| pair.name() == "peer" && pair.value() == peer)
        })
        .map(|metric| metric.get_counter().get_value())
        .sum()
}

/// A peer Hard Reset (Cease 6/9) followed by a reconnect replaces the
/// session actor. Every `NeighborState` counter the session keeps lives in
/// the neighbor's counter block, shared by both sessions: after the new
/// session establishes the API still reads the first session's flaps,
/// NOTIFICATIONs, UPDATEs, OTC blocks and import-policy results, and
/// Prometheus agrees.
#[tokio::test]
async fn neighbor_counters_survive_a_hard_reset_and_replacement_session() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(256);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    mgr.peers.get_mut(&key(peer_addr)).unwrap().import_policy = Some(deny_one_prefix_chain());

    let mut first = establish_inbound(&mut mgr, &mut rib_rx, peer_addr).await;
    let first_session = mgr.peers[&key(peer_addr)].session_id();

    let before = drive_session_traffic(&mut first, mgr.peers[&key(peer_addr)].handle()).await;
    send_bgp_message(
        &mut first.0,
        &Message::Notification(rustbgpd_wire::NotificationMessage::new(
            rustbgpd_wire::notification::NotificationCode::Cease,
            rustbgpd_wire::notification::cease_subcode::HARD_RESET,
            bytes::Bytes::new(),
        )),
    )
    .await;
    handle_until_primary_idle(&mut mgr).await;

    let _second = establish_inbound(&mut mgr, &mut rib_rx, peer_addr).await;
    assert_ne!(
        mgr.peers[&key(peer_addr)].session_id(),
        first_session,
        "the reconnect must run on a replacement session actor"
    );

    let peers = mgr.list_peers().await;
    let row = peers
        .iter()
        .find(|row| row.address == peer_addr)
        .expect("neighbor row");
    let block = mgr.peers[&key(peer_addr)]
        .transport_config
        .neighbor_counters
        .clone();
    assert_eq!(block.flaps(), 1, "the reset counts once");
    assert_eq!(block.notifications_received(), 1);
    assert_eq!(
        (
            row.updates_received,
            row.updates_sent,
            row.otc_routes_blocked,
            row.import_policy_routes_permitted,
            row.import_policy_routes_denied,
        ),
        before,
        "the replacement session reports the first session's traffic counters"
    );
    assert_eq!(
        (
            row.flap_count,
            row.notifications_received,
            row.notifications_sent
        ),
        (
            block.flaps(),
            block.notifications_received(),
            block.notifications_sent()
        )
    );
    let label = rustbgpd_telemetry::peer_label(peer_addr);
    for (family, api) in [
        ("bgp_session_flaps_total", row.flap_count),
        (
            "bgp_notifications_received_total",
            row.notifications_received,
        ),
        ("bgp_notifications_sent_total", row.notifications_sent),
        ("bgp_otc_routes_blocked_total", row.otc_routes_blocked),
    ] {
        let prometheus = prometheus_peer_total(&mgr.metrics, family, &label);
        assert!(
            (prometheus - f64::from(u32::try_from(api).unwrap())).abs() < f64::EPSILON,
            "{family} {prometheus} agrees with the API value {api}"
        );
    }
}

/// The reported replacement sequence through the real peer manager. The RIB
/// mailbox is full when the Established session's TCP fails, so its
/// `PeerDown` is held; the peer reconnects and the Idle arm replaces the old
/// session, whose bounded shutdown runs out behind the mailbox and aborts
/// the task. Once the RIB drains it still receives that `PeerDown`.
/// Mutation-red: with the aborted task's held messages dropped, the mailbox
/// drains without it.
#[tokio::test]
async fn replaced_session_behind_a_full_rib_mailbox_still_sends_its_peer_down() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let first = establish_inbound(&mut mgr, &mut rib_rx, peer_addr).await;
    let first_session = mgr.peers[&key(peer_addr)].session_id();

    // The RIB stops draining, then the session's TCP fails.
    while rib_rx.try_recv().is_ok() {}
    while rib_tx
        .try_send(rustbgpd_rib::RibUpdate::ReleasePeer {
            peer: rustbgpd_rib::PeerId::UNASSIGNED,
        })
        .is_ok()
    {}
    drop(first);
    handle_until_primary_idle(&mut mgr).await;

    // The peer reconnects: the Idle arm replaces the old session and its
    // shutdown runs out the lifecycle bound behind the full mailbox.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let _client = client.await.unwrap();
    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;
    assert_ne!(
        mgr.peers[&key(peer_addr)].session_id(),
        first_session,
        "the reconnect must replace the old session"
    );

    // The RIB drains. The replacement keeps the channel open, so the wait
    // is bounded rather than ended by a closed channel.
    let delivered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            // The aborted session's hand-off delivers its end marked late.
            match rib_rx.recv().await {
                Some(rustbgpd_rib::RibUpdate::LateSessionEnd(end))
                    if matches!(
                        *end,
                        rustbgpd_rib::RibUpdate::PeerDown { session_id, .. }
                            if session_id == first_session
                    ) =>
                {
                    return true;
                }
                Some(_) => {}
                None => return false,
            }
        }
    })
    .await;
    assert_eq!(
        delivered,
        Ok(true),
        "the replaced session's PeerDown must reach the RIB once it drains"
    );
}

/// A reconfigure (`reconcile` false) or a SIGHUP reconcile (`reconcile`
/// true) re-adds the neighbor under the same RIB peer. The RIB mailbox is
/// full and the Established session holds an UPDATE behind it, so the
/// delete's bounded shutdown runs out and aborts the task; its hand-off
/// delivers the UPDATE and then the `PeerDown` from a task of its own, one
/// reservation per message. The re-added session replaces it: it names the
/// old session, and its `PeerUp` waits until that hand-off has delivered
/// the old session's end, so it cannot overtake it.
async fn re_add_follows_an_aborted_session_end(reconcile: bool) {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let (mut first, _first_tx) = establish_inbound(&mut mgr, &mut rib_rx, peer_addr).await;
    let old = mgr.peers[&key(peer_addr)].session_id();

    // The RIB stops draining; the session holds an UPDATE behind it.
    while rib_rx.try_recv().is_ok() {}
    while rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: rustbgpd_rib::PeerId::UNASSIGNED,
        })
        .is_ok()
    {}
    send_bgp_message(&mut first, &peer_update([203, 0, 113, 0], None)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while mgr.peers[&key(peer_addr)]
            .handle()
            .query_state()
            .await
            .unwrap()
            .prefix_count
            == 0
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session imports the UPDATE it cannot hand to the RIB");

    let mut changed = make_config(peer_addr, 65002);
    changed.hold_time = Some(45);
    if reconcile {
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            mgr.reconcile_peers(Vec::new(), Vec::new(), vec![changed]),
        )
        .await
        .expect("the delete is bounded by the lifecycle timeout");
        assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    } else {
        tokio::time::timeout(Duration::from_secs(10), mgr.reconfigure_peer(changed))
            .await
            .expect("the delete is bounded by the lifecycle timeout")
            .unwrap();
    }
    let new = mgr.peers[&key(peer_addr)].session_id();
    assert_ne!(new, old);
    let handle = mgr.peers[&key(peer_addr)].handle();
    assert_eq!(handle.rib_registration_owner(new), Some(old));
    let registration = handle.rib_registration_state();
    let mut delivered = Box::pin(registration.delivered());
    assert!(
        futures::poll!(delivered.as_mut()).is_pending(),
        "the re-added session's PeerUp waits for the aborted session's hand-off"
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(RibUpdate::LateSessionEnd(end)) = rib_rx.recv().await
                && matches!(*end, RibUpdate::PeerDown { session_id, .. } if session_id == old)
            {
                break;
            }
        }
    })
    .await
    .expect("the aborted session's PeerDown reaches the RIB once it drains");
    tokio::time::timeout(Duration::from_secs(5), delivered)
        .await
        .expect("the hand-off ends once its PeerDown is delivered");
}

/// Mutation-red: without inheriting the detached session's registration,
/// the re-added session names nothing and has no hand-off to wait for.
#[tokio::test]
async fn reconfigure_re_add_follows_an_aborted_session_end() {
    Box::pin(re_add_follows_an_aborted_session_end(false)).await;
}

/// The SIGHUP reconcile detaches and re-adds a changed neighbor itself,
/// not through the runtime reconfigure, so the registration must carry
/// through the shared detach and add.
/// Mutation-red: with the registration recorded only for the runtime
/// reconfigure, the reconciled session names nothing.
#[tokio::test]
async fn reconcile_re_add_follows_an_aborted_session_end() {
    Box::pin(re_add_follows_an_aborted_session_end(true)).await;
}

/// A reconfigure whose add fails restores the previous neighbor under the
/// same RIB peer. The restored session replaces the registered one the
/// reconfigure detached, so it names it.
/// Mutation-red: without the inherited registration the restored session
/// names nothing, and the RIB keeps the detached session live.
#[tokio::test]
async fn reconfigure_restore_after_a_failed_add_names_the_detached_session() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let addr = IpAddr::V6(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let interface = "rustbgpd-test-missing0";
    let peer = PeerKey::new(addr, Some(interface.to_string()), None);
    let mut original = make_config(addr, 65002);
    original.interface = Some(interface.to_string());
    original.scope_id = Some(42);
    mgr.add_peer(original).await.unwrap();
    mgr.disable_peer(peer.clone(), None).await.unwrap();
    let old = mgr.peers[&peer].session_id();
    let _outbound = super::policy_apply::register_rib_session_as(
        &rib_tx,
        addr,
        old,
        None,
        &mgr.peers[&peer].handle().rib_registration_state(),
        vec![(Afi::Ipv4, Safi::Unicast)],
    )
    .await;

    // Without a scope the interface must resolve, and it does not.
    let mut replacement = make_config(addr, 65002);
    replacement.interface = Some(interface.to_string());
    let Err(error) = mgr.reconfigure_peer(replacement).await else {
        panic!("the replacement's interface cannot resolve");
    };
    assert!(
        error.to_string().contains("previous peer restored"),
        "{error}"
    );
    let restored = mgr.peers[&peer].session_id();
    assert_ne!(restored, old);
    assert_eq!(
        mgr.peers[&peer].handle().rib_registration_owner(restored),
        Some(old)
    );
}

/// A candidate promoted over an unregistered primary with no earlier owner
/// names no predecessor. Its TCP then fails and the Idle arm replaces it:
/// that replacement names the session whose `PeerUp` was admitted.
/// Mutation-red: without inheriting the old actor's final registration,
/// the replacement's `PeerUp` names nothing.
#[tokio::test]
async fn inbound_replacement_names_the_session_it_supersedes() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(4096);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let (first, _first_tx, promoted_names) =
        establish_inbound_superseding(&mut mgr, &mut rib_rx, peer_addr).await;
    let first_session = mgr.peers[&key(peer_addr)].session_id();
    assert_eq!(
        promoted_names, None,
        "the unregistered primary had no predecessor for this candidate to inherit"
    );

    drop(first);
    handle_until_primary_idle(&mut mgr).await;
    let (_second, _second_tx, replacement_names) =
        establish_inbound_superseding(&mut mgr, &mut rib_rx, peer_addr).await;
    assert_ne!(mgr.peers[&key(peer_addr)].session_id(), first_session);
    assert_eq!(replacement_names, Some(first_session));
    assert_eq!(
        mgr.peers[&key(peer_addr)]
            .transport_config
            .supersedes_session,
        None,
        "the managed configuration stays unmarked"
    );
}

/// A replacement that never registered with the RIB does not hide the
/// session before it. Session 1 establishes and its TCP fails; replacement
/// 2 reaches `OpenConfirm` and its connection closes; replacement 3
/// establishes. The RIB never saw session 2, so 3 must name session 1, the
/// last session that can still own the registration.
/// Mutation-red: naming the immediate predecessor makes 3 name session 2,
/// and the RIB keeps session 1 live for a failover.
#[tokio::test]
async fn replacement_names_the_last_session_the_rib_registered() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(4096);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let (first, _first_tx) = establish_inbound(&mut mgr, &mut rib_rx, peer_addr).await;
    let registered = mgr.peers[&key(peer_addr)].session_id();
    drop(first);
    handle_until_primary_idle(&mut mgr).await;

    // Replacement 2 reaches OpenConfirm, then its connection closes: it
    // goes idle without ever being Established.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client = client.await.unwrap();
    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;
    let unregistered = mgr.peers[&key(peer_addr)].session_id();
    assert_ne!(unregistered, registered);
    let mut buf = BytesMut::with_capacity(4096);
    assert!(matches!(
        read_bgp_message(&mut client, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(
        &mut client,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    drop(client);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Ok(notification) = mgr.session_notify_rx.try_recv() {
                mgr.handle_session_notification(notification).await;
            }
            let state = mgr.peers[&key(peer_addr)].handle().query_state().await;
            if state.unwrap().fsm_state == SessionState::Idle {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the unregistered replacement goes idle");
    assert_eq!(mgr.peers[&key(peer_addr)].session_id(), unregistered);

    let (_third, _third_tx, named) =
        establish_inbound_superseding(&mut mgr, &mut rib_rx, peer_addr).await;
    assert_ne!(mgr.peers[&key(peer_addr)].session_id(), unregistered);
    assert_eq!(named, Some(registered));
}

/// A crash replacement inherits the aborted primary's pending RIB hand-off
/// tail: with the mailbox full its `PeerUp` must wait behind the held end.
#[tokio::test]
async fn respawn_inherits_the_aborted_primary_rib_tail() {
    use futures::FutureExt as _;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    // Keep the RIB mailbox full so the aborted session's hand-off publishes a
    // tail instead of delivering its end.
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let manager_rib_tx = rib_tx.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        manager_rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let (_first, _first_tx) = establish_inbound(&mut mgr, &mut rib_rx, peer_addr).await;
    let aborted = mgr.peers[&key(peer_addr)].session_id();
    // No RIB actor drains this: take the only slot.
    rib_tx
        .try_send(rustbgpd_rib::RibUpdate::PeerDown {
            peer: rustbgpd_rib::PeerId::from_addr(peer_addr),
            session_id: 0,
        })
        .unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    mgr.peers
        .get_mut(&key(peer_addr))
        .unwrap()
        .transport_config
        .remote_addr = listener.local_addr().unwrap();
    mgr.replace_unstoppable_primary(&key(peer_addr), false)
        .await;
    let replacement = mgr.peers[&key(peer_addr)].handle().rib_registration_state();
    assert!(
        replacement.delivered().now_or_never().is_none(),
        "the replacement must wait behind the aborted session's held end"
    );
    assert_eq!(
        mgr.peers[&key(peer_addr)]
            .handle()
            .rib_registration_owner(mgr.peers[&key(peer_addr)].session_id()),
        Some(aborted)
    );

    // A second crash while the first replacement still waits inherits the
    // same tail, and a gone RIB releases it instead of hanging forever.
    mgr.replace_unstoppable_primary(&key(peer_addr), false)
        .await;
    let second = mgr.peers[&key(peer_addr)].handle().rib_registration_state();
    assert!(
        second.delivered().now_or_never().is_none(),
        "the second replacement still waits behind the tail"
    );
    drop(rib_rx);
    tokio::time::timeout(Duration::from_secs(1), second.delivered())
        .await
        .expect("a gone RIB releases the tail");
    drop(listener);
}

/// The respawn after an unstoppable primary is aborted is a replacement
/// too: once the fresh session is started and establishes, its `PeerUp`
/// names the aborted primary. The respawn is an active session, so the
/// neighbor's remote address points at a listener the test owns.
/// Mutation-red: without the id set on the respawn's configuration its
/// `PeerUp` names nothing.
#[tokio::test]
async fn respawn_after_an_aborted_primary_names_the_session_it_supersedes() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(4096);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(
            peer_addr,
            SessionState::Active,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let (_first, _first_tx) = establish_inbound(&mut mgr, &mut rib_rx, peer_addr).await;
    let aborted = mgr.peers[&key(peer_addr)].session_id();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    mgr.peers
        .get_mut(&key(peer_addr))
        .unwrap()
        .transport_config
        .remote_addr = listener.local_addr().unwrap();
    mgr.replace_unstoppable_primary(&key(peer_addr), true).await;
    let respawned = mgr.peers[&key(peer_addr)].session_id();
    assert_ne!(respawned, aborted);
    assert_eq!(
        mgr.peers[&key(peer_addr)]
            .handle()
            .rib_registration_owner(respawned),
        Some(aborted),
        "the replacement inherits the aborted primary's RIB registration"
    );
    mgr.peers[&key(peer_addr)]
        .handle()
        .start_timeout(Duration::from_secs(5))
        .await
        .unwrap();

    let (mut peer_side, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("the respawned session connects")
        .unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    assert!(matches!(
        read_bgp_message(&mut peer_side, &mut buf).await,
        Message::Open(_)
    ));
    let mut bytes = encode_message(&Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)))).unwrap();
    bytes.extend(encode_message(&Message::Keepalive).unwrap());
    peer_side.write_all(&bytes).await.unwrap();
    let named = loop {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the respawned session must establish")
            .expect("RIB channel open");
        if let rustbgpd_rib::RibUpdate::PeerUp {
            session_id,
            supersedes,
            sole_neighbor,
            ..
        } = update
            && session_id == respawned
        {
            assert!(sole_neighbor, "the respawned session decides again");
            break supersedes.map(std::num::NonZeroU64::get);
        }
    };
    assert_eq!(named, Some(aborted));
}

fn permit_all_chain() -> PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction};
    PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Permit,
    }])
}

/// LAN-2512: accept a real inbound candidate while the primary has no
/// connection, so the candidate copies the managed policies at spawn. A policy
/// edit then lands while it is pending and reaches only the primary. The
/// primary has no connection, so the candidate's OPEN promotes it. Returns
/// the manager, the peer side of the promoted session, and the export chain
/// its `PeerUp` registered.
async fn promote_candidate_after_pending_edit(
    import_policy: Option<PolicyChain>,
    export_policy: Option<PolicyChain>,
) -> (
    PeerManager,
    TcpStream,
    mpsc::Receiver<RibUpdate>,
    Option<PolicyChain>,
) {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(256);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 255, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        acking_policy_handle(peer_addr, SessionState::Active),
        false,
    );
    {
        let managed = mgr.peers.get_mut(&key(peer_addr)).unwrap();
        managed.import_policy = Some(permit_all_chain());
        managed.export_policy = Some(deny_policy_chain());
    }

    let mut client = accept_real_candidate(&mut mgr, peer_addr).await;
    let mut buf = BytesMut::with_capacity(4096);
    let notification = candidate_open_exchange(&mut mgr, &mut client, &mut buf).await;

    mgr.apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
        address: peer_addr,
        interface: None,
        vrf: None,
        import_policy,
        export_policy,
    }])
    .await
    .expect("the edit applies to the connectionless primary");

    mgr.handle_session_notification(notification).await;
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    assert_ne!(session_id, 1, "the candidate was promoted");
    let registered = loop {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the promoted session must establish")
            .expect("RIB channel open");
        if let RibUpdate::PeerUp {
            session_id: id,
            export_policy,
            sole_neighbor,
            ..
        } = update
            && id == session_id
        {
            assert!(sole_neighbor, "the candidate decides at its own creation");
            break export_policy;
        }
    };
    (mgr, client, rib_rx, registered)
}

#[tokio::test]
async fn synchronized_collision_winner_owns_the_acknowledged_restore() {
    let mut mgr = test_peer_manager();
    let (rib, rx) = mpsc::channel(64);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, mpsc::channel(1).1, None, None, mgr.metrics.clone())
            .run(),
    );
    mgr.rib_tx = rib;
    let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        addr,
        65002,
        acking_policy_handle(addr, SessionState::Active),
        false,
    );
    let mut client = accept_real_candidate(&mut mgr, addr).await;
    let notification = candidate_open_exchange(&mut mgr, &mut client, &mut BytesMut::new()).await;
    mgr.settle_test_handoff(
        key(addr),
        permit_all_chain(),
        async |mgr| {
            mgr.handle_session_notification(notification).await;
        },
        true,
    )
    .await;
    rib_task.abort();
}

/// LAN-2512: an export edit that lands while an inbound candidate is pending
/// reaches the promoted session before its `PeerUp`, so the RIB's first dump
/// to it uses the NEW chain instead of the one copied at spawn.
#[tokio::test]
async fn promoted_candidate_registers_export_edit_made_while_pending() {
    let (_mgr, _client, _rib_rx, registered) =
        promote_candidate_after_pending_edit(Some(permit_all_chain()), Some(permit_all_chain()))
            .await;
    assert_eq!(
        format!("{registered:?}"),
        format!("{:?}", Some(permit_all_chain())),
        "the promoted session registers the edited export chain"
    );
}

/// LAN-2512: the same for an import edit. The promoted session filters the
/// peer's first UPDATEs with the NEW chain, which denies 198.51.100.0/24.
#[tokio::test]
async fn promoted_candidate_imports_with_edit_made_while_pending() {
    let (_mgr, mut client, mut rib_rx, _registered) = promote_candidate_after_pending_edit(
        Some(deny_one_prefix_chain()),
        Some(deny_policy_chain()),
    )
    .await;
    send_bgp_message(&mut client, &peer_update([198, 51, 100, 0], None)).await;
    send_bgp_message(&mut client, &peer_update([203, 0, 113, 0], None)).await;
    let denied = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(198, 51, 100, 0),
        24,
    ));
    let marker = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(203, 0, 113, 0),
        24,
    ));
    loop {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the promoted session must import the marker")
            .expect("RIB channel open");
        if let RibUpdate::RoutesReceived { announced, .. } = update.unmetered() {
            assert!(
                announced.iter().all(|route| route.prefix != denied),
                "the edited import chain denies 198.51.100.0/24"
            );
            if announced.iter().any(|route| route.prefix == marker) {
                break;
            }
        }
    }
}

/// LAN-2512: the candidate's hold timer expires between two of the promotion
/// sync commands (modelled here when the export sync arrives). A real session
/// still acknowledges policy commands in Idle, so only the claim, taken after
/// the sync, can tell that the candidate died. The primary must keep
/// ownership and the dead candidate must be cleaned up.
#[tokio::test]
async fn candidate_lost_during_promotion_sync_keeps_primary() {
    use rustbgpd_transport::PeerCommand;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Active, None, primary.clone()),
        false,
    );
    let (candidate_tx, mut candidate_rx) = mpsc::channel::<PeerCommand>(8);
    let activated = Arc::new(AtomicU32::new(0));
    let cleaned_up = Arc::new(AtomicU32::new(0));
    let (candidate_activated, candidate_cleaned_up) = (activated.clone(), cleaned_up.clone());
    let candidate_task = tokio::spawn(async move {
        let mut lost = false;
        while let Some(command) = candidate_rx.recv().await {
            match command {
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    // The hold timer fired after the import sync: the session
                    // is Idle now, yet it still accepts the command.
                    lost = true;
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::ClaimCollisionPromotion { reply } => {
                    let _ = reply.send(!lost);
                }
                PeerCommand::ActivateMaxPrefixMetrics { reply, .. } => {
                    candidate_activated.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(());
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    candidate_cleaned_up.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        PeerHandle::from_parts(candidate_tx, candidate_task),
        2,
    );

    assert!(
        !mgr.promote_pending_inbound(&key(peer_addr), 0).await,
        "a candidate lost during the sync is not promoted"
    );
    assert_eq!(primary.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 0);
    assert_eq!(activated.load(Ordering::SeqCst), 0);
    assert_eq!(
        cleaned_up.load(Ordering::SeqCst),
        1,
        "the dead candidate is retired"
    );
    let managed = &mgr.peers[&key(peer_addr)];
    assert!(managed.pending_inbound.is_none());
    assert_eq!(managed.session_id(), 1, "the primary keeps ownership");
}

fn replacement_residual_manager(
    primary_state: SessionState,
) -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    mpsc::Receiver<RibUpdate>,
) {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        mpsc::channel(16).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer,
        65002,
        fake_peer_handle(
            peer,
            primary_state,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    (mgr, rib_tx, rib_rx)
}

async fn session_diagnostics(handle: &PeerHandle) -> (bool, usize, bool, usize) {
    use rustbgpd_wire::{Ipv4Prefix, Prefix};

    let deadline = Duration::from_secs(2);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    let SessionQueryOutcome::Reply(Ok(explain)) = handle
        .explain_import_policy_timeout(Afi::Ipv4, Safi::Unicast, prefix, None, deadline)
        .await
    else {
        panic!("session did not answer import explain");
    };
    assert!(explain.established);
    let SessionQueryOutcome::Reply(rejected) = handle.list_rejected_routes_timeout(deadline).await
    else {
        panic!("session did not answer rejected routes");
    };
    (
        explain.cache_enabled,
        explain.cache_size,
        rejected.enabled,
        rejected.capacity,
    )
}

#[tokio::test]
async fn diagnostic_reload_applies_only_on_reset_and_tcp_reconnect() {
    let (mut mgr, _rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Idle);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    mgr.current_config
        .neighbors
        .push(config_neighbor(peer.address, 65002));
    let listener = TcpListener::bind((peer.address, 0)).await.unwrap();
    let transport = &mut mgr.peers.get_mut(&peer).unwrap().transport_config;
    transport.remote_addr = listener.local_addr().unwrap();
    transport.peer.connect_retry_secs = 1;
    let (mut socket, _outbound) = establish_inbound(&mut mgr, &mut rib_rx, peer.address).await;
    let id = mgr.peers[&peer].session_id();
    let mut prior = session_diagnostics(mgr.peers[&peer].handle()).await;

    for (reset, next) in [
        (true, (true, 37, false, 41)),
        (false, (false, 53, true, 61)),
    ] {
        let (enabled, cache_size, reject_retention_enabled, reject_retention_capacity) = next;
        if reset {
            let (reply, ack) = oneshot::channel();
            let _ = Box::pin(mgr.dispatch_command(PeerManagerCommand::SyncExplainConfig {
                enabled,
                cache_size,
                reject_retention_enabled,
                reject_retention_capacity,
                reply,
            }))
            .await;
            ack.await.unwrap();
        } else {
            let mut config = mgr.current_config.clone();
            config.policy.explain.enabled = enabled;
            config.policy.explain.cache_size = cache_size;
            config.policy.reject_retention.enabled = reject_retention_enabled;
            config.policy.reject_retention.capacity = reject_retention_capacity;
            let outcome = Box::pin(mgr.apply_reload_generation(
                config,
                Vec::new(),
                crate::config::PreparedDatasetGeneration::default(),
            ))
            .await;
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
        }
        assert_eq!(session_diagnostics(mgr.peers[&peer].handle()).await, prior);
        if reset {
            mgr.reset_peer(peer.clone(), None).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut buf = BytesMut::new();
                while !matches!(
                    read_bgp_message(&mut socket, &mut buf).await,
                    Message::Notification(_)
                ) {}
            })
            .await
            .expect("administrative reset reached the wire");
        }
        drop(socket);
        (socket, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("same task redials")
            .unwrap();
        super::events::establish_real_session(&mgr, &mut socket).await;
        assert_eq!(mgr.peers[&peer].session_id(), id);
        assert_eq!(session_diagnostics(mgr.peers[&peer].handle()).await, next);
        prior = next;
    }
}

async fn accept_residual_connection(mgr: &mut PeerManager) -> TcpStream {
    let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    mgr.handle_inbound(server, sock(IpAddr::V4(Ipv4Addr::LOCALHOST)), None, None)
        .await;
    assert!(matches!(
        read_bgp_message(&mut client, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
    client
}

async fn residual_notification(
    mgr: &mut PeerManager,
    session: u64,
    idle: bool,
) -> SessionNotification {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notification = mgr.session_notify_rx.recv().await.unwrap();
            let matches = match &notification {
                SessionNotification::OpenReceived { session_id, .. } => {
                    !idle && *session_id == session
                }
                SessionNotification::BackToIdle { session_id, .. } => {
                    idle && *session_id == session
                }
                _ => false,
            };
            if matches {
                return notification;
            }
        }
    })
    .await
    .expect("the session reaches the requested handshake boundary")
}

async fn residual_peer_up(rib_rx: &mut mpsc::Receiver<RibUpdate>, expected: u64) -> Option<u64> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let RibUpdate::PeerUp {
                session_id,
                supersedes,
                ..
            } = rib_rx.recv().await.unwrap()
                && session_id == expected
            {
                return supersedes.map(std::num::NonZeroU64::get);
            }
        }
    })
    .await
    .expect("the selected session registers")
}

/// The primary establishes after the candidate is accepted, then its TCP
/// fails behind a full RIB mailbox. The candidate is the neighbor's only live
/// connection, so it is promoted. Its registration waits until the RIB has the
/// primary's end, and names the primary.
/// Mutation-red: when the primary refuses to end while its `PeerDown` waits
/// for the RIB, the manager keeps it and closes the candidate.
#[tokio::test]
async fn full_rib_promotes_the_candidate_over_an_idle_primary() {
    let (mut mgr, rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Idle);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut primary = accept_residual_connection(&mut mgr).await;
    let primary_id = mgr.peers[&peer].session_id();
    let mut candidate = accept_residual_connection(&mut mgr).await;
    let candidate_id = mgr.peers[&peer]
        .pending_inbound
        .as_ref()
        .unwrap()
        .session_id;
    send_bgp_message(
        &mut primary,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    assert!(matches!(
        read_bgp_message(&mut primary, &mut BytesMut::new()).await,
        Message::Keepalive
    ));
    let _primary_open = residual_notification(&mut mgr, primary_id, false).await;
    send_bgp_message(
        &mut candidate,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    send_bgp_message(&mut candidate, &Message::Keepalive).await;
    let candidate_open = residual_notification(&mut mgr, candidate_id, false).await;
    send_bgp_message(&mut primary, &Message::Keepalive).await;
    assert_eq!(residual_peer_up(&mut rib_rx, primary_id).await, None);
    assert_eq!(
        mgr.peers[&peer].handle().rib_registration_owner(primary_id),
        Some(primary_id)
    );
    while rib_rx.try_recv().is_ok() {}
    while rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: rustbgpd_rib::PeerId::UNASSIGNED,
        })
        .is_ok()
    {}
    drop(primary);
    let idle = residual_notification(&mut mgr, primary_id, true).await;
    mgr.handle_session_notification(idle).await;
    assert_eq!(mgr.peers[&peer].session_id(), candidate_id);
    assert!(mgr.peers[&peer].pending_inbound.is_none());
    mgr.handle_session_notification(candidate_open).await;

    let mut primary_ended = false;
    let supersedes = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let update = match rib_rx.recv().await.unwrap() {
                RibUpdate::LateSessionEnd(end) => *end,
                update => update,
            };
            match update {
                RibUpdate::PeerDown { session_id, .. } if session_id == primary_id => {
                    primary_ended = true;
                }
                RibUpdate::PeerUp {
                    session_id,
                    supersedes,
                    ..
                } if session_id == candidate_id => {
                    return supersedes.map(std::num::NonZeroU64::get);
                }
                _ => {}
            }
        }
    })
    .await
    .expect("the promoted candidate registers once the RIB drains");
    assert!(primary_ended, "the RIB has the primary's end first");
    assert_eq!(supersedes, Some(primary_id));
}

/// Forward the manager's RIB traffic to a real RIB through the first update
/// `last` accepts, holding back the session end of `held_session`.
async fn relay_to_rib(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    rib: &mpsc::Sender<RibUpdate>,
    held_session: u64,
    held: &mut Vec<RibUpdate>,
    mut last: impl FnMut(&RibUpdate) -> bool,
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let update = rib_rx.recv().await.unwrap();
            let done = last(&update);
            if matches!(update, RibUpdate::PeerDown { session_id, .. } if session_id == held_session)
            {
                held.push(update);
            } else {
                rib.send(update).await.unwrap();
            }
            if done {
                return;
            }
        }
    })
    .await
    .expect("the session sends the awaited RIB update");
}

/// Accept `expected`'s `PeerUp`, recording the session it names.
fn peer_up(expected: u64, named: &mut Vec<Option<u64>>) -> impl FnMut(&RibUpdate) -> bool + '_ {
    move |update| match update {
        RibUpdate::PeerUp {
            session_id,
            supersedes,
            ..
        } if *session_id == expected => {
            named.push(supersedes.map(std::num::NonZeroU64::get));
            true
        }
        _ => false,
    }
}

/// The primary's `PeerUp` is admitted, then its TCP fails and the pending
/// candidate is promoted over it. The candidate's `PeerUp` names that primary,
/// so the RIB retires the primary's record there. The primary's own
/// `PeerDown`, delivered after the candidate's `PeerUp` and first route, then
/// leaves the promoted session's route in place.
/// Mutation-red: without the promotion inheriting the joined primary's
/// registration, the candidate's `PeerUp` names nothing.
#[tokio::test]
async fn promoted_candidate_names_the_registered_primary_it_replaces() {
    let (mut mgr, _rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Idle);
    let (rib, real_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(real_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut primary = accept_residual_connection(&mut mgr).await;
    let primary_id = mgr.peers[&peer].session_id();
    let mut candidate = accept_residual_connection(&mut mgr).await;
    let candidate_id = mgr.peers[&peer]
        .pending_inbound
        .as_ref()
        .unwrap()
        .session_id;
    let open = Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)));
    send_bgp_message(&mut primary, &open).await;
    assert!(matches!(
        read_bgp_message(&mut primary, &mut BytesMut::new()).await,
        Message::Keepalive
    ));
    let _primary_open = residual_notification(&mut mgr, primary_id, false).await;
    send_bgp_message(&mut candidate, &open).await;
    send_bgp_message(&mut candidate, &Message::Keepalive).await;
    let _candidate_open = residual_notification(&mut mgr, candidate_id, false).await;

    let mut held = Vec::new();
    let mut named = Vec::new();
    send_bgp_message(&mut primary, &Message::Keepalive).await;
    relay_to_rib(
        &mut rib_rx,
        &rib,
        primary_id,
        &mut held,
        peer_up(primary_id, &mut named),
    )
    .await;
    assert_eq!(
        mgr.peers[&peer].handle().rib_registration_owner(primary_id),
        Some(primary_id),
        "the RIB channel admitted the primary's registration"
    );

    drop(primary);
    let idle = residual_notification(&mut mgr, primary_id, true).await;
    mgr.handle_session_notification(idle).await;
    assert_eq!(
        mgr.peers[&peer].session_id(),
        candidate_id,
        "the candidate is promoted over the idle primary"
    );
    relay_to_rib(
        &mut rib_rx,
        &rib,
        primary_id,
        &mut held,
        peer_up(candidate_id, &mut named),
    )
    .await;
    assert_eq!(
        named,
        [None, Some(primary_id)],
        "the promoted candidate names the registered primary it replaced"
    );

    send_bgp_message(&mut candidate, &peer_update([203, 0, 113, 0], None)).await;
    relay_to_rib(&mut rib_rx, &rib, primary_id, &mut held, |update| {
        matches!(update.unmetered(), RibUpdate::RoutesReceived { session_id, announced, .. }
            if *session_id == candidate_id && !announced.is_empty())
    })
    .await;
    let loc_rib_count = || async {
        let (reply, response) = oneshot::channel();
        rib.send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        response.await.unwrap()
    };
    assert_eq!(loc_rib_count().await, 1);
    assert_eq!(held.len(), 1, "the primary sent one PeerDown");
    for late in held {
        rib.send(late).await.unwrap();
    }
    assert_eq!(
        loc_rib_count().await,
        1,
        "the retired primary's late PeerDown keeps the promoted session's route"
    );
    rib_task.abort();
}

/// A queued peer KEEPALIVE cannot register an unpromoted candidate. The
/// explicit `QueryState` reply is after its OPEN and buffered KEEPALIVE; the
/// candidate is still held in `OpenConfirm`, so retiring it beside the primary
/// cannot leave a second registered collision record.
#[tokio::test]
async fn pending_collision_candidate_does_not_register_before_promotion() {
    let (mut mgr, _rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::OpenSent);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut candidate = accept_residual_connection(&mut mgr).await;
    let candidate_id = mgr.peers[&peer]
        .pending_inbound
        .as_ref()
        .unwrap()
        .session_id;
    send_bgp_message(
        &mut candidate,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    send_bgp_message(&mut candidate, &Message::Keepalive).await;
    let _open = residual_notification(&mut mgr, candidate_id, false).await;
    let pending = mgr.peers[&peer].pending_inbound.as_ref().unwrap();
    assert_eq!(
        pending.handle.query_state().await.unwrap().fsm_state,
        SessionState::OpenConfirm
    );
    assert_eq!(pending.handle.rib_registration_owner(candidate_id), None);
    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, RibUpdate::PeerUp { session_id, .. } if session_id == candidate_id)
        );
    }
    let pending = mgr
        .peers
        .get_mut(&peer)
        .unwrap()
        .pending_inbound
        .take()
        .unwrap();
    pending
        .handle
        .shutdown_timeout(Duration::from_secs(1))
        .await
        .unwrap()
        .unwrap();
    while let Ok(update) = rib_rx.try_recv() {
        assert!(
            !matches!(update, RibUpdate::PeerUp { session_id, .. } if session_id == candidate_id)
        );
    }
}

/// Neither the intermediate replacement nor the promoted candidate completes
/// its handshake. The next replacement must still name the original session
/// whose `PeerUp` was admitted, across both unregistered links.
#[tokio::test]
async fn unregistered_promoted_candidate_preserves_the_replacement_chain() {
    let (mut mgr, _rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Active);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (first, _tx) = establish_inbound(&mut mgr, &mut rib_rx, peer.address).await;
    let registered = mgr.peers[&peer].session_id();
    drop(first);
    let idle = residual_notification(&mut mgr, registered, true).await;
    mgr.handle_session_notification(idle).await;

    let primary = accept_residual_connection(&mut mgr).await;
    let unregistered_primary = mgr.peers[&peer].session_id();
    assert_eq!(
        mgr.peers[&peer]
            .handle()
            .rib_registration_owner(unregistered_primary),
        Some(registered)
    );
    let mut candidate = accept_residual_connection(&mut mgr).await;
    let promoted = mgr.peers[&peer]
        .pending_inbound
        .as_ref()
        .unwrap()
        .session_id;
    send_bgp_message(
        &mut candidate,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    let open = residual_notification(&mut mgr, promoted, false).await;
    mgr.handle_session_notification(open).await;
    assert_eq!(mgr.peers[&peer].session_id(), promoted);
    assert!(matches!(
        read_bgp_message(&mut candidate, &mut BytesMut::new()).await,
        Message::Keepalive
    ));
    drop(primary);
    drop(candidate);
    let idle = residual_notification(&mut mgr, promoted, true).await;
    mgr.handle_session_notification(idle).await;

    let (_last, _tx, names) =
        establish_inbound_superseding(&mut mgr, &mut rib_rx, peer.address).await;
    assert_eq!(names, Some(registered));
}

/// Control for the defensive disabled-respawn branch: with a terminal latch
/// already installed, the new actor names the session retirement joined.
/// The synthetic enabled-plus-latch setup does not reproduce a transport
/// generated terminal notice arriving during retirement.
#[tokio::test]
async fn disabled_dynamic_respawn_names_the_retired_session_when_enabled() {
    let (mut mgr, _rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Active);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (first, _tx) = establish_inbound(&mut mgr, &mut rib_rx, peer.address).await;
    let retired = mgr.peers[&peer].session_id();
    mgr.current_config = make_dynamic_manager_config();
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let accepted = mgr.dynamic_ranges[0].accepted_attribution();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let managed = mgr.peers.get_mut(&peer).unwrap();
    managed.is_dynamic = true;
    managed.accepted_dynamic_range = Some(accepted);
    managed.transport_config.remote_addr = listener.local_addr().unwrap();
    mgr.dynamic_peer_count = 1;
    assert!(mgr.install_max_prefix_latch(
        peer.clone(),
        retired,
        "test terminal latch".into(),
        None
    ));
    drop(first);
    let idle = residual_notification(&mut mgr, retired, true).await;
    mgr.handle_session_notification(idle).await;
    let replacement = mgr.peers[&peer].session_id();
    assert_ne!(replacement, retired);
    assert!(!mgr.peers[&peer].enabled);
    mgr.enable_peer(peer.clone()).await.unwrap();
    let (mut client, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        read_bgp_message(&mut client, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
    send_bgp_message(
        &mut client,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    send_bgp_message(&mut client, &Message::Keepalive).await;
    assert_eq!(
        residual_peer_up(&mut rib_rx, replacement).await,
        Some(retired)
    );
}

async fn reset_residual_primary(handle: &PeerHandle) {
    handle
        .commands_sender()
        .send_timeout(
            PeerCommand::AdministrativeReset { reason: None },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
}

/// The dynamic back-to-idle path reads the retired session's registration
/// after its task ends. A full RIB mailbox holds `PeerUp` through the dynamic
/// session's fall to Idle; a handshake pauses the manager before it ends that
/// task and lets the `PeerUp` enter the mailbox. The disabled respawn (kept
/// by the synthetic terminal latch) must name the session the RIB registered.
/// Mutation-red: with the registration read before the old task ends, the
/// respawn's `PeerUp` names nothing.
#[tokio::test]
async fn dynamic_idle_retirement_reads_registration_after_the_old_task_ends() {
    let (mut mgr, rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Idle);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut primary = accept_residual_connection(&mut mgr).await;
    let retired = mgr.peers[&peer].session_id();
    mgr.current_config = make_dynamic_manager_config();
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let accepted = mgr.dynamic_ranges[0].accepted_attribution();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let managed = mgr.peers.get_mut(&peer).unwrap();
    managed.is_dynamic = true;
    managed.accepted_dynamic_range = Some(accepted);
    managed.transport_config.remote_addr = listener.local_addr().unwrap();
    mgr.dynamic_peer_count = 1;
    let open = Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)));
    send_bgp_message(&mut primary, &open).await;
    assert!(matches!(
        read_bgp_message(&mut primary, &mut BytesMut::new()).await,
        Message::Keepalive
    ));
    let _opened = residual_notification(&mut mgr, retired, false).await;
    let mut lifecycle = std::mem::replace(&mut mgr.session_lifecycle_rx, mpsc::channel(1).1);
    while rib_rx.try_recv().is_ok() {}
    while rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: rustbgpd_rib::PeerId::UNASSIGNED,
        })
        .is_ok()
    {}
    send_bgp_message(&mut primary, &Message::Keepalive).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionLifecycleNotification::StateChanged {
                session_id,
                new: SessionState::Established,
                ..
            }) = lifecycle.recv().await
                && session_id == retired
            {
                break;
            }
        }
    })
    .await
    .expect("the full mailbox holds an Established session's registration");
    assert!(mgr.install_max_prefix_latch(
        peer.clone(),
        retired,
        "test terminal latch".into(),
        None
    ));
    reset_residual_primary(mgr.peers[&peer].handle()).await;
    let idle = residual_notification(&mut mgr, retired, true).await;
    drop(primary);
    assert_eq!(
        mgr.peers[&peer].handle().rib_registration_owner(retired),
        None
    );
    assert_eq!(rib_tx.capacity(), 0);

    let (entered, at_retirement) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    mgr.test_retirement_hold = Some((entered, resume));
    let retiring = tokio::spawn(async move {
        mgr.handle_session_notification(idle).await;
        mgr
    });
    at_retirement.await.unwrap();
    // The round now owns the session's shutdown, which waits on the full
    // mailbox. Its `PeerUp` is admitted only here, while the task is ending:
    // a registration read at any point before the join misses it.
    release.send(()).unwrap();
    super::session_wait_rounds::poll_round_tasks().await;
    assert!(
        !retiring.is_finished(),
        "the round is joining the session behind the full mailbox"
    );
    assert_eq!(residual_peer_up(&mut rib_rx, retired).await, None);
    let mut mgr = retiring.await.unwrap();
    let replacement = mgr.peers[&peer].session_id();
    assert_ne!(replacement, retired);
    assert!(!mgr.peers[&peer].enabled);
    mgr.enable_peer(peer.clone()).await.unwrap();
    let (mut client, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        read_bgp_message(&mut client, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut client, &open).await;
    send_bgp_message(&mut client, &Message::Keepalive).await;
    assert_eq!(
        residual_peer_up(&mut rib_rx, replacement).await,
        Some(retired),
        "the respawn must use the final registration publication"
    );
}

/// The full RIB mailbox holds `PeerUp` through the original session's fall to
/// Idle. A handshake pauses the manager with its new actor installed, then
/// lets that `PeerUp` enter the mailbox before the manager ends the old task.
/// This verifies finality through the enabled peer's ordinary inbound path.
#[tokio::test]
async fn inbound_replacement_reads_registration_after_the_old_task_ends() {
    let (mut mgr, rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Idle);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut primary = accept_residual_connection(&mut mgr).await;
    let retired = mgr.peers[&peer].session_id();
    send_bgp_message(
        &mut primary,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    assert!(matches!(
        read_bgp_message(&mut primary, &mut BytesMut::new()).await,
        Message::Keepalive
    ));
    let _opened = residual_notification(&mut mgr, retired, false).await;
    let mut lifecycle = std::mem::replace(&mut mgr.session_lifecycle_rx, mpsc::channel(1).1);
    while rib_rx.try_recv().is_ok() {}
    while rib_tx
        .try_send(RibUpdate::ReleasePeer {
            peer: rustbgpd_rib::PeerId::UNASSIGNED,
        })
        .is_ok()
    {}
    send_bgp_message(&mut primary, &Message::Keepalive).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionLifecycleNotification::StateChanged {
                session_id,
                new: SessionState::Established,
                ..
            }) = lifecycle.recv().await
                && session_id == retired
            {
                break;
            }
        }
    })
    .await
    .expect("the full mailbox holds an Established session's registration");
    // Administrative reset is serviced while Established and RIB-parked,
    // and leaves the manager enabled for a normal inbound replacement.
    reset_residual_primary(mgr.peers[&peer].handle()).await;
    let _idle = residual_notification(&mut mgr, retired, true).await;
    drop(primary);
    assert_eq!(
        mgr.peers[&peer].handle().rib_registration_owner(retired),
        None
    );
    assert_eq!(rib_tx.capacity(), 0);

    let (entered, at_retirement) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    mgr.test_retirement_hold = Some((entered, resume));
    let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    let replacing = tokio::spawn(async move {
        mgr.handle_inbound(server, sock(peer.address), None, None)
            .await;
        mgr
    });
    at_retirement.await.unwrap();
    assert_eq!(residual_peer_up(&mut rib_rx, retired).await, None);
    release.send(()).unwrap();
    let mgr = replacing.await.unwrap();
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let replacement = mgr.peers[&peer].session_id();
    assert_ne!(replacement, retired);
    assert!(matches!(
        read_bgp_message(&mut client, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
    send_bgp_message(
        &mut client,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    send_bgp_message(&mut client, &Message::Keepalive).await;
    assert_eq!(
        residual_peer_up(&mut rib_rx, replacement).await,
        Some(retired),
        "the replacement must use the final registration publication"
    );
}

/// Regression: when a primary is observed in Idle/Connect/Active on candidate
/// OPEN arrival, its outbound dial can still connect and enter `OpenSent` during
/// candidate sync and claim. Retiring it must send Cease/7 (Connection
/// Collision Resolution), never Cease/2 (Administrative Shutdown).
#[tokio::test]
async fn primary_connecting_during_promotion_sync_receives_collision_cease() {
    use rustbgpd_transport::PeerCommand;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut config = mgr.build_transport_config(&make_config(peer_addr, 65002));
    config.remote_addr = listener.local_addr().unwrap();
    let primary = PeerHandle::spawn(
        config,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    let primary_commands = primary.commands_sender();
    insert_test_managed_peer_with_asn(&mut mgr, peer_addr, 65002, primary, false);

    let (candidate_tx, mut candidate_rx) = mpsc::channel::<PeerCommand>(8);
    let (stream_tx, stream_rx) = tokio::sync::oneshot::channel();
    let candidate_task = tokio::spawn(async move {
        let mut stream_tx = Some(stream_tx);
        while let Some(command) = candidate_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    // The primary's outbound dial connects and enters OpenSent
                    // while the candidate syncs settings before promotion.
                    if let Some(stream_tx) = stream_tx.take() {
                        primary_commands.send(PeerCommand::Start).await.unwrap();
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let mut buf = BytesMut::new();
                        let open = read_bgp_message(&mut stream, &mut buf).await;
                        assert!(matches!(open, Message::Open(_)));
                        let _ = stream_tx.send((stream, buf));
                    }
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::ClaimCollisionPromotion { reply } => {
                    let _ = reply.send(true);
                }
                PeerCommand::ActivateMaxPrefixMetrics { reply, .. } => {
                    let _ = reply.send(());
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    attach_test_pending_inbound(
        &mut mgr,
        peer_addr,
        PeerHandle::from_parts(candidate_tx, candidate_task),
        2,
    );
    mgr.handle_session_notification(SessionNotification::OpenReceived {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr,
        remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
        peer_asn: 65002,
        graceful_restart: false,
    })
    .await;
    assert_eq!(mgr.peers[&key(peer_addr)].session_id(), 2, "promoted");

    let (mut stream, buf) = stream_rx.await.unwrap();
    let mut rest = buf.to_vec();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
        .await
        .expect("old primary connection must close");
    let notification = (rest.len() >= 21 && rest[18] == 3).then(|| (rest[19], rest[20]));
    assert_eq!(
        notification,
        Some((6, 7)),
        "collision loser must receive Cease/7 (Connection Collision Resolution), never Cease/2"
    );
}

/// Two connections that the neighbor opened, with what the manager calls them.
async fn two_accepted_connections(
    local: Ipv4Addr,
    first_has_open: bool,
) -> (
    PeerManager,
    mpsc::Receiver<RibUpdate>,
    (TcpStream, u64),
    (TcpStream, u64),
) {
    let (mut mgr, _rib_tx, rib_rx) = replacement_residual_manager(SessionState::Idle);
    mgr.router_id = local;
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut first = accept_residual_connection(&mut mgr).await;
    let first_id = mgr.peers[&peer].session_id();
    if first_has_open {
        send_bgp_message(
            &mut first,
            &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
        )
        .await;
        let open = residual_notification(&mut mgr, first_id, false).await;
        mgr.handle_session_notification(open).await;
    }
    let second = accept_residual_connection(&mut mgr).await;
    let managed = &mgr.peers[&peer];
    assert_eq!(
        managed.session_id(),
        first_id,
        "a connection without an OPEN replaces nothing"
    );
    let second_id = managed
        .pending_inbound
        .as_ref()
        .expect("the newer connection may still send its OPEN")
        .session_id;
    (mgr, rib_rx, (first, first_id), (second, second_id))
}

/// Our identifier above and below the neighbor's 10.0.0.2.
const BOTH_ID_ORDERS: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 0, 0, 9), Ipv4Addr::new(10, 0, 0, 1)];

/// A neighbor that vanished during its OPEN exchange connects again. Both
/// connections are its own, so the identifiers cannot choose between them.
#[tokio::test]
async fn newer_inbound_open_replaces_an_accepted_half_open_primary() {
    for local in BOTH_ID_ORDERS {
        for first_has_open in [false, true] {
            let (mut mgr, mut rib_rx, (mut first, _), (mut second, second_id)) =
                two_accepted_connections(local, first_has_open).await;
            send_bgp_message(
                &mut second,
                &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
            )
            .await;
            send_bgp_message(&mut second, &Message::Keepalive).await;
            let open = residual_notification(&mut mgr, second_id, false).await;
            mgr.handle_session_notification(open).await;

            let managed = &mgr.peers[&key(IpAddr::V4(Ipv4Addr::LOCALHOST))];
            assert_eq!(
                managed.session_id(),
                second_id,
                "local {local}, first has OPEN: {first_has_open}"
            );
            assert!(managed.pending_inbound.is_none());
            assert_eq!(residual_peer_up(&mut rib_rx, second_id).await, None);
            expect_cease(&mut first, &mut BytesMut::new(), 7, &[]).await;
        }
    }
}

#[tokio::test]
async fn invalid_open_on_a_newer_inbound_keeps_the_accepted_primary() {
    for local in BOTH_ID_ORDERS {
        for first_has_open in [false, true] {
            let (mut mgr, mut rib_rx, (mut first, first_id), (mut second, second_id)) =
                two_accepted_connections(local, first_has_open).await;
            let mut open = mock_open(Ipv4Addr::new(10, 0, 0, 2));
            open.my_as = 65009;
            open.capabilities = vec![Capability::FourOctetAs { asn: 65009 }];
            send_bgp_message(&mut second, &Message::Open(open)).await;
            let idle = residual_notification(&mut mgr, second_id, true).await;
            mgr.handle_session_notification(idle).await;

            let managed = &mgr.peers[&key(IpAddr::V4(Ipv4Addr::LOCALHOST))];
            assert_eq!(managed.session_id(), first_id);
            assert!(managed.pending_inbound.is_none());
            if !first_has_open {
                send_bgp_message(
                    &mut first,
                    &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
                )
                .await;
            }
            send_bgp_message(&mut first, &Message::Keepalive).await;
            assert_eq!(residual_peer_up(&mut rib_rx, first_id).await, None);
        }
    }
}

/// The OPEN of the older connection shows that it is alive: a newer one that
/// is still silent does not end it, and once it is Established it is protected.
#[tokio::test]
async fn accepted_primary_that_goes_on_outlives_a_newer_inbound() {
    for local in BOTH_ID_ORDERS {
        let (mut mgr, mut rib_rx, (mut first, first_id), (mut second, second_id)) =
            two_accepted_connections(local, false).await;
        let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let open = Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)));
        send_bgp_message(&mut first, &open).await;
        let notice = residual_notification(&mut mgr, first_id, false).await;
        mgr.handle_session_notification(notice).await;
        assert_eq!(mgr.peers[&peer].session_id(), first_id, "local {local}");
        send_bgp_message(&mut first, &Message::Keepalive).await;
        assert_eq!(residual_peer_up(&mut rib_rx, first_id).await, None);

        send_bgp_message(&mut second, &open).await;
        let notice = residual_notification(&mut mgr, second_id, false).await;
        mgr.handle_session_notification(notice).await;
        let managed = &mgr.peers[&peer];
        assert_eq!(managed.session_id(), first_id);
        assert!(managed.pending_inbound.is_none());
        expect_cease(&mut second, &mut BytesMut::new(), 7, &[]).await;
        assert_eq!(
            managed.handle().query_state().await.unwrap().fsm_state,
            SessionState::Established
        );
    }
}

/// A session that was accepted once, lost its connection and dialed the
/// neighbor: the primary is in `OpenSent` on a connection that we opened.
async fn dialed_primary(
    local: Ipv4Addr,
) -> (
    PeerManager,
    mpsc::Receiver<RibUpdate>,
    mpsc::Sender<rustbgpd_rib::OutboundRouteUpdate>,
    (TcpStream, u64),
) {
    let (mut mgr, _rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Idle);
    mgr.router_id = local;
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let transport = &mut mgr.peers.get_mut(&peer).unwrap().transport_config;
    transport.remote_addr = listener.local_addr().unwrap();
    transport.peer.connect_retry_secs = 1;
    let (accepted, outbound) = establish_inbound(&mut mgr, &mut rib_rx, peer.address).await;
    let primary_id = mgr.peers[&peer].session_id();
    drop(accepted);
    let (mut dialed, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("the session dials after the loss")
        .unwrap();
    assert!(matches!(
        read_bgp_message(&mut dialed, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
    let idle = residual_notification(&mut mgr, primary_id, true).await;
    mgr.handle_session_notification(idle).await;
    (mgr, rib_rx, outbound, (dialed, primary_id))
}

/// Let `secs` pass at once for every session timer.
async fn pass_time(secs: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(secs)).await;
    tokio::time::resume();
}

/// One connection from each side is a collision, and the neighbor answers on
/// both: the identifiers choose, in whichever order the two OPENs arrive.
#[tokio::test]
async fn redialed_primary_collides_by_identifier() {
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let neighbor_open = Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)));
    for (local, primary_stays) in BOTH_ID_ORDERS.into_iter().zip([true, false]) {
        for primary_first in [false, true] {
            let (mut mgr, mut rib_rx, _outbound, (mut dialed, primary_id)) =
                dialed_primary(local).await;
            let mut inbound = accept_residual_connection(&mut mgr).await;
            let candidate_id = mgr.peers[&peer]
                .pending_inbound
                .as_ref()
                .unwrap()
                .session_id;
            for primary in [primary_first, !primary_first] {
                let (stream, session) = if primary {
                    (&mut dialed, primary_id)
                } else {
                    (&mut inbound, candidate_id)
                };
                let managed = &mgr.peers[&peer];
                if managed.pending_inbound.is_none() && managed.session_id() != session {
                    continue; // The first OPEN decided against it.
                }
                send_bgp_message(stream, &neighbor_open).await;
                let open = residual_notification(&mut mgr, session, false).await;
                mgr.handle_session_notification(open).await;
            }

            let managed = &mgr.peers[&peer];
            assert!(managed.pending_inbound.is_none());
            let (winner, winner_id, loser) = if primary_stays {
                (&mut dialed, primary_id, &mut inbound)
            } else {
                (&mut inbound, candidate_id, &mut dialed)
            };
            assert_eq!(managed.session_id(), winner_id, "local {local}");
            expect_cease(loser, &mut BytesMut::new(), 7, &[]).await;
            send_bgp_message(winner, &Message::Keepalive).await;
            residual_peer_up(&mut rib_rx, winner_id).await;
        }
    }
}

/// The neighbor vanished before it answered on the connection that we opened,
/// and connects again. Once our OPEN there is 5 s old, the neighbor's own OPEN
/// replaces it. Before that the identifiers choose, so the neighbor may need
/// one more attempt.
#[tokio::test]
async fn inbound_open_replaces_a_dialed_primary_without_an_answer() {
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    for (local, passed, attempts) in [
        (BOTH_ID_ORDERS[0], 5, 1),
        (BOTH_ID_ORDERS[0], 0, 2),
        (BOTH_ID_ORDERS[1], 5, 1),
        (BOTH_ID_ORDERS[1], 0, 1),
    ] {
        let (mut mgr, mut rib_rx, _outbound, (mut dialed, primary_id)) =
            dialed_primary(local).await;
        pass_time(passed).await;
        for attempt in 1..=attempts {
            let case = format!("local {local}, {passed} s, attempt {attempt}");
            let mut inbound = accept_residual_connection(&mut mgr).await;
            let candidate_id = mgr.peers[&peer]
                .pending_inbound
                .as_ref()
                .unwrap()
                .session_id;
            assert_eq!(
                mgr.peers[&peer].session_id(),
                primary_id,
                "{case}: a connection without an OPEN replaces nothing"
            );
            let open = Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)));
            send_bgp_message(&mut inbound, &open).await;
            let open = residual_notification(&mut mgr, candidate_id, false).await;
            mgr.handle_session_notification(open).await;

            let managed = &mgr.peers[&peer];
            assert!(managed.pending_inbound.is_none(), "{case}");
            if attempt < attempts {
                assert_eq!(managed.session_id(), primary_id, "{case}");
                expect_cease(&mut inbound, &mut BytesMut::new(), 7, &[]).await;
                pass_time(5).await;
                continue;
            }
            assert_eq!(managed.session_id(), candidate_id, "{case}");
            send_bgp_message(&mut inbound, &Message::Keepalive).await;
            residual_peer_up(&mut rib_rx, candidate_id).await;
            expect_cease(&mut dialed, &mut BytesMut::new(), 7, &[]).await;
        }
    }
}

/// An invalid OPEN proves nothing: the connection that we opened stays, also
/// after 5 s without an answer, and can still establish.
#[tokio::test]
async fn invalid_inbound_open_keeps_a_dialed_primary_without_an_answer() {
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    for local in BOTH_ID_ORDERS {
        let (mut mgr, mut rib_rx, _outbound, (mut dialed, primary_id)) =
            dialed_primary(local).await;
        pass_time(5).await;
        let mut inbound = accept_residual_connection(&mut mgr).await;
        let candidate_id = mgr.peers[&peer]
            .pending_inbound
            .as_ref()
            .unwrap()
            .session_id;
        let mut open = mock_open(Ipv4Addr::new(10, 0, 0, 2));
        open.my_as = 65003;
        open.capabilities.pop();
        send_bgp_message(&mut inbound, &Message::Open(open)).await;
        let idle = residual_notification(&mut mgr, candidate_id, true).await;
        mgr.handle_session_notification(idle).await;

        let managed = &mgr.peers[&peer];
        assert_eq!(managed.session_id(), primary_id);
        assert!(managed.pending_inbound.is_none());
        send_bgp_message(
            &mut dialed,
            &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
        )
        .await;
        send_bgp_message(&mut dialed, &Message::Keepalive).await;
        residual_peer_up(&mut rib_rx, primary_id).await;
    }
}

/// While we dial, the neighbor's connection waits as a candidate. One that
/// never sent its OPEN gives way to the neighbor's next connection; one whose
/// OPEN arrived is about to be decided and stays.
#[tokio::test]
async fn silent_candidate_gives_way_to_a_newer_inbound() {
    for local in BOTH_ID_ORDERS {
        let (mut mgr, _rib_tx, mut rib_rx) = replacement_residual_manager(SessionState::Active);
        mgr.router_id = local;
        let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let pending_id = |mgr: &PeerManager| {
            mgr.peers[&peer]
                .pending_inbound
                .as_ref()
                .unwrap()
                .session_id
        };
        let mut silent = accept_residual_connection(&mut mgr).await;
        let silent_id = pending_id(&mgr);
        let mut second = accept_residual_connection(&mut mgr).await;
        let second_id = pending_id(&mgr);
        assert_ne!(silent_id, second_id);
        expect_cease(&mut silent, &mut BytesMut::new(), 7, &[]).await;
        assert_eq!(mgr.peers[&peer].session_id(), 1, "we still dial");

        send_bgp_message(
            &mut second,
            &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
        )
        .await;
        send_bgp_message(&mut second, &Message::Keepalive).await;
        let open = residual_notification(&mut mgr, second_id, false).await;
        let (server, mut third) = super::inbound_admission::localhost_inbound_stream().await;
        mgr.handle_inbound(server, sock(peer.address), None, None)
            .await;
        assert_eq!(pending_id(&mgr), second_id);
        assert_eq!(third.read(&mut [0]).await.unwrap(), 0, "closed unanswered");

        mgr.handle_session_notification(open).await;
        assert_eq!(mgr.peers[&peer].session_id(), second_id);
        assert_eq!(residual_peer_up(&mut rib_rx, second_id).await, None);
    }
}

/// The session can report Idle before its exit notification reaches the
/// manager. A fresh inbound must not have to wait for that notification.
#[tokio::test]
async fn idle_pending_candidate_gives_way_before_its_exit_notice() {
    let (mut mgr, _rib_tx, _rib_rx) = replacement_residual_manager(SessionState::OpenSent);
    let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let old = mgr.allocate_session_id();
    let candidate = fake_peer_handle(
        peer.address,
        SessionState::Idle,
        None,
        Arc::new(FakePeerCounters::default()),
    );
    attach_test_pending_inbound(&mut mgr, peer.address, candidate, old);

    let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    mgr.handle_inbound(server, sock(peer.address), None, None)
        .await;
    let next = mgr.peers[&peer]
        .pending_inbound
        .as_ref()
        .unwrap()
        .session_id;
    assert_ne!(next, old);
    assert_eq!(mgr.peer_key_for_session(old), None);
    assert_eq!(mgr.peer_key_for_session(next), Some(peer));
    assert!(matches!(
        read_bgp_message(&mut client, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
}

/// A pending candidate whose task already exited cannot hold off the
/// neighbor's next connection. One that only does not answer in time stays:
/// it may be about to establish.
#[tokio::test]
async fn dead_pending_inbound_candidate_gives_way_to_a_newer_inbound() {
    for exited in [true, false] {
        let (mut mgr, _rib_tx, _rib_rx) = replacement_residual_manager(SessionState::OpenSent);
        let peer = key(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let old_id = mgr.allocate_session_id();
        let (commands, unanswered) = mpsc::channel(8);
        let unanswered = (!exited).then_some(unanswered);
        attach_test_pending_inbound(
            &mut mgr,
            peer.address,
            PeerHandle::from_parts(commands, tokio::spawn(async { Ok(()) })),
            old_id,
        );

        let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
        mgr.handle_inbound(server, sock(peer.address), None, None)
            .await;

        let candidate = mgr.peers[&peer]
            .pending_inbound
            .as_ref()
            .unwrap()
            .session_id;
        assert_eq!(candidate != old_id, exited);
        assert_eq!(mgr.peer_key_for_session(candidate), Some(peer.clone()));
        if exited {
            assert_eq!(mgr.peer_key_for_session(old_id), None);
            assert!(matches!(
                read_bgp_message(&mut client, &mut BytesMut::new()).await,
                Message::Open(_)
            ));
        } else {
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0, "closed unanswered");
        }
        drop(unanswered);
    }
}

/// A dynamic member's reconnect is promoted only once the old session's
/// reconnect wait is known. A session that exited or does not answer retires
/// the member with its candidate, and the neighbor connects again.
#[tokio::test(start_paused = true)]
async fn a_restart_reconnect_is_not_promoted_over_an_unknown_primary_state() {
    for exited in [true, false] {
        let mut mgr = dynamic_test_manager();
        let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let (commands, held) = mpsc::channel(8);
        let primary = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
        let _held = (!exited).then_some(held);
        insert_test_dynamic_managed_peer(
            &mut mgr,
            addr,
            1,
            primary,
            true,
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            8,
            "ix-members",
        );
        // The range still gives the member what it runs, so that only the
        // missing answer can keep the candidate from being promoted.
        mgr.dynamic_ranges.push(dynamic::DynamicRange {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            prefix_len: 8,
            peer_group: "ix-members".to_string(),
            remote_asn: 0,
            description: None,
            tcp_ao: None,
        });
        let managed = &mgr.peers[&key(addr)];
        let resolved = mgr.resolve_next_accept(&key(addr), managed).unwrap();
        let resolved = PeerManager::peer_manager_config_from_resolved(resolved, false);
        let mut running = mgr.build_transport_config(&resolved);
        let learned = &managed.transport_config;
        running.peer.remote_asn = learned.peer.remote_asn;
        running.peer.remote_asn_external = learned.peer.remote_asn_external;
        running
            .accepted_dynamic_range
            .clone_from(&learned.accepted_dynamic_range);
        running.rib_peer = learned.rib_peer.clone();
        mgr.peers.get_mut(&key(addr)).unwrap().transport_config = running;
        assert!(mgr.dynamic_takeover_admitted(&key(addr)));
        let counters = Arc::new(FakePeerCounters::default());
        let candidate = fake_peer_handle(addr, SessionState::OpenConfirm, None, counters.clone());
        attach_test_pending_inbound(&mut mgr, addr, candidate, 2);
        mgr.peers
            .get_mut(&key(addr))
            .unwrap()
            .pending_inbound
            .as_mut()
            .unwrap()
            .restart_reconnect = true;
        mgr.handle_session_notification(SessionNotification::BackToIdle {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: addr,
        })
        .await;
        assert!(!mgr.peers.contains_key(&key(addr)), "exited: {exited}");
        assert_eq!(counters.collision_dump.load(Ordering::SeqCst), 1);
        assert_eq!(mgr.peer_key_for_session(2), None);
    }
}
