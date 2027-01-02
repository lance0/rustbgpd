use super::*;
use rustbgpd_rib::PeerId;
use rustbgpd_transport::handle::FinalStop;

/// `reset_peer` retires any pending inbound collision candidate before the
/// enabled primary receives one `AdministrativeReset`; the peer stays enabled,
/// and unknown or disabled peers are refused without any session command.
#[tokio::test]
async fn reset_peer_sends_administrative_reset_and_keeps_peer_enabled() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    let pending = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(
            addr,
            SessionState::Established,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            counters.clone(),
        ),
        false,
    );
    attach_test_pending_inbound(
        &mut mgr,
        addr,
        fake_peer_handle(
            addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            pending.clone(),
        ),
        2,
    );

    let reason = Some(rustbgpd_wire::notification::encode_shutdown_communication(
        "maintenance",
    ));
    mgr.reset_peer(key(addr), reason).await.unwrap();
    wait_counter(&pending.shutdown, 1).await;
    wait_counter(&counters.administrative_reset, 1).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0);
    assert_eq!(counters.shutdown.load(Ordering::SeqCst), 0);
    assert_eq!(pending.administrative_reset.load(Ordering::SeqCst), 0);
    assert_eq!(pending.stop.load(Ordering::SeqCst), 0);
    let managed = &mgr.peers[&key(addr)];
    assert!(managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert_eq!(managed.session_id(), 1);
    assert_eq!(mgr.peer_key_for_session(1), Some(key(addr)));
    assert!(mgr.peer_key_for_session(2).is_none());

    let missing = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    assert!(matches!(
        mgr.reset_peer(key(missing), None).await,
        Err(rustbgpd_api::peer_types::PeerLifecycleError::NotFound(_))
    ));

    mgr.peers.get_mut(&key(addr)).unwrap().enabled = false;
    assert!(matches!(
        mgr.reset_peer(key(addr), None).await,
        Err(rustbgpd_api::peer_types::PeerLifecycleError::RestartRequired(_))
    ));
    assert_eq!(counters.administrative_reset.load(Ordering::SeqCst), 1);
}

/// A session that takes no command refuses a reset and an enable as a retry,
/// and the enable leaves the peer disabled as it was.
#[tokio::test]
async fn a_session_that_takes_no_command_refuses_reset_and_enable_as_a_retry() {
    use rustbgpd_api::peer_types::PeerLifecycleError;

    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(&mut mgr, addr, closed_peer_handle(), false);
    let error = mgr.reset_peer(key(addr), None).await.unwrap_err();
    assert!(
        matches!(&error, PeerLifecycleError::Unavailable(message)
            if message.contains("nothing changed; retry")),
        "{error:?}"
    );

    mgr.peers.get_mut(&key(addr)).unwrap().enabled = false;
    let error = mgr.enable_peer(key(addr)).await.unwrap_err();
    assert!(
        matches!(&error, PeerLifecycleError::Unavailable(message)
            if message.contains("nothing changed, retry")),
        "{error:?}"
    );
    assert!(!mgr.peers[&key(addr)].enabled);
}

/// RFC 4271 §8.2.2 ignores a start event outside Idle, so enabling an
/// enabled, Established neighbor is a no-op. It sends no NOTIFICATION, keeps
/// the session up and leaves its NOTIFICATION backoff streak unchanged.
#[tokio::test]
async fn repeated_enable_keeps_an_established_session_and_its_backoff_streak() {
    use super::collision::{mock_open, read_bgp_message, send_bgp_message};

    const STREAK: u32 = 3;
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut transport = mgr.build_transport_config(&make_config(addr, 65002));
    transport.remote_addr = listener.local_addr().unwrap();
    let (rib_tx, mut rib_rx) = mpsc::channel(1024);
    let rib_drain = tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    let handle = PeerHandle::spawn(
        transport,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    // An inbound start carries a replaced session's streak; it stands in for
    // earlier NOTIFICATION teardowns.
    handle
        .start_inbound_timeout(STREAK, Duration::from_secs(5))
        .await
        .unwrap();

    let (mut peer, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("session dials the scripted peer")
        .unwrap();
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut peer, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(
        &mut peer,
        &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    send_bgp_message(&mut peer, &Message::Keepalive).await;
    assert!(matches!(
        read_bgp_message(&mut peer, &mut buf).await,
        Message::Keepalive
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
        while handle.query_state().await.unwrap().fsm_state != SessionState::Established {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session reaches Established");
    insert_test_managed_peer(&mut mgr, addr, handle, false);

    mgr.enable_peer(key(addr)).await.unwrap();
    mgr.enable_peer(key(addr)).await.unwrap();

    // The session handles commands in order: this reply follows both starts.
    let state = mgr.peers[&key(addr)].handle().query_state().await.unwrap();
    assert_eq!(state.fsm_state, SessionState::Established);
    assert_eq!(state.notifications_sent, 0);
    assert_eq!(state.notification_idle_failures, STREAK);
    assert!(mgr.peers[&key(addr)].enabled);

    let managed = mgr.peers.remove(&key(addr)).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
    rib_drain.abort();
}

#[tokio::test(start_paused = true)]
async fn manager_shutdown_bounds_many_stalled_peers_by_concurrent_waves() {
    let (tx, rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_count = PEER_SHUTDOWN_CONCURRENCY + 1;
    let dropped = Arc::new(AtomicU32::new(0));

    for index in 0..peer_count {
        let host = u8::try_from(index + 1).expect("test peer count fits one IPv4 /24");
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, host));
        let primary = stalled_shutdown_peer_handle(dropped.clone()).await;
        insert_test_managed_peer(&mut mgr, addr, primary, false);
        let pending = stalled_shutdown_peer_handle(dropped.clone()).await;
        mgr.peers.get_mut(&key(addr)).unwrap().pending_inbound = Some(PendingInbound {
            recovery_reset: None,
            restart_reconnect: false,
            handle: pending,
            session_id: (index + peer_count + 1) as u64,
        });
    }

    let started = tokio::time::Instant::now();
    let manager = tokio::spawn(mgr.run());
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager.await.unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed <= PEER_LIFECYCLE_COMMAND_TIMEOUT * 5,
        "bounded cross-peer shutdown should take two pending+primary waves, took {elapsed:?}"
    );
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        u32::try_from(peer_count * 2).expect("test handle count fits u32"),
        "every timed-out pending and primary task must be aborted and reaped"
    );
}

#[tokio::test]
async fn add_duplicate_returns_error() {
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
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config: make_config(addr, 65002),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_err());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// What only carries an address, as a BFD session does, means the global
/// neighbor, whether or not a VRF has a neighbor at that address.
#[tokio::test]
async fn neighbors_at_one_address_in_two_tables_are_found_apart() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let global = PeerKey::new(addr, None, None);
    let blue = PeerKey::new(addr, None, Some("blue".into()));
    let in_blue = PeerManagerNeighborConfig {
        vrf: Some("blue".into()),
        ..make_config(addr, 65002)
    };
    mgr.add_peer(in_blue).await.unwrap();
    assert_eq!(mgr.unique_peer_key_for_address(addr), None);
    assert_eq!(mgr.peer_keys_for_address(addr, None), []);

    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    assert_eq!(
        mgr.unique_peer_key_for_address(addr),
        Some(global.clone()),
        "the neighbor in the VRF must not make the address ambiguous"
    );
    assert_eq!(
        mgr.peer_keys_for_address(addr, Some("blue")),
        std::slice::from_ref(&blue)
    );
    assert_ne!(mgr.rib_peer_of(&global), mgr.rib_peer_of(&blue));
    assert!(!mgr.left_out_of_bmp(&global));
    assert!(mgr.left_out_of_bmp(&blue), "BMP cannot name the VRF");

    // An update in place reaches the neighbor it names.
    let changed = PeerManagerNeighborConfig {
        vrf: Some("blue".into()),
        description: "customer".into(),
        ..make_config(addr, 65002)
    };
    mgr.hot_update_peer(changed).await.unwrap();
    assert_eq!(mgr.peers[&blue].description, "customer");
    assert_ne!(mgr.peers[&global].description, "customer");

    mgr.delete_peer(global.clone(), false).await.unwrap();
    assert!(!mgr.peers.contains_key(&global));
    assert!(mgr.peers.contains_key(&blue), "the other one stays");
    mgr.delete_peer(blue, false).await.unwrap();
}

#[tokio::test]
async fn delete_peer_removes() {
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
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::DeletePeer {
        peer: key(addr),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let removed = reply_rx.await.unwrap().unwrap();
    assert_eq!(removed.address, addr);
    assert_eq!(removed.remote_asn, 65002);

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: reply_tx })
        .await
        .unwrap();
    let peers = reply_rx.await.unwrap();
    assert!(peers.is_empty());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn delete_peer_drains_pending_inbound_candidate() {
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

    mgr.delete_peer(key(peer_addr), false).await.unwrap();

    // The deleted primary is stopped for good, which ends this fake.
    wait_counter(&primary.stop, 1).await;
    wait_counter(&pending.shutdown, 1).await;
    assert!(mgr.peers.is_empty());
    assert!(mgr.peer_key_for_session(1).is_none());
    assert!(mgr.peer_key_for_session(2).is_none());
}

#[tokio::test]
async fn delete_tcp_ao_peer_is_restart_required() {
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
    let mut config = make_config(addr, 65002);
    config.tcp_ao = Some(
        rustbgpd_transport::TcpAoConfig {
            key: "secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        }
        .into(),
    );

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::DeletePeer {
        peer: key(addr),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let result = reply_rx.await.unwrap();
    assert!(
        result.is_err(),
        "TCP-AO peer deletion must be restart-required"
    );
    let err = result.err().unwrap();
    assert!(err.to_string().contains("requires restart"), "{err}");

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: reply_tx })
        .await
        .unwrap();
    let peers = reply_rx.await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address, addr);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn same_key_tcp_ao_peer_reconfigure_is_allowed() {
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
    let tcp_ao: rustbgpd_transport::TcpAoKeyring = rustbgpd_transport::TcpAoConfig {
        key: "secret".into(),
        send_id: 1,
        recv_id: 1,
        algorithm: rustbgpd_transport::TcpAoAlgorithm::HmacSha256,
        preferred: false,
        deprecated: false,
    }
    .into();
    let mut config = make_config(addr, 65002);
    config.tcp_ao = Some(tcp_ao.clone());

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::AddPeer {
        config,
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_ok());

    let mut changed = make_config(addr, 65002);
    changed.description = "updated-description".to_string();
    changed.tcp_ao = Some(tcp_ao);
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ReconcilePeers {
        added: Vec::new(),
        removed: Vec::new(),
        changed: vec![changed],
        reply: reply_tx,
    })
    .await
    .unwrap();
    let result = reply_rx.await.unwrap();
    assert!(result.failures.is_empty(), "{:?}", result.failures);

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply: reply_tx })
        .await
        .unwrap();
    let peers = reply_rx.await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].address, addr);
    assert_eq!(peers[0].description, "updated-description");

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn delete_nonexistent_returns_error() {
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

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::DeletePeer {
        peer: key(addr),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_err());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn get_peer_state_existing() {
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
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::GetPeerState {
        peer: key(addr),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let info = reply_rx.await.unwrap();
    assert!(info.is_some());
    assert_eq!(info.unwrap().address, addr);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn get_peer_state_nonexistent_returns_none() {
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

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::GetPeerState {
        peer: key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99))),
        reply: reply_tx,
    })
    .await
    .unwrap();
    assert!(reply_rx.await.unwrap().is_none());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn shutdown_stops_all_peers() {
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

    for i in 2..=3 {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::AddPeer {
            config: make_config(addr, 65000 + u32::from(i)),
            reply: reply_tx,
        })
        .await
        .unwrap();
        let _ = reply_rx.await;
    }

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

/// Regression: `DeleteNeighbor` must refuse dynamic-range peers. Deleting
/// one through the static surface permanently leaked its
/// `dynamic_neighbor_limit` slot (the `BackToIdle` decrement never runs for a
/// peer removed this way), and the persist-failure rollback would resurrect
/// it as a persisted static neighbor.
#[tokio::test]
async fn delete_peer_rejects_dynamic_targets() {
    use rustbgpd_api::peer_types::PeerLifecycleError;

    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(
            addr,
            SessionState::Established,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().is_dynamic = true;

    let Err(err) = mgr.delete_peer(key(addr), false).await else {
        panic!("deleting a dynamic peer must be rejected");
    };
    assert!(
        matches!(err, PeerLifecycleError::Precondition(_)),
        "the request is well formed; the peer's state refuses it: {err:?}"
    );
    assert!(
        mgr.peers.contains_key(&key(addr)),
        "rejected delete must leave the dynamic peer managed"
    );
}

fn scoped_config(interface: &str, scope_id: u32) -> PeerManagerNeighborConfig {
    let mut config = make_config("fe80::1".parse().unwrap(), 65002);
    config.interface = Some(interface.to_string());
    config.scope_id = Some(scope_id);
    config
}

/// A runtime neighbor add that would put a second neighbor on a link-local
/// address while BMP runs is refused before any effect, naming both
/// neighbors and BMP (BMP running first, then the neighbor).
#[tokio::test]
async fn runtime_add_of_a_same_address_neighbor_is_refused_while_bmp_runs() {
    let mut mgr = test_peer_manager();
    mgr.current_config.bmp = Some(crate::config::BmpConfig {
        sys_name: "rustbgpd".to_string(),
        sys_descr: String::new(),
        collectors: vec![crate::config::BmpCollector {
            address: "127.0.0.1:11019".to_string(),
            reconnect_interval: 30,
            monitor: vec![crate::config::BmpMonitorView::RibInPre],
            version: 3,
            on_identity_conflict: crate::config::BmpIdentityConflict::Refuse,
        }],
    });
    // A runtime create resolves its interface first, so both neighbors use
    // names the kernel resolves; `lo:1` is a second name for the loopback
    // interface, which keeps the two neighbors distinct on one address.
    mgr.runtime_create_peer(Box::new(
        rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
            address: Some("fe80::1".parse().unwrap()),
            interface: Some("lo".to_string()),
            remote_asn: 65002,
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
    let error = mgr
        .runtime_create_peer(Box::new(
            rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
                address: Some("fe80::1".parse().unwrap()),
                interface: Some("lo:1".to_string()),
                remote_asn: 65002,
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
        .unwrap_err()
        .to_string();
    assert!(error.contains("bmp:"), "{error}");
    assert!(
        error.contains("fe80::1%lo:1") && error.contains("fe80::1%lo"),
        "{error}"
    );
    assert!(error.contains("BMP"), "{error}");
    assert_eq!(mgr.peers.len(), 1, "the refused add has no effect");
    assert_eq!(mgr.current_config.neighbors.len(), 1);
    for (_, managed) in mgr.peers.drain() {
        let _ = managed.into_parts().0.shutdown().await;
    }
}

/// The undo of a transaction adds or replaces a neighbor whose interface is
/// missing, as startup does. A forward change is refused, also during a trial.
#[tokio::test]
async fn only_an_undo_adds_a_neighbor_with_a_missing_interface() {
    use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    let mut mgr = test_peer_manager();
    let mut missing = scoped_config("rbgp-missing", 0);
    missing.scope_id = None;
    let config = mgr.current_config.clone();
    mgr.configured_owner_publication(Publication::Begin)
        .await
        .unwrap();
    for scope in [Full, FullRestore] {
        mgr.stage_transaction_config(config.clone(), scope)
            .await
            .unwrap();
        mgr.finish_snapshot_stage();
        let added = mgr.add_peer(missing.clone()).await;
        assert_eq!(added.is_ok(), scope == FullRestore, "{scope:?}: {added:?}");
    }
    missing.hold_time = Some(45);
    mgr.reconfigure_peer(missing).await.unwrap();
    for (_, managed) in mgr.peers.drain() {
        let _ = managed.into_parts().0.shutdown().await;
    }
}

/// Every neighbor on a shared link-local address is known by that address,
/// and operations on one reach that neighbor's own RIB handle, never its
/// sibling's: an outbound refresh for eth1 names eth1's handle.
#[tokio::test]
async fn same_address_neighbors_reach_their_own_rib_handles() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    mgr.add_peer(scoped_config("eth0", 2)).await.unwrap();
    mgr.add_peer(scoped_config("eth1", 3)).await.unwrap();
    assert!(mgr.has_peer_address("fe80::1".parse().unwrap()));
    let eth1 = scoped_key("fe80::1".parse().unwrap(), "eth1");
    let expected = mgr.rib_peer_of(&eth1);
    assert_ne!(
        expected,
        mgr.rib_peer_of(&scoped_key("fe80::1".parse().unwrap(), "eth0"))
    );
    let rib = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::OperatorRefreshOutbound { peer, reply } = update {
                let _ = reply.send(Ok(()));
                return peer;
            }
        }
        panic!("OperatorRefreshOutbound never arrived");
    });
    mgr.refresh_outbound(eth1).await.unwrap();
    assert_eq!(rib.await.unwrap(), expected);
    for (_, managed) in mgr.peers.drain() {
        let _ = managed.into_parts().0.shutdown().await;
    }
}

/// The update-group planner keeps two neighbors that share a link-local
/// address apart: a change to one is planned for that one only.
#[test]
fn update_group_plan_keeps_same_address_neighbors_apart() {
    let pair = |eth0_extra: &str| -> crate::config::Config {
        toml::from_str(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth0\"\nremote_asn = 65001\n\
             {eth0_extra}\n\
             [[neighbors]]\naddress = \"fe80::1\"\ninterface = \"eth1\"\nremote_asn = 65001\n"
        ))
        .unwrap()
    };
    let mut mgr = test_peer_manager();
    mgr.current_config = pair("");
    let link_local: IpAddr = "fe80::1".parse().unwrap();
    let endpoint = |interface| rustbgpd_rib::PeerEndpoint::new(link_local, Some(interface), None);
    let handles = [
        rustbgpd_rib::PeerId::allocate(endpoint("eth0")),
        rustbgpd_rib::PeerId::allocate(endpoint("eth1")),
    ];
    let input = rustbgpd_rib::UpdateGroupClassifierInput {
        sole_neighbor: false,
        policy_fingerprint: None,
        policy_provenance: None,
        policy_requires_peer_context: false,
        target_is_ebgp: false,
        target_is_rr_client: false,
        target_local_role: None,
        interpret_rfc1997: rustbgpd_rib::Rfc1997Export::Enforce,
        sendable_families: vec![(1, 1)],
        llgr_families: Vec::new(),
        add_path_send: false,
        per_client_best: false,
        orr_vantage: None,
        orf_installed: false,
        conditional_advertisement: false,
    };
    let snapshot = rustbgpd_rib::UpdateGroupSnapshot {
        peers: handles
            .iter()
            .map(|&peer| rustbgpd_rib::UpdateGroupPeerSnapshot {
                peer,
                input: input.clone(),
                classification: rustbgpd_rib::classify_update_group(input.clone()),
                runtime_membership: String::new(),
            })
            .collect(),
    };

    let plan = mgr
        .plan_update_group_impact(
            &pair("route_reflector_client = true"),
            snapshot,
            &std::collections::BTreeSet::new(),
            &[],
        )
        .unwrap();

    let transitions = plan
        .entries
        .iter()
        .map(|row| (row.peer.to_string(), row.transition.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        transitions,
        [
            ("fe80::1%eth0".to_string(), "regroup"),
            ("fe80::1%eth1".to_string(), "no_op")
        ]
    );
    assert_eq!(plan.rollup.affected_peers, 1);
    for handle in handles {
        assert!(handle.release());
    }
}

/// With every collector set to exclude, the second of two static neighbors
/// on one link-local address is admitted with its session left out of BMP.
/// Reconfiguring the first keeps it monitored (an excluded neighbor is not
/// a monitored holder), and deleting the second ends its exclusion.
#[tokio::test]
async fn second_static_neighbor_at_an_address_is_excluded_when_every_collector_excludes() {
    let mut mgr = test_peer_manager();
    let collector = |address: &str| crate::config::BmpCollector {
        address: address.to_string(),
        reconnect_interval: 30,
        monitor: vec![crate::config::BmpMonitorView::RibInPre],
        version: 3,
        on_identity_conflict: crate::config::BmpIdentityConflict::Exclude,
    };
    mgr.current_config.bmp = Some(crate::config::BmpConfig {
        sys_name: "rustbgpd".to_string(),
        sys_descr: String::new(),
        collectors: vec![collector("127.0.0.1:11019"), collector("127.0.0.1:11020")],
    });
    let (bmp_tx, _bmp_rx) = mpsc::channel(8);
    mgr.bmp_tx = Some(bmp_tx);
    mgr.add_peer(scoped_config("eth0", 10)).await.unwrap();
    mgr.add_peer(scoped_config("eth1", 11)).await.unwrap();
    let address: IpAddr = "fe80::1".parse().unwrap();
    let (eth0, eth1) = (scoped_key(address, "eth0"), scoped_key(address, "eth1"));
    assert!(mgr.session_bmp_tx(&eth0).is_some());
    assert!(mgr.session_bmp_tx(&eth1).is_none());

    let mut changed = scoped_config("eth0", 10);
    changed.description = "reconfigured".to_string();
    mgr.reconfigure_peer(changed).await.unwrap();
    assert!(mgr.session_bmp_tx(&eth0).is_some(), "still monitored");
    assert!(mgr.session_bmp_tx(&eth1).is_none());

    mgr.delete_peer(eth1.clone(), false).await.unwrap();
    assert!(mgr.bmp_excluded.is_empty());
    mgr.delete_peer(eth0, false).await.unwrap();
}

/// The kind and handle of each RIB update a deletion test expects, in the
/// order the RIB received them.
fn deletion_trace(updates: &[RibUpdate]) -> Vec<(&'static str, PeerId)> {
    updates
        .iter()
        .map(|update| match update {
            RibUpdate::PeerDeleted { peer, .. } => ("PeerDeleted", *peer),
            RibUpdate::ReleasePeer { peer } => ("ReleasePeer", *peer),
            RibUpdate::RetireEorGraceInterface { .. } => ("RetireEorGraceInterface", PeerId::LOCAL),
            _ => panic!("unexpected RIB update"),
        })
        .collect()
}

/// Join a drain task; an update that never reaches the RIB fails the test
/// instead of hanging it.
async fn joined<T>(drain: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .expect("every expected update reaches the RIB")
        .unwrap()
}

/// Occupies the only slot of a capacity-1 RIB mailbox.
fn mailbox_filler() -> RibUpdate {
    RibUpdate::ReleasePeer {
        peer: PeerId::UNASSIGNED,
    }
}

/// A deletion behind a RIB mailbox that the RIB never drains does not hold
/// the actor: the operator's delete is answered, and a dynamic neighbor's
/// `BackToIdle` is handled, auto-removing it, while that deletion's cleanup
/// is still not admitted. Once the RIB drains, both deletions arrive in
/// order, each `PeerDeleted` before its `ReleasePeer`.
#[tokio::test]
async fn deletion_behind_a_stalled_rib_mailbox_does_not_hold_the_actor() {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let deleted = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let idle = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    for addr in [deleted, idle] {
        let counters = Arc::new(FakePeerCounters::default());
        let handle = fake_peer_handle(addr, SessionState::Established, None, counters);
        insert_test_managed_peer(&mut mgr, addr, handle, false);
    }
    mgr.peers.get_mut(&key(idle)).unwrap().is_dynamic = true;
    let idle_session = mgr.peers.get(&key(idle)).unwrap().session_id();
    let notify_tx = mgr.session_notify_tx.clone();
    let mut events = mgr.session_events_tx.subscribe();
    // The RIB's only mailbox slot is taken, and nothing receives until the
    // actor has handled both removals.
    rib_tx.try_send(mailbox_filler()).unwrap();
    drop(rib_tx);
    let actor = tokio::spawn(mgr.run());

    let (reply, response) = oneshot::channel();
    tx.send(PeerManagerCommand::DeletePeer {
        peer: key(deleted),
        reply,
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .expect("the delete is answered while its RIB cleanup waits for mailbox room")
        .unwrap()
        .expect("the delete succeeds");

    notify_tx
        .send(SessionNotification::BackToIdle {
            session_id: idle_session,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: idle,
        })
        .unwrap();
    while wait_for_session_event(&mut events, SessionLifecycleEventType::PeerRemoved)
        .await
        .peer
        != idle
    {}

    let mut admitted = Vec::new();
    for _ in 0..5 {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the deferred cleanup reaches the RIB once it drains")
            .unwrap();
        admitted.push(update);
    }
    let (deleted_handle, idle_handle) = (PeerId::from_addr(deleted), PeerId::from_addr(idle));
    assert_eq!(
        deletion_trace(&admitted),
        [
            ("ReleasePeer", PeerId::UNASSIGNED),
            ("PeerDeleted", deleted_handle),
            ("ReleasePeer", deleted_handle),
            ("PeerDeleted", idle_handle),
            ("ReleasePeer", idle_handle),
        ]
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// A deferred deletion stays ahead of what follows it. A session start at
/// another label does not wait for it; one at the deleted neighbor's label
/// waits until its `PeerDeleted` and `ReleasePeer` are admitted; and a later
/// ordered update is admitted behind it.
#[tokio::test]
async fn deferred_deletion_stays_ahead_of_later_updates_and_its_label() {
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    let deleted = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let other = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    let (deleted_handle, other_handle) = (
        PeerId::from_addr(deleted.address),
        PeerId::from_addr(other.address),
    );

    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&deleted);
    assert_eq!(
        mgr.deferred_rib.queue.len(),
        2,
        "deferred behind the full mailbox"
    );
    tokio::time::timeout(
        Duration::from_secs(5),
        mgr.admit_deferred_rib_updates_for(&other),
    )
    .await
    .expect("a session at another label does not wait for mailbox room");
    assert_eq!(
        mgr.deferred_rib.queue.len(),
        2,
        "another label does not wait"
    );

    let drain = tokio::spawn(async move {
        let mut admitted = Vec::new();
        for _ in 0..3 {
            admitted.push(rib_rx.recv().await.unwrap());
        }
        (admitted, rib_rx)
    });
    mgr.admit_deferred_rib_updates_for(&deleted).await;
    assert!(mgr.deferred_rib.queue.is_empty());
    let (admitted, mut rib_rx) = joined(drain).await;
    assert_eq!(
        deletion_trace(&admitted),
        [
            ("ReleasePeer", PeerId::UNASSIGNED),
            ("PeerDeleted", deleted_handle),
            ("ReleasePeer", deleted_handle),
        ]
    );
    let RibUpdate::PeerDeleted {
        label: Some(label), ..
    } = &admitted[1]
    else {
        panic!("the deletion reaps its neighbor's label");
    };
    assert_eq!(&**label, "10.0.0.2");

    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&other);
    let drain = tokio::spawn(async move {
        let mut admitted = Vec::new();
        for _ in 0..4 {
            admitted.push(rib_rx.recv().await.unwrap());
        }
        admitted
    });
    mgr.send_rib_update(
        RibUpdate::RetireEorGraceInterface {
            interface: "eth0".into(),
        },
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    assert_eq!(
        deletion_trace(&joined(drain).await),
        [
            ("ReleasePeer", PeerId::UNASSIGNED),
            ("PeerDeleted", other_handle),
            ("ReleasePeer", other_handle),
            ("RetireEorGraceInterface", PeerId::LOCAL),
        ]
    );
}

/// Re-adding a deleted neighbor while its cleanup waits for mailbox room
/// starts the new session only after that cleanup is admitted.
#[tokio::test]
async fn readd_waits_for_the_deleted_neighbors_deferred_cleanup() {
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    let old_handle = mgr.rib_peer_of(&key(addr));
    while rib_rx.try_recv().is_ok() {}

    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.delete_peer(key(addr), false).await.unwrap();
    assert_eq!(
        mgr.deferred_rib.queue.len(),
        2,
        "deferred behind the full mailbox"
    );
    let drain = tokio::spawn(async move {
        let mut admitted = Vec::new();
        for _ in 0..3 {
            admitted.push(rib_rx.recv().await.unwrap());
        }
        (admitted, rib_rx)
    });
    mgr.add_peer(make_config(addr, 65002)).await.unwrap();
    assert!(
        mgr.deferred_rib.queue.is_empty(),
        "the re-added neighbor's session started behind its predecessor's cleanup"
    );
    let (admitted, _rib_rx) = joined(drain).await;
    assert_eq!(
        deletion_trace(&admitted),
        [
            ("ReleasePeer", PeerId::UNASSIGNED),
            ("PeerDeleted", old_handle),
            ("ReleasePeer", old_handle),
        ]
    );
    assert_ne!(mgr.rib_peer_of(&key(addr)), old_handle);
    mgr.delete_peer(key(addr), false).await.unwrap();
}

/// A deferred deletion's reservation takes the first slot a resumed RIB
/// frees. A wait for a direct round trip sends it, so on a capacity-1
/// mailbox the round trip still completes, behind the deletion, instead of
/// waiting out its deadline beside a slot the actor holds but never uses.
#[tokio::test]
async fn a_direct_round_trip_behind_a_deferred_deletion_completes_once_the_rib_resumes() {
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    let deleted = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let retiring = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&deleted);
    // The run loop polls the oldest reservation between turns; it stays
    // queued for the first free slot when a turn takes another branch.
    tokio::select! {
        biased;
        _ = mgr.deferred_rib.send_oldest() => panic!("the mailbox is full"),
        () = std::future::ready(()) => {}
    }

    let rib = tokio::spawn(async move {
        let mut admitted = Vec::new();
        while let Some(update) = rib_rx.recv().await {
            let kind = match update {
                RibUpdate::QueryLocRibCount { reply } => {
                    let _ = reply.send(0);
                    "QueryLocRibCount"
                }
                RibUpdate::PeerDown { .. } => "PeerDown",
                // Deferred behind the deletion, the session end is marked late.
                RibUpdate::LateSessionEnd(end)
                    if matches!(*end, RibUpdate::PeerDown { session_id: 7, .. }) =>
                {
                    "PeerDown"
                }
                RibUpdate::PeerDeleted { .. } => "PeerDeleted",
                RibUpdate::ReleasePeer { .. } => "ReleasePeer",
                _ => "other",
            };
            admitted.push(kind);
            if admitted.len() == 5 {
                return admitted;
            }
        }
        admitted
    });
    // The production fence: queued without waiting, then acknowledged under
    // the readiness wait that also sends what is deferred ahead of it.
    let acknowledged = mgr
        .dampening_retirement_barrier(&retiring, [(7, None)])
        .expect("the RIB is running");
    tokio::time::timeout(RIB_REPLY_TIMEOUT, mgr.await_session_sweep(acknowledged))
        .await
        .expect("the barrier completes once the RIB resumes")
        .expect("the RIB acknowledges the barrier");
    mgr.flush_deferred_rib_updates(OperatorReadAdmission::Served)
        .await
        .unwrap();
    // The filler, then the whole deferred deletion, then the barrier in its
    // own order: one FIFO, so the acknowledgement follows everything queued
    // before it.
    assert_eq!(
        joined(rib).await,
        [
            "ReleasePeer",
            "PeerDeleted",
            "ReleasePeer",
            "PeerDown",
            "QueryLocRibCount"
        ]
    );
}

/// A retired session that inherited its predecessor's RIB registration is
/// ended twice by the barrier: a late end under its own id, which drops
/// only the context it staged, then the predecessor's `PeerDown`, then the
/// acknowledgement. The mailbox has room, so nothing is deferred.
#[tokio::test]
async fn the_barrier_ends_an_inherited_owner_and_the_sessions_own_staged_context() {
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx;
    let retiring = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    let _acknowledged = mgr
        .dampening_retirement_barrier(&retiring, [(7, Some(5)), (8, Some(8)), (9, None)])
        .expect("the RIB is running");
    assert!(mgr.deferred_rib.queue.is_empty());
    let mut sent = Vec::new();
    while let Ok(update) = rib_rx.try_recv() {
        sent.push(match update {
            RibUpdate::LateSessionEnd(end) => match *end {
                RibUpdate::PeerDown { session_id, .. } => format!("late {session_id}"),
                _ => "other".to_owned(),
            },
            RibUpdate::PeerDown { session_id, .. } => format!("down {session_id}"),
            RibUpdate::QueryLocRibCount { .. } => "barrier".to_owned(),
            _ => "other".to_owned(),
        });
    }
    assert_eq!(sent, ["late 7", "down 5", "down 8", "down 9", "barrier"]);
}

/// Once the RIB has exited, the deferred updates are discarded rather than
/// retried, so neither the run loop nor a flush polls the closed lane again.
#[tokio::test]
async fn deferred_updates_are_discarded_once_the_rib_exits() {
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    mgr.reap_deleted_peer_metric_series_for_key(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))));
    assert_eq!(mgr.deferred_rib.queue.len(), 4);
    drop(rib_rx);

    assert!(!mgr.deferred_rib.send_oldest().await, "the RIB has exited");
    assert!(
        mgr.deferred_rib.queue.is_empty(),
        "nothing is left to retry"
    );
    assert!(!mgr.deferred_rib.ready());

    let (rib_tx, rib_rx) = mpsc::channel(1);
    mgr.rib_tx = rib_tx.clone();
    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4))));
    drop(rib_rx);
    assert_eq!(
        mgr.flush_deferred_rib_updates(OperatorReadAdmission::Served)
            .await,
        Err(())
    );
    assert!(mgr.deferred_rib.queue.is_empty());
}

/// A plan cancelled while its update-group snapshot query waits behind a
/// deferred deletion leaves nothing of its own queued: the plan flushes the
/// deferred updates and then sends its query directly, so a dropped wait
/// strands no query to send later.
#[tokio::test]
async fn a_cancelled_plan_leaves_nothing_queued_behind_a_deferred_deletion() {
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    for _ in 0..3 {
        tokio::select! {
            biased;
            _ = mgr.query_update_group_snapshot() => panic!("the mailbox is full"),
            () = tokio::task::yield_now() => {}
        }
    }
    assert_eq!(
        deletion_trace(
            &mgr.deferred_rib
                .queue
                .drain(..)
                .map(|(_, update)| update)
                .collect::<Vec<_>>()
        ),
        [
            (
                "PeerDeleted",
                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
            ),
            (
                "ReleasePeer",
                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
            ),
        ],
        "only the deletion is queued"
    );
}

/// Under a continuous readiness-probe flood, a wait still sends a deferred
/// update whose reservation took the only free slot, so the step's own
/// send gets the next one: the drain is polled ahead of the read lanes, in
/// both wait helpers.
async fn drain_under_a_probe_flood(budgeted: bool) {
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let mut mgr = test_peer_manager().with_readiness_queries(readiness_rx);
    mgr.rib_tx = rib_tx.clone();
    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    tokio::select! {
        biased;
        _ = mgr.deferred_rib.send_oldest() => panic!("the mailbox is full"),
        () = std::future::ready(()) => {}
    }
    let flood = tokio::spawn(async move {
        loop {
            let (reply, _) = oneshot::channel();
            if readiness_tx
                .send(PeerManagerReadinessQuery::Ping { reply })
                .await
                .is_err()
            {
                return;
            }
        }
    });
    let rib = tokio::spawn(async move { while rib_rx.recv().await.is_some() {} });
    let step_tx = mgr.rib_tx.clone();
    let step = async move {
        step_tx
            .send(RibUpdate::RetireEorGraceInterface {
                interface: "eth0".into(),
            })
            .await
            .is_ok()
    };
    let sent = tokio::time::timeout(Duration::from_secs(5), async {
        if budgeted {
            mgr.await_with_readiness_budget(
                step,
                Duration::from_secs(60),
                OperatorReadAdmission::Served,
            )
            .await
        } else {
            Some(
                mgr.await_with_readiness(step, OperatorReadAdmission::Served)
                    .await,
            )
        }
    })
    .await
    .expect("the step's send completes during the probe flood");
    assert_eq!(sent, Some(true));
    flood.abort();
    rib.abort();
}

#[tokio::test]
async fn a_probe_flood_does_not_starve_the_deferred_drain() {
    drain_under_a_probe_flood(false).await;
}

#[tokio::test]
async fn a_probe_flood_does_not_starve_the_deferred_drain_on_the_budget_clock() {
    drain_under_a_probe_flood(true).await;
}

/// A session's bounded shutdown drives deferred admission: on a capacity-1
/// mailbox the deletion whose reservation takes the slot the RIB frees is
/// sent, the session's final `PeerDown` takes the next one, and the session
/// is joined instead of timing out beside a slot the actor holds.
#[tokio::test]
async fn a_session_shutdown_behind_a_deferred_deletion_gets_the_freed_slot() {
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    tokio::select! {
        biased;
        _ = mgr.deferred_rib.send_oldest() => panic!("the mailbox is full"),
        () = std::future::ready(()) => {}
    }
    let (command_tx, mut command_rx) = mpsc::channel(8);
    let session_rib = rib_tx.clone();
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            let command = crate::peer_manager::test_support::acknowledge_test_shutdown(command);
            if matches!(command, PeerCommand::Shutdown | PeerCommand::Stop { .. }) {
                let _ = session_rib
                    .send(RibUpdate::PeerDown {
                        peer: PeerId::UNASSIGNED,
                        session_id: 9,
                    })
                    .await;
                break;
            }
        }
        Ok(())
    });
    let rib = tokio::spawn(async move {
        let mut admitted = Vec::new();
        while let Some(update) = rib_rx.recv().await {
            admitted.push(matches!(update, RibUpdate::PeerDown { .. }));
            if admitted.len() == 3 {
                break;
            }
        }
        (admitted, rib_rx)
    });
    let outcome = mgr
        .shutdown_handle_bounded(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            "test",
            PeerHandle::from_parts(command_tx, task),
        )
        .await;
    assert!(outcome.joined(), "the session sent its PeerDown and exited");
    let (admitted, _rib_rx) = joined(rib).await;
    assert_eq!(
        admitted,
        [false, false, true],
        "the filler, the deletion queued first, then the PeerDown"
    );
}

/// A deferred reservation, then another sender, wait for a full mailbox.
/// Returns the manager, the RIB end and the other sender's task.
async fn deferred_ahead_of_another_sender() -> (
    PeerManager,
    mpsc::Receiver<RibUpdate>,
    tokio::task::JoinHandle<()>,
) {
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager();
    mgr.rib_tx = rib_tx.clone();
    rib_tx.try_send(mailbox_filler()).unwrap();
    mgr.reap_deleted_peer_metric_series_for_key(&key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
    tokio::select! {
        biased;
        _ = mgr.deferred_rib.send_oldest() => panic!("the mailbox is full"),
        () = std::future::ready(()) => {}
    }
    let other = tokio::spawn(async move {
        let _ = rib_tx
            .send(RibUpdate::RetireEorGraceInterface {
                interface: "eth9".into(),
            })
            .await;
    });
    // The other sender queues behind the deferred reservation.
    tokio::task::yield_now().await;
    (mgr, rib_rx, other)
}

/// The kinds of the first `n` updates the RIB receives.
async fn first_admitted(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    n: usize,
) -> (Vec<&'static str>, mpsc::Receiver<RibUpdate>) {
    let mut admitted = Vec::new();
    while admitted.len() < n {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .expect("the RIB receives the update")
            .unwrap();
        admitted.push(deletion_trace(std::slice::from_ref(&update))[0].0);
    }
    (admitted, rib_rx)
}

/// A session's bounded shutdown keeps the deferred update's place among
/// waiting senders: the deletion queued first is admitted first, ahead of a
/// sender that queued after it, instead of being moved to the back.
#[tokio::test]
async fn a_bounded_shutdown_keeps_the_deferred_updates_place() {
    let (mut mgr, rib_rx, other) = deferred_ahead_of_another_sender().await;
    let (command_tx, mut command_rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            let command = crate::peer_manager::test_support::acknowledge_test_shutdown(command);
            if matches!(command, PeerCommand::Shutdown | PeerCommand::Stop { .. }) {
                break;
            }
        }
        Ok(())
    });
    let rib = tokio::spawn(first_admitted(rib_rx, 4));
    let outcome = mgr
        .shutdown_handle_bounded(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            "test",
            PeerHandle::from_parts(command_tx, task),
        )
        .await;
    assert!(outcome.joined());
    mgr.flush_deferred_rib_updates(OperatorReadAdmission::Served)
        .await
        .unwrap();
    assert_eq!(
        joined(rib).await.0,
        [
            "ReleasePeer",
            "PeerDeleted",
            "RetireEorGraceInterface",
            "ReleasePeer"
        ],
        "the filler, the deletion that queued first, the later sender, then the release"
    );
    other.await.unwrap();
}

/// Before a BMP tick, a granted reservation is sent and one still waiting
/// keeps its place among waiting senders, rather than moving to the back.
#[tokio::test]
async fn the_bmp_tick_keeps_the_deferred_updates_place() {
    let (mut mgr, rib_rx, other) = deferred_ahead_of_another_sender().await;
    mgr.deferred_rib.send_if_granted();
    assert_eq!(mgr.deferred_rib.queue.len(), 2, "not granted: still queued");
    let rib = tokio::spawn(first_admitted(rib_rx, 4));
    mgr.flush_deferred_rib_updates(OperatorReadAdmission::Served)
        .await
        .unwrap();
    assert_eq!(
        joined(rib).await.0,
        [
            "ReleasePeer",
            "PeerDeleted",
            "RetireEorGraceInterface",
            "ReleasePeer"
        ],
        "the filler, the deletion that queued first, the later sender, then the release"
    );
    other.await.unwrap();
}

/// A session stub that logs `Stop` and `Shutdown` as `(peer, command,
/// reason)` and exits on `Shutdown`.
fn teardown_logging_session(
    addr: IpAddr,
    log: mpsc::UnboundedSender<(IpAddr, &'static str, Option<bytes::Bytes>)>,
) -> PeerHandle {
    let (command_tx, mut command_rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            match command {
                PeerCommand::Stop { reason } => {
                    let (command, text) = match reason {
                        FinalStop::Disable(text) => ("disable", text),
                        FinalStop::PeerDeconfigured => ("deconfigure", None),
                    };
                    let _ = log.send((addr, command, text));
                }
                PeerCommand::Shutdown => {
                    let _ = log.send((addr, "shutdown", None));
                    break;
                }
                PeerCommand::ShutdownForReplacement {
                    reason,
                    hard_reset,
                    purged,
                } => {
                    let command = if hard_reset {
                        "replace-hard"
                    } else {
                        "replace-graceful"
                    };
                    let _ = log.send((addr, command, reason));
                    let _ = purged.send(());
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(command_tx, task)
}

async fn rib_count(
    rib_tx: &mpsc::Sender<RibUpdate>,
    query: impl FnOnce(oneshot::Sender<usize>) -> RibUpdate,
) -> usize {
    let (reply, count) = oneshot::channel();
    rib_tx.send(query(reply)).await.unwrap();
    count.await.unwrap()
}

/// What a session of `peer` at `addr` sends the RIB when it comes up with GR,
/// learns one route and ends gracefully: the route is retained as stale.
fn graceful_session_with_one_route(peer: PeerId, addr: IpAddr) -> [RibUpdate; 4] {
    let family = (Afi::Ipv4, Safi::Unicast);
    let route = rustbgpd_rib::Route {
        prefix: rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            Ipv4Addr::new(198, 51, 100, 1),
            32,
        )),
        next_hop: addr,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer,
        attributes: rustbgpd_rib::AttrSet::new(vec![rustbgpd_wire::PathAttribute::Origin(
            rustbgpd_wire::Origin::Igp,
        )]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    [
        RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: vec![rustbgpd_wire::GracefulRestartFamily {
                afi: family.0,
                safi: family.1,
                forwarding_preserved: true,
            }],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        },
        RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 1,
            peer,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            outbound_tx: mpsc::channel(16).0,
            export_policy: None,
            sendable_families: vec![family],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        },
        RibUpdate::RoutesReceived {
            peer,
            session_id: 1,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        },
        RibUpdate::PeerGracefulRestart {
            peer,
            session_id: 1,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: vec![family],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        },
    ]
}

/// A delete sends Stop then Shutdown and purges the deleted peer's retained
/// routes. A replacement uses one terminal command: disabling the peer
/// requests a hard reset; replacing a peer that stays up does not.
#[tokio::test]
async fn a_peer_leaving_for_good_is_stopped_before_its_shutdown() {
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(4);
    tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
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
    let deleted = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let replaced = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let downed = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    let (log_tx, mut log) = mpsc::unbounded_channel();
    for addr in [deleted, replaced, downed] {
        insert_test_managed_peer(
            &mut mgr,
            addr,
            teardown_logging_session(addr, log_tx.clone()),
            false,
        );
    }

    // The deleted peer's last session ended gracefully: its route is
    // retained as stale.
    let peer = mgr.peers[&key(deleted)].transport_config.rib_peer.resolve(
        || rustbgpd_rib::PeerEndpoint::new(deleted, None, None),
        65002,
    );
    for update in graceful_session_with_one_route(peer, deleted) {
        rib_tx.send(update).await.unwrap();
    }
    let retained = |reply| RibUpdate::QueryPeerRetainedStale { peer, reply };
    assert_eq!(rib_count(&rib_tx, retained).await, 1, "retained as stale");

    let mut keep = make_config(replaced, 65002);
    keep.description = "replaced".to_string();
    let mut down = make_config(downed, 65002);
    down.description = "replaced".to_string();
    down.admin_down = Some(String::new());
    let outcome = mgr
        .reconcile_peers(Vec::new(), vec![key(deleted)], vec![keep, down])
        .await;
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    drop(log_tx);
    let mut got = Vec::new();
    while let Some(entry) = log.recv().await {
        got.push(entry);
    }
    got.sort_by_key(|(addr, _, _)| *addr);
    assert_eq!(
        got,
        vec![
            (deleted, "deconfigure", None),
            (deleted, "shutdown", None),
            (replaced, "replace-graceful", None),
            (downed, "replace-hard", None),
        ],
        "(peer, command, shutdown communication) in order per peer"
    );
    assert_eq!(
        (
            rib_count(&rib_tx, retained).await,
            rib_count(&rib_tx, |reply| RibUpdate::QueryLocRibCount { reply }).await,
        ),
        (0, 0),
        "(deleted peer's routes retained as stale, Loc-RIB routes)"
    );
}

/// Releasing a disabled dynamic peer whose accepting range is gone
/// de-configures it, so it gets the deleted static peer's final `Stop`
/// before its shutdown (a Hard Reset under the RFC 8538 N bit). An enabled
/// dynamic peer keeps its session and is not released here.
/// Mutation-red: without the final stop, the released peer gets only the
/// shutdown.
#[tokio::test]
async fn a_disabled_dynamic_peer_released_after_range_removal_is_stopped_before_its_shutdown() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let (log_tx, mut log) = mpsc::unbounded_channel();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        1,
        teardown_logging_session(addr, log_tx),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr.dynamic_ranges.clear();
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    let mut got = Vec::new();
    while let Some((_, command, reason)) = log.recv().await {
        got.push((command, reason));
    }
    assert_eq!(got, vec![("deconfigure", None), ("shutdown", None)]);
}

fn exited_session_peer_handle() -> PeerHandle {
    let (commands, receiver) = mpsc::channel(1);
    drop(receiver);
    let task = tokio::spawn(async { Ok(()) });
    PeerHandle::from_parts(commands, task)
}

#[tokio::test]
async fn disable_with_exited_session_records_peer_disabled() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(&mut mgr, addr, exited_session_peer_handle(), false);
    let error = mgr
        .disable_peer(key(addr), None)
        .await
        .expect_err("the session stop cannot be delivered after the task exited");
    match error {
        rustbgpd_api::peer_types::PeerLifecycleError::Internal(message) => assert_eq!(
            message, "peer 10.0.0.2 is disabled, but its session had already ended",
            "the disable failure names the disabled peer"
        ),
        other => panic!("expected an internal disable failure, got {other:?}"),
    }
    assert!(!mgr.peers[&key(addr)].enabled);
    let events = super::query_session_event_history(
        &mgr,
        Some(addr),
        BTreeSet::from([rustbgpd_api::peer_types::SessionLifecycleEventType::PeerDisabled]),
        10,
    )
    .await;
    assert_eq!(
        events.len(),
        1,
        "disabling a peer whose session already exited must still publish PeerDisabled"
    );
}

#[tokio::test]
async fn a_failed_candidate_purge_reports_the_delete_failed_and_drops_its_fence() {
    use rustbgpd_api::peer_types::PeerLifecycleError;

    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer = key(addr);
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(
            addr,
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    attach_test_pending_inbound(&mut mgr, addr, closed_peer_handle(), 2);
    let outcome = mgr
        .purge_reset_for_delete(std::slice::from_ref(&peer))
        .await;
    assert!(matches!(
        outcome.results.as_slice(),
        [Err(PeerLifecycleError::Internal(message))]
            if message.contains("failed to purge-reset pending session")
    ));
    assert!(
        !mgr.retiring_sessions
            .contains_key(&mgr.peers[&peer].session_id()),
        "a failed pending purge clears its retirement fence"
    );
    assert!(!mgr.retiring_sessions.contains_key(&2));
}

#[tokio::test]
async fn outbound_refresher_records_a_failed_refresh_and_continues() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    for host in [3_u8, 4] {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, host));
        insert_test_managed_peer(
            &mut mgr,
            addr,
            fake_peer_handle(
                addr,
                SessionState::Established,
                None,
                Arc::new(FakePeerCounters::default()),
            ),
            false,
        );
    }
    mgr.set_graceful_shutdown(None, true).await.unwrap();
    let Some(RibUpdate::RefreshPeerOutbound { reply, .. }) =
        tokio::time::timeout(Duration::from_secs(10), rib_rx.recv())
            .await
            .expect("first outbound refresh")
    else {
        panic!("expected outbound refresh");
    };
    reply
        .send(Err(rustbgpd_rib::RibCommandError::Internal(
            "forced refresh failed".to_string(),
        )))
        .unwrap();
    let Some(RibUpdate::RefreshPeerOutbound { reply, done, .. }) =
        tokio::time::timeout(Duration::from_secs(10), rib_rx.recv())
            .await
            .expect("second outbound refresh")
    else {
        panic!("expected a second outbound refresh");
    };
    reply.send(Ok(())).unwrap();
    drop(done);
}

#[tokio::test]
async fn detach_peer_for_delete_reports_a_failed_purge_and_keeps_the_peer() {
    use rustbgpd_api::peer_types::PeerLifecycleError;

    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer = key(addr);
    insert_test_managed_peer(&mut mgr, addr, closed_peer_handle(), false);
    let mut replacement = make_config(addr, 65002);
    replacement.discard_path_attributes = std::sync::Arc::from([1_u8]);
    let Err(error) = mgr
        .detach_peer_for_delete(peer.clone(), false, None, false, Some(&replacement), None)
        .await
    else {
        panic!("a failed purge-reset must fail the delete");
    };
    assert!(
        matches!(
            &error,
            PeerLifecycleError::Internal(message)
                if message.contains("failed to purge-reset primary session")
        ),
        "{error:?}"
    );
    assert!(
        mgr.peers.contains_key(&peer),
        "the failed delete keeps the peer"
    );
    assert!(mgr.current_config.neighbors.is_empty());
    assert!(!mgr.detached_registrations.contains_key(&peer));
}

#[tokio::test(start_paused = true)]
async fn restore_max_prefix_latch_does_not_resurrect_cleared_latch() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(
            addr,
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );
    let peer = key(addr);
    let (_, deadline) =
        mgr.test_install_max_prefix_latch(&peer, "max-prefix limit exceeded".to_string(), Some(30));
    assert!(deadline.is_some());
    let captured = mgr.max_prefix_latches[&peer].clone();
    assert!(mgr.remove_max_prefix_latch(&peer).is_some());

    mgr.restore_max_prefix_latch(&peer, Some(captured), false);

    assert!(!mgr.max_prefix_latches.contains_key(&peer));
    assert!(mgr.next_max_prefix_restart_deadline.is_none());
}

#[tokio::test]
async fn apply_peer_reshape_snapshot_reports_ambiguous_compensation() {
    use rustbgpd_api::peer_types::PeerReconfigureError;

    let mut mgr = test_peer_manager();
    let first = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let second = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    mgr.add_peer(make_config(first, 65002)).await.unwrap();
    mgr.add_peer(make_config(second, 65002)).await.unwrap();
    // The first forward reshape succeeds; the second fails before effect;
    // restoring the first then fails too.
    mgr.inject_reconfigure_failures.insert(key(first), 1);
    mgr.inject_reconfigure_failures.insert(key(second), 0);
    let mut first_target = make_config(first, 65002);
    first_target.hold_time = Some(45);
    let mut second_target = make_config(second, 65002);
    second_target.hold_time = Some(45);

    let error = mgr
        .apply_peer_reshape_snapshot(vec![first_target, second_target])
        .await
        .err()
        .expect("a failed prior restore must report the ambiguous reshape");

    assert!(
        matches!(error, PeerReconfigureError::CompensationAmbiguous(_)),
        "{error:?}"
    );
    assert!(error.to_string().contains("rollback failed"), "{error}");
    assert_eq!(mgr.peers[&key(first)].hold_time, Some(45));
    assert_eq!(mgr.peers[&key(second)].hold_time, Some(90));
}

#[tokio::test]
async fn replacement_stop_missing_its_actor_ends_joined_retention() {
    let retained = Box::pin(super::gr_static_reload::bound_import_retention_state()).await;
    let mut mgr = test_peer_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    mgr.rib_tx = rib_tx;
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (commands, mut command_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = command_rx.recv().await {
            if matches!(command, PeerCommand::ShutdownForReplacement { .. }) {
                break;
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(commands, task);
    handle.inherit_retained_connection(&retained);
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let mut replacement = make_config(addr, 65002);
    replacement.description = "replacement".to_string();

    mgr.reconfigure_peer(replacement).await.unwrap();

    let (_, session_id) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rib_rx.recv().await {
                Some(RibUpdate::LateSessionEnd(inner)) => {
                    if let RibUpdate::PeerDown { peer, session_id } = *inner {
                        return (peer, session_id);
                    }
                }
                Some(_) => {}
                None => panic!("the RIB closed before the retained purge"),
            }
        }
    })
    .await
    .expect("the joined retention end reaches the RIB");
    assert_ne!(session_id, 0);
    assert!(mgr.peers.contains_key(&key(addr)));
    assert!(!mgr.detached_registrations.contains_key(&key(addr)));
}

/// A reload that removes one of two neighbors at an address can switch the
/// collector to `refuse` at the same time: the removal comes first.
#[tokio::test]
async fn a_removed_same_address_neighbor_does_not_block_a_refusing_collector() {
    let mut mgr = test_peer_manager();
    for (interface, scope) in [("eth0", 10), ("eth1", 11)] {
        mgr.add_peer(scoped_config(interface, scope)).await.unwrap();
        let neighbor =
            format!("address = \"fe80::1\"\ninterface = \"{interface}\"\nremote_asn = 65002\n");
        (mgr.current_config.neighbors).push(toml::from_str(&neighbor).unwrap());
    }
    let mut candidate = mgr.current_config.clone();
    candidate.bmp = Some(crate::config::BmpConfig {
        sys_name: "speaker".into(),
        sys_descr: String::new(),
        collectors: vec![crate::config::BmpCollector {
            address: "127.0.0.1:11019".into(),
            reconnect_interval: 30,
            monitor: vec![crate::config::BmpMonitorView::RibInPre],
            version: 3,
            on_identity_conflict: crate::config::BmpIdentityConflict::Refuse,
        }],
    });
    let error = mgr.validate_live_shared_addresses(&candidate).unwrap_err();
    assert!(error.contains("bmp_identity_conflict"), "{error}");

    candidate
        .neighbors
        .retain(|neighbor| neighbor.interface.as_deref() != Some("eth0"));
    mgr.validate_live_shared_addresses(&candidate).unwrap();
}

#[tokio::test]
async fn first_bmp_collector_checks_live_scoped_peers_and_last_removal_releases_them() {
    let (queries, _rx) = mpsc::channel(1);
    let mut mgr = test_peer_manager().with_live_bmp(queries);
    mgr.add_peer(scoped_config("eth0", 10)).await.unwrap();
    mgr.add_peer(scoped_config("eth1", 11)).await.unwrap();
    let address = "fe80::1".parse().unwrap();
    let first = scoped_key(address, "eth0");
    let second = scoped_key(address, "eth1");
    let ids = |mgr: &PeerManager| {
        [
            mgr.peers.get(&first).unwrap().session_id(),
            mgr.peers.get(&second).unwrap().session_id(),
        ]
    };
    let before = ids(&mgr);
    mgr.publish_bmp();
    super::bmp_switch::settle(&mut mgr).await;
    assert!(mgr.bmp_runtime.is_none() && mgr.bmp_tx.is_none());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut candidate = mgr.current_config.clone();
    candidate.bmp = Some(crate::config::BmpConfig {
        sys_name: "speaker".into(),
        sys_descr: String::new(),
        collectors: vec![crate::config::BmpCollector {
            address: listener.local_addr().unwrap().to_string(),
            reconnect_interval: 1,
            monitor: vec![crate::config::BmpMonitorView::RibInPre],
            version: 3,
            on_identity_conflict: crate::config::BmpIdentityConflict::Refuse,
        }],
    });
    let error = mgr.validate_live_shared_addresses(&candidate).unwrap_err();
    assert!(
        error.contains("bmp_identity_conflict") && error.contains("eth0") && error.contains("eth1")
    );
    candidate.bmp.as_mut().unwrap().collectors[0].on_identity_conflict =
        crate::config::BmpIdentityConflict::Exclude;
    mgr.validate_live_shared_addresses(&candidate).unwrap();
    let prior = mgr.replace_current_config(candidate);
    assert!(mgr.bmp_runtime.is_none(), "staging must not publish");
    mgr.publish_bmp();
    super::bmp_switch::settle(&mut mgr).await;
    let (_collector, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(mgr.session_bmp_tx(&first).is_some());
    assert!(mgr.session_bmp_tx(&second).is_none());
    mgr.replace_current_config(prior);
    mgr.publish_bmp();
    super::bmp_switch::settle(&mut mgr).await;
    assert!(mgr.bmp_tx.is_none() && mgr.bmp_excluded.is_empty());
    assert_eq!(ids(&mgr), before);
    mgr.shutdown_bmp().await;
}
