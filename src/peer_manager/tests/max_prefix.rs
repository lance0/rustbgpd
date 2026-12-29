use super::*;
use rustbgpd_rib::PeerId;
use rustbgpd_transport::handle::ImportLimits;

mod rollback;

const MISSING_INTERFACE: &str = "test-missing0";

/// Settle one configuration change with `file` as the accepted file.
async fn settle_with_file(
    mgr: &mut PeerManager,
    accepted: &watch::Sender<Arc<crate::config::AcceptedConfigSnapshot>>,
    file: &Config,
    trial: bool,
) -> rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt {
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    let receipt = (mgr.configured_owner_publication(Publication::Begin).await).unwrap();
    if trial {
        mgr.begin_limit_trial();
    }
    accepted.send_replace(crate::config::AcceptedConfigSnapshot::from_config_for_test(
        file.clone(),
    ));
    mgr.configured_owner_publication(Publication::Publish(receipt))
        .await
        .unwrap()
}

/// Commit an unconfirmed change of `[[fib_tables]]` alone with the file
/// `during`, then undo it to the file `after`.
async fn undo_tables(
    mgr: &mut PeerManager,
    accepted: &watch::Sender<Arc<crate::config::AcceptedConfigSnapshot>>,
    during: &Config,
    after: &Config,
) {
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

    for file in [during, after] {
        let receipt = (mgr.configured_owner_publication(Publication::Begin).await).unwrap();
        mgr.stage_transaction_config(during.clone(), TransactionConfigScope::FibTablesOnly)
            .await
            .unwrap();
        accepted.send_replace(crate::config::AcceptedConfigSnapshot::from_config_for_test(
            file.clone(),
        ));
        mgr.finish_snapshot_stage();
        mgr.configured_owner_publication(Publication::Publish(receipt))
            .await
            .unwrap();
    }
}

/// A replacement that fails removes a held neighbor and keeps its hold. The
/// hold lasts while the file has the neighbor and ends with a file without
/// it: at once, or when a transaction on trial is confirmed or undone.
///
/// Red proof: without `end_holds_without_neighbor` the neighbor comes back
/// disabled although a file without it was loaded.
#[tokio::test]
async fn a_hold_after_a_failed_replacement_ends_with_a_file_without_the_neighbor() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Then {
        Corrected,
        OtherChange,
        Without,
        Confirmed,
        /// A stage of `[[fib_tables]]` alone, which has no trial, and its undo.
        TablesUndone,
        Undone {
            to_file_with_it: bool,
        },
    }
    let addr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let peer = scoped_key(addr, MISSING_INTERFACE);
    let global = "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
                  [global.telemetry]\nprometheus_addr = \"127.0.0.1:9179\"\nlog_format = \"json\"\n";
    let without = load_test_config(global);
    let with_it = load_test_config(&format!(
        "{global}[[neighbors]]\naddress = \"fe80::1\"\ninterface = \"{MISSING_INTERFACE}\"\n\
         remote_asn = 65002\n"
    ));
    for crashed in [false, true] {
        for (then, held) in [
            (Then::Corrected, true),
            (Then::OtherChange, true),
            (Then::Without, false),
            (Then::Confirmed, false),
            (Then::TablesUndone, true),
            (
                Then::Undone {
                    to_file_with_it: false,
                },
                false,
            ),
            (
                Then::Undone {
                    to_file_with_it: true,
                },
                true,
            ),
        ] {
            let mut mgr = test_peer_manager();
            let (accepted, accepted_rx) = watch::channel(
                crate::config::AcceptedConfigSnapshot::from_config_for_test(with_it.clone()),
            );
            mgr = mgr.with_accepted_identity(accepted_rx);
            let mut config = make_config(addr, 65002);
            config.interface = Some(MISSING_INTERFACE.to_string());
            config.scope_id = Some(42);
            mgr.add_peer(config.clone()).await.unwrap();
            if crashed {
                while !mgr.session_crash_latched(&peer) {
                    mgr.record_session_crash(&peer, "test");
                }
            } else {
                assert!(mgr.install_max_prefix_latch(peer.clone(), 1, "max-prefix".into(), None));
            }
            // A dynamic peer that is away keeps its unlatched crash count.
            let away = key(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)));
            mgr.record_session_crash(&away, "test");

            let mut refused = config.clone();
            refused.hold_time = Some(30);
            refused.scope_id = None;
            let result = mgr
                .reconcile_peers(Vec::new(), Vec::new(), vec![refused])
                .await;
            assert_eq!(result.failures.len(), 1, "{:?}", result.failures);
            assert!(!mgr.peers.contains_key(&peer));
            settle_with_file(&mut mgr, &accepted, &with_it, false).await;

            match then {
                Then::Corrected => {}
                // An API change of something else saves the same neighbors.
                Then::OtherChange => {
                    settle_with_file(&mut mgr, &accepted, &with_it, false).await;
                }
                Then::Without => {
                    settle_with_file(&mut mgr, &accepted, &without, false).await;
                }
                Then::Confirmed => {
                    let trial = settle_with_file(&mut mgr, &accepted, &without, true).await;
                    assert!(mgr.explicit_enable_hold(&peer).is_some(), "on trial");
                    mgr.finish_limit_trial(trial, false).await;
                }
                Then::TablesUndone => undo_tables(&mut mgr, &accepted, &without, &with_it).await,
                Then::Undone { to_file_with_it } => {
                    let trial = settle_with_file(&mut mgr, &accepted, &without, true).await;
                    let prior = if to_file_with_it { &with_it } else { &without };
                    settle_with_file(&mut mgr, &accepted, prior, false).await;
                    assert!(mgr.explicit_enable_hold(&peer).is_some(), "on trial");
                    Box::pin(mgr.finish_limit_trial(trial, true)).await;
                }
            }
            let result = mgr
                .reconcile_peers(vec![config], Vec::new(), Vec::new())
                .await;
            assert!(result.failures.is_empty(), "{:?}", result.failures);
            assert_eq!(
                mgr.peers[&peer].enabled, !held,
                "{then:?}, crashed {crashed}"
            );
            assert!(mgr.session_crash_error(&away).is_some(), "{then:?}");
        }
    }
}

/// Load-bearing timed-restart proof: removing the run-loop sleep, using
/// `>=` one second early, extending on a duplicate terminal notice, or leaving
/// the latch armed after success makes one of the exact count/deadline/status
/// assertions fail.
#[tokio::test(start_paused = true)]
async fn max_prefix_restart_fires_at_exact_first_deadline_once() {
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(16);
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
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 70));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
    );
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(30);
    assert!(mgr.install_max_prefix_latch(
        key(addr),
        1,
        "max-prefix limit exceeded: 501 accepted, bound 500".to_string(),
        Some(30),
    ));

    tokio::time::advance(Duration::from_secs(10)).await;
    let info = mgr.get_peer_info(&key(addr)).await.unwrap();
    assert_eq!(info.max_prefix_action, "restart");
    assert_eq!(info.max_prefix_restart_seconds, Some(30));
    assert_eq!(info.max_prefix_restart_remaining_millis, Some(20_000));
    assert!(!mgr.install_max_prefix_latch(
        key(addr),
        2,
        "duplicate terminal notice".to_string(),
        Some(30),
    ));

    let task = tokio::spawn(mgr.run());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(19)).await;
    tokio::task::yield_now().await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);

    tokio::time::advance(Duration::from_secs(1)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);

    let (reply, response) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply })
        .await
        .unwrap();
    let peers = response.await.unwrap();
    assert!(peers[0].enabled);
    assert_eq!(peers[0].max_prefix_action, "restart");
    assert_eq!(peers[0].max_prefix_restart_remaining_millis, None);
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    task.await.unwrap();
}

/// Load-bearing re-arm proof: after the first automatic restart, a second
/// terminal max-prefix notification must create one fresh hold-down. Failing
/// to remove the consumed latch suppresses the second incident; reusing its
/// deadline fires early; retaining either deadline adds extra Start attempts.
#[tokio::test(start_paused = true)]
async fn post_restart_second_breach_gets_one_fresh_hold_down() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 74));
    let counters = Arc::new(FakePeerCounters::default());
    let handle = max_prefix_on_command_peer_handle(
        addr,
        1,
        rustbgpd_transport::SessionRole::Primary,
        MaxPrefixTrigger::StartTwice,
        mgr.session_notify_tx.clone(),
        counters.clone(),
    );
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    mgr.peers
        .get_mut(&key(addr))
        .unwrap()
        .max_prefix_restart_seconds = Some(30);

    mgr.peers[&key(addr)].handle().start().await.unwrap();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    mgr.drain_ready_session_notifications(None).await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    let first_generation = mgr.max_prefix_latches[&key(addr)].generation;

    tokio::time::advance(Duration::from_secs(30)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    mgr.drain_ready_session_notifications(None).await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 2);
    let second = &mgr.max_prefix_latches[&key(addr)];
    assert_ne!(second.generation, first_generation);
    assert_eq!(
        second.deadline.unwrap() - tokio::time::Instant::now(),
        Duration::from_secs(30),
        "the second incident must own a full fresh hold-down"
    );

    tokio::time::advance(Duration::from_secs(29)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    mgr.drain_ready_session_notifications(None).await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 3);
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr)));
    tokio::time::advance(Duration::from_secs(31)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 3);
}

/// Load-bearing explicit-disable race proof: removing the pre-await deadline
/// invalidation lets the due handler send Start after the operator's Stop.
#[tokio::test(start_paused = true)]
async fn explicit_disable_consumes_pending_max_prefix_restart() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 71));
    let counters = Arc::new(FakePeerCounters::default());
    let handle = max_prefix_on_command_peer_handle(
        addr,
        1,
        rustbgpd_transport::SessionRole::Primary,
        MaxPrefixTrigger::CollisionDump,
        mgr.session_notify_tx.clone(),
        counters.clone(),
    );
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 1, "max-prefix".to_string(), Some(30));

    mgr.disable_peer(key(addr), None).await.unwrap();
    assert!(
        mgr.max_prefix_latches
            .get(&key(addr))
            .is_some_and(|latch| latch.deadline.is_none())
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    mgr.handle_due_max_prefix_restarts().await;
    tokio::task::yield_now().await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 1);
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    assert!(!mgr.peers.get(&key(addr)).unwrap().enabled);
}

/// A disabled session that has not taken its stop yet can still breach. The
/// peer latches without a countdown that would start it again.
#[tokio::test(start_paused = true)]
async fn breach_after_an_explicit_disable_arms_no_restart() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 74));
    let counters = Arc::new(FakePeerCounters::default());
    let handle = fake_peer_handle(addr, SessionState::Established, None, counters.clone());
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.max_prefix_restart_seconds = Some(30);

    mgr.disable_peer(key(addr), None).await.unwrap();
    mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: addr,
        count: 501,
        bound: 500,
        family: Some((Afi::Ipv4, Safi::Unicast)),
        received: false,
        path_limit: false,
    })
    .await;
    assert!(mgr.max_prefix_latches[&key(addr)].deadline.is_none());
    tokio::time::advance(Duration::from_secs(31)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(addr)].enabled);
}

/// Load-bearing dynamic-range fence: deleting the accepting range must remove
/// remaining-time visibility immediately. Omitting delete-time invalidation
/// leaves the old deadline armed and this assertion red.
#[tokio::test(start_paused = true)]
async fn dynamic_range_removal_invalidates_max_prefix_restart() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 72));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        72,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr.peers
        .get_mut(&key(addr))
        .unwrap()
        .max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 72, "max-prefix".to_string(), Some(30));

    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    let latch = mgr.max_prefix_latches.get(&key(addr)).unwrap();
    assert!(latch.deadline.is_none());
    let info = mgr.get_peer_info(&key(addr)).await.unwrap();
    assert_eq!(info.max_prefix_action, "shutdown");
    assert_eq!(info.max_prefix_restart_remaining_millis, None);
    tokio::time::advance(Duration::from_secs(31)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
}

/// Load-bearing single-attempt proof: retaining the deadline after a failed
/// Start turns the feature into an unbounded retry loop; clearing the latch
/// entirely weakens fail-closed recovery. Omitting failure replacement leaves
/// the stale breach text instead of the exact recovery action.
#[tokio::test(start_paused = true)]
async fn failed_max_prefix_restart_becomes_indefinite_shutdown() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 73));
    let (commands, receiver) = mpsc::channel(1);
    drop(receiver);
    let task = tokio::spawn(async { Ok(()) });
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(commands, task),
        false,
    );
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(1);
    mgr.install_max_prefix_latch(key(addr), 1, "max-prefix".to_string(), Some(1));

    tokio::time::advance(Duration::from_secs(1)).await;
    mgr.handle_due_max_prefix_restarts().await;
    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert!(!managed.enabled);
    let latch = mgr.max_prefix_latches.get(&key(addr)).unwrap();
    assert!(latch.deadline.is_none());
    assert_eq!(
        latch.error,
        "automatic max-prefix restart failed: session task exited; peer remains disabled; run 'rbgp neighbor 10.0.0.73 enable' to retry"
    );
    let info = mgr.get_peer_info(&key(addr)).await.unwrap();
    assert_eq!(info.max_prefix_action, "shutdown");
    assert_eq!(info.max_prefix_restart_remaining_millis, None);
    tokio::time::advance(Duration::from_secs(10)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(mgr.max_prefix_latches[&key(addr)].deadline.is_none());
}

fn full_max_prefix_restart_channel(release_after: Option<Duration>) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (commands, mut receiver) = mpsc::channel(1);
    commands
        .try_send(PeerCommand::Start)
        .expect("pre-fill the automatic-restart command channel");
    let task = tokio::spawn(async move {
        if let Some(delay) = release_after {
            tokio::time::sleep(delay).await;
            let _ = receiver.recv().await;
        }
        std::future::pending::<Result<(), rustbgpd_transport::TransportError>>().await
    });
    PeerHandle::from_parts(commands, task)
}

/// Load-bearing aggregate-restart proof:
/// - sequential per-peer waits make the handler exceed the exact 500 ms bound;
/// - bypassing `await_with_readiness` leaves the queued probe unanswered at 150 ms;
/// - applying futures in completion order publishes the high peer before the low peer;
/// - retaining the breach text instead of the delivery failure breaks the exact recovery error.
#[tokio::test(start_paused = true)]
async fn due_max_prefix_restarts_share_one_readiness_serving_deadline() {
    use rustbgpd_api::peer_types::PeerManagerReadinessQuery;

    let low = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 80));
    let middle = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 81));
    let high = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 82));
    let (_commands_tx, commands_rx) = mpsc::channel(4);
    let (rib_tx, _rib_rx) = mpsc::channel(4);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let mut mgr = PeerManager::new(
        commands_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    for (address, release_after) in [
        (low, Some(Duration::from_millis(300))),
        (middle, None),
        (high, Some(Duration::from_millis(100))),
    ] {
        insert_test_managed_peer(
            &mut mgr,
            address,
            full_max_prefix_restart_channel(release_after),
            false,
        );
        let managed = mgr.peers.get_mut(&key(address)).unwrap();
        managed.enabled = false;
        managed.max_prefix_restart_seconds = Some(1);
        assert!(mgr.install_max_prefix_latch(
            key(address),
            1,
            format!("stale max-prefix breach for {address}"),
            Some(0),
        ));
    }

    let mut events = mgr.session_events_tx.subscribe();
    let (readiness_reply, readiness_response) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::ActivePeers {
            reply: readiness_reply,
        })
        .await
        .unwrap();
    let started = tokio::time::Instant::now();
    let readiness = tokio::spawn(async move {
        let active = readiness_response.await.unwrap();
        (tokio::time::Instant::now(), active)
    });
    let handler = tokio::spawn(async move {
        mgr.handle_due_max_prefix_restarts().await;
        mgr
    });
    tokio::task::yield_now().await;

    // Check inside the 200 ms readiness contract, while every restart still
    // waits on its full channel.
    tokio::time::advance(Duration::from_millis(150)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert!(readiness.is_finished());
    let (readiness_at, active) = readiness.await.unwrap();
    assert_eq!(active, 0, "no test session publishes Established");
    assert!(readiness_at - started < Duration::from_millis(200));

    tokio::time::advance(Duration::from_millis(150)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(199)).await;
    tokio::task::yield_now().await;
    assert!(!handler.is_finished());
    tokio::time::advance(Duration::from_millis(1)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert!(handler.is_finished());
    let mgr = handler.await.unwrap();
    assert_eq!(
        tokio::time::Instant::now() - started,
        Duration::from_millis(500)
    );

    let enabled: Vec<IpAddr> = std::iter::from_fn(|| events.try_recv().ok())
        .filter_map(|event| match event.as_ref() {
            SessionEvent::Lifecycle(event)
                if event.event_type == SessionLifecycleEventType::PeerEnabled =>
            {
                Some(event.peer)
            }
            _ => None,
        })
        .collect();
    assert_eq!(enabled, vec![low, high]);
    assert!(mgr.peers[&key(low)].enabled);
    assert!(!mgr.peers[&key(middle)].enabled);
    assert!(mgr.peers[&key(high)].enabled);
    assert_eq!(mgr.max_prefix_latches[&key(middle)].deadline, None);
    assert_eq!(
        mgr.max_prefix_latches[&key(middle)].error,
        "automatic max-prefix restart failed: start timed out after 500ms; peer remains disabled; run 'rbgp neighbor 10.0.0.81 enable' to retry"
    );
}

/// A full session channel whose receiver the test drains itself, so it can
/// free the slot at an exact point relative to the restart deadline.
fn straddling_restart_channel() -> (PeerHandle, mpsc::Receiver<rustbgpd_transport::PeerCommand>) {
    use rustbgpd_transport::PeerCommand;

    let (commands, receiver) = mpsc::channel(1);
    commands
        .try_send(PeerCommand::CollisionDump)
        .expect("pre-fill the straddling command channel");
    let task = tokio::spawn(std::future::pending());
    (PeerHandle::from_parts(commands, task), receiver)
}

/// Load-bearing expired-deadline proof: the deadline timer fires and the
/// session channel gains room before the restart future is next polled.
/// Replacing the biased deadline-first select with `timeout_at` lets the
/// newly writable send win, enabling the peer and delivering a late `Start`.
#[tokio::test(start_paused = true)]
async fn readiness_straddle_cannot_accept_a_late_max_prefix_start() {
    use rustbgpd_api::peer_types::PeerManagerReadinessQuery;

    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 83));
    let (readiness_tx, readiness_rx) = mpsc::channel(2);
    let mut mgr = test_peer_manager().with_readiness_queries(readiness_rx);
    let (handle, mut session_rx) = straddling_restart_channel();
    insert_test_managed_peer(&mut mgr, address, handle, false);
    let managed = mgr.peers.get_mut(&key(address)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(1);
    mgr.install_max_prefix_latch(key(address), 1, "stale breach".to_string(), Some(0));

    let started = tokio::time::Instant::now();
    let handler = tokio::spawn(async move {
        mgr.handle_due_max_prefix_restarts().await;
        mgr
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(450)).await;
    let (ping_reply, ping_response) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::Ping { reply: ping_reply })
        .await
        .unwrap();
    tokio::time::timeout(
        rustbgpd_api::health_probe::CORE_READINESS_DEADLINE,
        ping_response,
    )
    .await
    .expect("readiness is served while the restart waits")
    .unwrap();
    assert!(!handler.is_finished());

    // This task wakes from the same timer tick as the restart deadline and,
    // as the runtime's main future, runs before the handler: the slot frees
    // after the deadline fired but before the restart future observes it.
    tokio::time::sleep_until(started + Duration::from_millis(500)).await;
    assert!(matches!(
        session_rx.try_recv(),
        Ok(rustbgpd_transport::PeerCommand::CollisionDump)
    ));
    let mgr = handler.await.unwrap();

    assert_eq!(
        tokio::time::Instant::now() - started,
        Duration::from_millis(500)
    );
    assert!(
        session_rx.try_recv().is_err(),
        "no Start may be delivered after the deadline"
    );
    assert!(!mgr.peers[&key(address)].enabled);
    assert!(
        mgr.max_prefix_latches[&key(address)]
            .error
            .contains("start timed out after 500ms")
    );
}

/// Load-bearing ownership/lifecycle proof:
///
/// - matching by immutable `SessionRole` rejects a promoted candidate's latch;
/// - failing to Stop the current owner can leave a rearmed session live;
/// - dynamic `BackToIdle` auto-removal drops the disabled/latch state;
/// - consulting only the session's stale `last_error` hides the manager-owned
///   max-prefix cause; and
/// - failing to clear on explicit enable leaves the peer permanently latched.
#[expect(
    clippy::too_many_lines,
    reason = "one ordered promotion, latch, idle, and explicit-enable sequence against a single manager"
)]
#[tokio::test]
async fn promoted_dynamic_max_prefix_latch_survives_idle_until_explicit_enable() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 32));
    let counters = Arc::new(FakePeerCounters::default());
    let task_counters = counters.clone();
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            let command = crate::peer_manager::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Idle,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: addr,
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
                        last_error: "stale TCP connect error".to_string(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::Stop { .. } => {
                    task_counters.stop.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer_with_asn(
        &mut mgr,
        addr,
        65002,
        PeerHandle::from_parts(session_tx, task),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().is_dynamic = true;
    mgr.dynamic_peer_count = 1;
    admit_test_dynamic_peer(&mut mgr, &key(addr));

    mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
        session_id: 1,
        // A promoted inbound task keeps its candidate role while owning session 1.
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr: addr,
        count: 501,
        bound: 500,
        family: Some((Afi::Ipv4, Safi::Unicast)),
        received: false,
        path_limit: false,
    })
    .await;
    assert!(!mgr.peers.get(&key(addr)).unwrap().enabled);
    wait_counter(&counters.stop, 1).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 1);

    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr: addr,
    })
    .await;
    assert!(mgr.peers.contains_key(&key(addr)));
    assert_eq!(mgr.dynamic_peer_count, 1);
    let info = mgr.get_peer_info(&key(addr)).await.unwrap();
    assert_eq!(
        info.last_error,
        "max-prefix limit exceeded for Ipv4/Unicast: 501 accepted, bound 500"
    );
    assert_eq!(
        mgr.list_peers().await[0].last_error,
        "max-prefix limit exceeded for Ipv4/Unicast: 501 accepted, bound 500",
        "list and targeted snapshots must both prefer the manager-owned latch"
    );

    mgr.enable_peer(key(addr)).await.unwrap();
    assert!(mgr.peers.get(&key(addr)).unwrap().enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr)));
    assert_eq!(
        mgr.get_peer_info(&key(addr)).await.unwrap().last_error,
        "stale TCP connect error",
        "explicit enable must remove the manager-owned override"
    );
}

/// Removing the session-id ownership check lets a delayed latch from a
/// superseded generation disable the replacement session.
#[tokio::test]
async fn stale_max_prefix_generation_cannot_latch_replacement() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 33));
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
    mgr.session_index.insert(99, key(addr));

    mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
        session_id: 99,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: addr,
        count: 501,
        bound: 500,
        family: None,
        received: false,
        path_limit: false,
    })
    .await;

    assert!(mgr.peers.get(&key(addr)).unwrap().enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr)));
}

/// Removing the pending-candidate drain lets `BackToIdle` promote a sibling
/// connection immediately after the primary exceeded max-prefix.
#[tokio::test]
async fn primary_max_prefix_breach_drains_pending_collision_candidate() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 34));
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Established, None, primary.clone()),
        false,
    );
    let candidate = Arc::new(FakePeerCounters::default());
    mgr.peers.get_mut(&key(addr)).unwrap().pending_inbound = Some(PendingInbound {
        recovery_reset: None,
        restart_reconnect: false,
        handle: fake_peer_handle(addr, SessionState::OpenConfirm, None, candidate.clone()),
        session_id: 2,
    });
    mgr.register_session(2, &key(addr));

    mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: addr,
        count: 501,
        bound: 500,
        family: None,
        received: false,
        path_limit: false,
    })
    .await;

    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert_eq!(primary.stop.load(Ordering::SeqCst), 1);
    assert_eq!(candidate.shutdown.load(Ordering::SeqCst), 1);
    assert!(mgr.peer_key_for_session(2).is_none());
}

/// `MaxPrefixExceeded` and `BackToIdle` share one FIFO lossless channel. Removing
/// that ordering (or handling `BackToIdle` first) auto-removes this dynamic peer
/// or promotes its candidate before the shutdown latch is installed.
#[tokio::test]
async fn peer_presence_retained_max_prefix_emits_no_removed() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 37));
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
    let candidate = Arc::new(FakePeerCounters::default());
    let managed = mgr.peers.get_mut(&key(addr)).unwrap();
    managed.is_dynamic = true;
    managed.pending_inbound = Some(PendingInbound {
        recovery_reset: None,
        restart_reconnect: false,
        handle: fake_peer_handle(addr, SessionState::OpenConfirm, None, candidate.clone()),
        session_id: 2,
    });
    mgr.register_session(2, &key(addr));
    mgr.dynamic_peer_count = 1;
    mgr.session_notify_tx
        .send(SessionNotification::MaxPrefixExceeded {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: addr,
            count: 501,
            bound: 500,
            family: None,
            received: false,
            path_limit: false,
        })
        .unwrap();
    mgr.session_notify_tx
        .send(SessionNotification::BackToIdle {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: addr,
        })
        .unwrap();

    mgr.drain_ready_session_notifications(None).await;

    let managed = mgr
        .peers
        .get(&key(addr))
        .expect("latched dynamic peer retained");
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
    assert_eq!(candidate.shutdown.load(Ordering::SeqCst), 1);
    let removed = query_session_event_history(
        &mgr,
        Some(addr),
        [SessionLifecycleEventType::PeerRemoved]
            .into_iter()
            .collect(),
        0,
    )
    .await;
    assert_eq!(removed.len(), 0);
}

/// A candidate-owned breach is fail-closed for the whole peer. Removing the
/// unconditional current-primary Stop leaves the sibling Established; removing the
/// candidate drain leaves the breaching sibling registered.
#[tokio::test]
async fn pending_candidate_max_prefix_breach_stops_primary_and_drains_candidate() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 35));
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::Established, None, primary.clone()),
        false,
    );
    let candidate = Arc::new(FakePeerCounters::default());
    mgr.peers.get_mut(&key(addr)).unwrap().pending_inbound = Some(PendingInbound {
        recovery_reset: None,
        restart_reconnect: false,
        handle: fake_peer_handle(addr, SessionState::OpenConfirm, None, candidate.clone()),
        session_id: 2,
    });
    mgr.register_session(2, &key(addr));

    mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
        session_id: 2,
        role: rustbgpd_transport::SessionRole::InboundCandidate,
        peer_addr: addr,
        count: 501,
        bound: 500,
        family: Some((Afi::Ipv4, Safi::Unicast)),
        received: false,
        path_limit: false,
    })
    .await;

    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert_eq!(primary.stop.load(Ordering::SeqCst), 1);
    assert_eq!(candidate.shutdown.load(Ordering::SeqCst), 1);
    assert!(mgr.peer_key_for_session(2).is_none());
}

/// Load-bearing cross-lane proof: `EnablePeer` starts the session first and
/// that Start triggers the terminal signal. Removing the unconditional primary
/// Stop leaves the peer reported disabled but still live after Start.
#[tokio::test]
async fn max_prefix_after_enable_start_stops_and_latches_primary() {
    let (tx, rx) = mpsc::channel(16);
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
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 38));
    let counters = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        max_prefix_on_command_peer_handle(
            addr,
            1,
            rustbgpd_transport::SessionRole::Primary,
            MaxPrefixTrigger::Start,
            notify_tx,
            counters.clone(),
        ),
        false,
    );
    let manager = tokio::spawn(mgr.run());

    let (reply, result) = oneshot::channel();
    tx.send(PeerManagerCommand::EnablePeer {
        peer: key(addr),
        reply,
    })
    .await
    .unwrap();
    result.await.unwrap().unwrap();
    wait_counter(&counters.start, 1).await;
    wait_counter(&counters.stop, 1).await;

    let (reply, result) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply })
        .await
        .unwrap();
    let peers = result.await.unwrap();
    assert_eq!(peers.len(), 1);
    assert!(peers[0].last_error.contains("max-prefix limit exceeded"));

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager.await.unwrap();
}

/// Load-bearing retirement proof: the old actor emits max-prefix only while
/// processing reconcile's Shutdown. Removing the retirement tombstone or the
/// latch-aware re-add starts the replacement enabled and loses the cause.
#[tokio::test]
async fn reconcile_preserves_max_prefix_emitted_during_old_actor_shutdown() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 39));
    let counters = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        max_prefix_on_command_peer_handle(
            addr,
            1,
            rustbgpd_transport::SessionRole::Primary,
            MaxPrefixTrigger::Shutdown,
            notify_tx,
            counters.clone(),
        ),
        false,
    );
    mgr.next_session_id = 2;
    let mut changed = make_config(addr, 65002);
    changed.description = "replacement".to_string();

    let result = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![changed])
        .await;

    assert!(result.failures.is_empty(), "{:?}", result.failures);
    assert_eq!(
        result.authority,
        rustbgpd_api::peer_types::PeerReconcileAuthority::Known
    );
    assert_eq!(
        result.effects,
        vec![rustbgpd_api::peer_types::PeerReconcileEffect::Replaced(
            key(addr)
        )]
    );
    assert_eq!(counters.shutdown.load(Ordering::SeqCst), 1);
    let managed = mgr.peers.get(&key(addr)).expect("replacement peer");
    assert_ne!(managed.session_id(), 1);
    assert!(!managed.enabled);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
    assert!(mgr.retiring_sessions.is_empty());
    assert!(mgr.peer_key_for_session(1).is_none());
}

/// Load-bearing local-wins proof: `OpenReceived` is handled first and the
/// losing candidate emits max-prefix only while consuming `CollisionDump`.
/// Unregister-before-join discards that terminal signal and leaves the primary.
#[tokio::test]
async fn local_wins_collision_preserves_candidate_terminal_breach() {
    let mut mgr = test_peer_manager();
    mgr.router_id = Ipv4Addr::new(10, 0, 0, 10);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 40));
    let primary = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(addr, SessionState::OpenConfirm, None, primary.clone()),
        false,
    );
    let candidate = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    attach_test_pending_inbound(
        &mut mgr,
        addr,
        max_prefix_on_command_peer_handle(
            addr,
            2,
            rustbgpd_transport::SessionRole::InboundCandidate,
            MaxPrefixTrigger::CollisionDump,
            notify_tx,
            candidate.clone(),
        ),
        2,
    );
    mgr.session_notify_tx
        .send(SessionNotification::OpenReceived {
            session_id: 2,
            role: rustbgpd_transport::SessionRole::InboundCandidate,
            peer_addr: addr,
            remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
            peer_asn: 65002,
            graceful_restart: false,
        })
        .unwrap();

    mgr.drain_ready_session_notifications(None).await;
    wait_counter(&primary.stop, 1).await;

    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert_eq!(managed.session_id(), 1);
    assert_eq!(candidate.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(primary.stop.load(Ordering::SeqCst), 1);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
    assert!(mgr.retiring_sessions.is_empty());
    assert!(mgr.peer_key_for_session(2).is_none());
}

/// Load-bearing remote-wins proof: after candidate promotion, the retiring old
/// primary emits max-prefix while consuming `CollisionDump`. Removing its
/// tombstone leaves the promoted candidate live and enabled.
#[tokio::test]
async fn remote_wins_collision_preserves_old_primary_terminal_breach() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 41));
    let primary = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        max_prefix_on_command_peer_handle(
            addr,
            1,
            rustbgpd_transport::SessionRole::Primary,
            MaxPrefixTrigger::CollisionDump,
            notify_tx,
            primary.clone(),
        ),
        false,
    );
    let candidate = Arc::new(FakePeerCounters::default());
    attach_test_pending_inbound(
        &mut mgr,
        addr,
        fake_peer_handle(
            addr,
            SessionState::OpenConfirm,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            candidate.clone(),
        ),
        2,
    );
    mgr.session_notify_tx
        .send(SessionNotification::OpenReceived {
            session_id: 2,
            role: rustbgpd_transport::SessionRole::InboundCandidate,
            peer_addr: addr,
            remote_router_id: Ipv4Addr::new(10, 0, 0, 2),
            peer_asn: 65002,
            graceful_restart: false,
        })
        .unwrap();

    mgr.drain_ready_session_notifications(None).await;
    wait_counter(&candidate.stop, 1).await;

    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert_eq!(managed.session_id(), 2);
    assert_eq!(primary.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(candidate.stop.load(Ordering::SeqCst), 1);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
    assert!(mgr.retiring_sessions.is_empty());
    assert!(mgr.peer_key_for_session(1).is_none());
    assert_eq!(mgr.peer_key_for_session(2), Some(key(addr)));
    assert_eq!(
        peer_identity_gauge(&mgr.metrics, "bgp_peer_admin_enabled", "10.0.0.41", ""),
        Some(0.0)
    );
}

/// Load-bearing Idle replacement proof: the old primary emits max-prefix only
/// from Shutdown. Removing retirement ownership starts the new inbound actor
/// and loses the terminal latch.
#[tokio::test]
async fn inbound_replace_preserves_old_primary_terminal_breach() {
    let mut mgr = test_peer_manager();
    mgr.next_session_id = 2;
    let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let old = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        max_prefix_on_command_peer_handle(
            addr,
            1,
            rustbgpd_transport::SessionRole::Primary,
            MaxPrefixTrigger::CollisionDump,
            notify_tx,
            old.clone(),
        ),
        false,
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (stream, _) = listener.accept().await.unwrap();
    let client = client.await.unwrap();

    mgr.replace_with_inbound(
        key(addr),
        stream,
        None,
        rustbgpd_transport::TcpAoRotationGeneration::STARTUP,
        0,
    )
    .await;

    assert_eq!(old.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(old.shutdown.load(Ordering::SeqCst), 0);
    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert_eq!(managed.session_id(), 2);
    assert!(!managed.enabled);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
    assert!(mgr.retiring_sessions.is_empty());
    assert!(mgr.peer_key_for_session(1).is_none());
    assert_eq!(mgr.peer_key_for_session(2), Some(key(addr)));

    drop(client);
    let managed = mgr.peers.remove(&key(addr)).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// Load-bearing dynamic-retirement proof: the actor emits max-prefix only from
/// Shutdown after an older `BackToIdle` was queued. Removing the retirement
/// barrier auto-removes the peer and leaves no explicit-Enable recovery target;
/// decrementing or refreshing the slot on the retained branch loses its
/// process-global capacity ownership.
#[tokio::test]
async fn dynamic_back_to_idle_retains_recovery_target_for_late_terminal_breach() {
    let mut mgr = test_peer_manager();
    mgr.next_session_id = 2;
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42));
    let old = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        max_prefix_on_command_peer_handle(
            addr,
            1,
            rustbgpd_transport::SessionRole::Primary,
            MaxPrefixTrigger::Shutdown,
            notify_tx,
            old.clone(),
        ),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().is_dynamic = true;
    mgr.dynamic_peer_count = 1;
    admit_test_dynamic_peer(&mut mgr, &key(addr));
    mgr.refresh_dynamic_neighbor_capacity_metrics();
    assert_dynamic_neighbor_capacity(&mgr.metrics, 1.0, 100.0, 99.0, 0.0);
    mgr.session_notify_tx
        .send(SessionNotification::BackToIdle {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: addr,
        })
        .unwrap();

    mgr.drain_ready_session_notifications(None).await;

    assert_eq!(old.shutdown.load(Ordering::SeqCst), 1);
    let managed = mgr.peers.get(&key(addr)).expect("disabled recovery target");
    assert_eq!(managed.session_id(), 2);
    assert!(managed.is_dynamic);
    assert!(!managed.enabled);
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert!(mgr.max_prefix_latches.contains_key(&key(addr)));
    assert!(mgr.retiring_sessions.is_empty());
    assert!(mgr.peer_key_for_session(1).is_none());
    assert_eq!(mgr.peer_key_for_session(2), Some(key(addr)));
    assert_dynamic_neighbor_capacity(&mgr.metrics, 1.0, 100.0, 99.0, 0.0);

    mgr.enable_peer(key(addr)).await.unwrap();
    assert!(mgr.peers.get(&key(addr)).unwrap().enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr)));
    let managed = mgr.peers.remove(&key(addr)).unwrap();
    managed.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// Load-bearing fail-closed recovery proof: a wedged, full primary command
/// channel makes Stop time out. Removing abort/rebuild leaves the stale generation owned,
/// omits `PeerDown`, and makes explicit Enable fail with `SessionExited`.
#[tokio::test(start_paused = true)]
async fn pending_breach_rebuilds_unstoppable_primary_for_explicit_recovery() {
    let (_tx, rx) = mpsc::channel(16);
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
    let addr = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 36)));
    let aborted = Arc::new(AtomicU32::new(0));
    let cancel_notify = Arc::new(Notify::new());
    insert_test_managed_peer(
        &mut mgr,
        addr.addr(),
        stalled_shutdown_peer_handle_with_notify(aborted.clone(), Some(cancel_notify.clone()))
            .await,
        false,
    );
    let candidate = Arc::new(FakePeerCounters::default());
    mgr.peers
        .get_mut(&key(addr.addr()))
        .unwrap()
        .pending_inbound = Some(PendingInbound {
        recovery_reset: None,
        restart_reconnect: false,
        handle: fake_peer_handle(
            addr.addr(),
            SessionState::OpenConfirm,
            None,
            candidate.clone(),
        ),
        session_id: 2,
    });
    mgr.register_session(2, &key(addr.addr()));
    mgr.next_session_id = 3;

    rib_tx
        .send(RibUpdate::PeerDown {
            peer: addr,
            session_id: 999,
        })
        .await
        .unwrap();
    let cancel_observed = aborted.clone();
    let drain_after_cancel = tokio::spawn(async move {
        cancel_notify.notified().await;
        assert_eq!(
            cancel_observed.load(Ordering::SeqCst),
            1,
            "RIB capacity must remain blocked until actor cancellation completes"
        );
        let _seed = rib_rx.recv().await.expect("seeded RIB update");
        rib_rx.recv().await.expect("old-generation RIB fence")
    });

    tokio::time::timeout(
        PEER_LIFECYCLE_COMMAND_TIMEOUT * 3,
        mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
            session_id: 2,
            role: rustbgpd_transport::SessionRole::InboundCandidate,
            peer_addr: addr.addr(),
            count: 501,
            bound: 500,
            family: None,
            received: false,
            path_limit: false,
        }),
    )
    .await
    .expect("cancellation must precede the capacity-blocked RIB fence");

    let RibUpdate::PeerDown { peer, session_id } = drain_after_cancel.await.unwrap() else {
        panic!("aborted primary must be fenced in the RIB");
    };
    assert_eq!(peer, addr);
    assert_eq!(session_id, 1);
    let managed = mgr.peers.get(&key(addr.addr())).unwrap();
    assert_eq!(managed.session_id(), 3);
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert!(mgr.peer_key_for_session(1).is_none());
    assert_eq!(mgr.peer_key_for_session(3), Some(key(addr.addr())));
    assert_eq!(candidate.shutdown.load(Ordering::SeqCst), 1);
    mgr.enable_peer(key(addr.addr())).await.unwrap();
    assert!(mgr.peers.get(&key(addr.addr())).unwrap().enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(addr.addr())));
}

/// Load-bearing latch-gauge proof: `bgp_max_prefix_latched` follows the
/// manager latch through its whole life. Dropping the install publish leaves
/// the breach at 0; dropping the latch-map read from the seed re-adds a
/// latched peer at 0; dropping the clear on explicit enable or on a
/// successful timed restart leaves the recovered peer at 1 (the strict-BFD
/// expiry clear is pinned in the BFD tests). A duplicate
/// terminal notice must not move it.
#[tokio::test(start_paused = true)]
async fn max_prefix_latched_gauge_follows_latch_until_enable_or_timed_restart() {
    let mut mgr = test_peer_manager();
    let enabled_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 90));
    let restarted_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 91));
    let mut counters = Vec::new();
    for (session_id, addr) in [(1, enabled_addr), (2, restarted_addr)] {
        let peer_counters = Arc::new(FakePeerCounters::default());
        let handle = max_prefix_on_command_peer_handle(
            addr,
            session_id,
            rustbgpd_transport::SessionRole::Primary,
            MaxPrefixTrigger::Start,
            mgr.session_notify_tx.clone(),
            peer_counters.clone(),
        );
        insert_test_managed_peer(&mut mgr, addr, handle, false);
        assert_eq!(mgr.peers[&key(addr)].session_id(), session_id);
        mgr.seed_peer_truth_metrics(&key(addr), true, &ImportLimits::default());
        counters.push(peer_counters);
    }
    mgr.peers
        .get_mut(&key(restarted_addr))
        .unwrap()
        .max_prefix_restart_seconds = Some(30);
    let latched = |mgr: &PeerManager, peer: &str| {
        peer_identity_gauge(&mgr.metrics, "bgp_max_prefix_latched", peer, "")
    };
    assert_eq!(latched(&mgr, "10.0.0.90"), Some(0.0));
    assert_eq!(latched(&mgr, "10.0.0.91"), Some(0.0));

    // The first Start makes each fake session report a terminal breach.
    for addr in [enabled_addr, restarted_addr] {
        mgr.peers[&key(addr)].handle().start().await.unwrap();
    }
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    mgr.drain_ready_session_notifications(None).await;
    for peer in ["10.0.0.90", "10.0.0.91"] {
        assert_eq!(latched(&mgr, peer), Some(1.0), "{peer} latched");
        assert_eq!(
            peer_identity_gauge(&mgr.metrics, "bgp_peer_admin_enabled", peer, ""),
            Some(0.0)
        );
    }

    let generation = mgr.max_prefix_latches[&key(enabled_addr)].generation;
    mgr.session_notify_tx
        .send(SessionNotification::MaxPrefixExceeded {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: enabled_addr,
            count: 502,
            bound: 500,
            family: None,
            received: false,
            path_limit: false,
        })
        .unwrap();
    mgr.drain_ready_session_notifications(None).await;
    assert_eq!(
        mgr.max_prefix_latches[&key(enabled_addr)].generation,
        generation
    );
    assert_eq!(latched(&mgr, "10.0.0.90"), Some(1.0));

    // A re-added latched peer is seeded from the latch map, not as healthy.
    mgr.metrics.reap_peer_identity_series("10.0.0.90", "");
    mgr.seed_peer_truth_metrics(&key(enabled_addr), false, &ImportLimits::default());
    assert_eq!(latched(&mgr, "10.0.0.90"), Some(1.0));

    mgr.enable_peer(key(enabled_addr)).await.unwrap();
    assert_eq!(latched(&mgr, "10.0.0.90"), Some(0.0));
    assert_eq!(latched(&mgr, "10.0.0.91"), Some(1.0));

    tokio::time::advance(Duration::from_secs(30)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters[1].start.load(Ordering::SeqCst), 2);
    assert!(!mgr.max_prefix_latches.contains_key(&key(restarted_addr)));
    assert_eq!(latched(&mgr, "10.0.0.91"), Some(0.0));
    assert_eq!(
        peer_identity_gauge(&mgr.metrics, "bgp_peer_admin_enabled", "10.0.0.91", ""),
        Some(1.0)
    );
}

/// A config transaction that stages the removal of a dynamic range and then
/// fails must leave a latched dynamic neighbor's restart countdown as it was.
#[tokio::test(start_paused = true)]
async fn a_rolled_back_transaction_keeps_a_dynamic_neighbors_restart_countdown() {
    let mut mgr = dynamic_test_manager();
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    mgr.rib_tx = rib_tx;
    let (tx, rx) = mpsc::channel(4);
    mgr.rx = rx;
    let (internal_tx, internal_rx) = mpsc::channel(1);
    mgr.internal_rx = Some(internal_rx);
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 72));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        72,
        fake_peer_handle(addr, SessionState::Idle, None, counters.clone()),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .max_prefix_restart_seconds = std::num::NonZeroU32::new(30);
    mgr.peers
        .get_mut(&key(addr))
        .unwrap()
        .max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 72, "max-prefix".to_string(), Some(30));
    let mut candidate = mgr.current_config.clone();
    candidate.dynamic_neighbors.clear();
    let task = tokio::spawn(mgr.run());
    let remaining = || async {
        let (reply, response) = oneshot::channel();
        tx.send(PeerManagerCommand::ListPeers { reply })
            .await
            .unwrap();
        response
            .await
            .unwrap()
            .into_iter()
            .find(|peer| peer.address == addr)
            .expect("latched dynamic neighbor kept")
            .max_prefix_restart_remaining_millis
    };
    assert!(remaining().await.is_some(), "armed before the transaction");

    let (reply, staged) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    let rollback = staged.await.unwrap().expect("the candidate stages");
    let (reply, restored) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig { rollback, reply })
        .await
        .unwrap();
    restored.await.unwrap().unwrap();

    assert!(
        remaining().await.is_some(),
        "the rolled-back transaction keeps the countdown"
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1, "one restart");
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    task.await.unwrap();
    rib.abort();
}

/// A committed transaction still applies its countdown change, and a later
/// committed removal cancels it.
#[tokio::test(start_paused = true)]
async fn a_committed_transaction_changes_a_dynamic_neighbors_restart_countdown() {
    let mut mgr = dynamic_test_manager();
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(1);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    mgr.rib_tx = rib_tx;
    let (tx, rx) = mpsc::channel(4);
    mgr.rx = rx;
    let (internal_tx, internal_rx) = mpsc::channel(1);
    mgr.internal_rx = Some(internal_rx);
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 73));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        73,
        fake_peer_handle(
            addr,
            SessionState::Idle,
            None,
            Arc::new(FakePeerCounters::default()),
        ),
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .max_prefix_restart_seconds = std::num::NonZeroU32::new(30);
    mgr.peers
        .get_mut(&key(addr))
        .unwrap()
        .max_prefix_restart_seconds = Some(30);
    mgr.install_max_prefix_latch(key(addr), 73, "max-prefix".to_string(), Some(30));
    let mut candidate = mgr.current_config.clone();
    candidate
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .max_prefix_restart_seconds = std::num::NonZeroU32::new(60);
    let task = tokio::spawn(mgr.run());
    let remaining = || async {
        let (reply, response) = oneshot::channel();
        tx.send(PeerManagerCommand::ListPeers { reply })
            .await
            .unwrap();
        response
            .await
            .unwrap()
            .into_iter()
            .find(|peer| peer.address == addr)
            .and_then(|peer| peer.max_prefix_restart_remaining_millis)
    };
    let (reply, staged) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate.clone()),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    let rollback = staged.await.unwrap().expect("the candidate stages");
    drop(rollback);
    let (reply, committed) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    committed.await.unwrap().unwrap();
    let changed = remaining().await.expect("the countdown remains armed");
    assert!(changed > 30_000, "the 60 s duration was applied: {changed}");

    candidate.dynamic_neighbors.clear();
    let (reply, staged) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    drop(staged.await.unwrap().expect("the removal stages"));
    let (reply, committed) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    committed.await.unwrap().unwrap();
    assert_eq!(remaining().await, None, "the committed removal cancels it");
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    task.await.unwrap();
    rib.abort();
}

/// A countdown that ends while a transaction is staged waits for the result:
/// a rollback restarts the neighbor at once, and a commit applies the new
/// duration or, with the range gone, releases the neighbor.
#[tokio::test(start_paused = true)]
async fn a_dynamic_countdown_ending_while_staged_waits_for_the_transaction() {
    for (commit, remove_range) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut mgr = dynamic_test_manager();
        let (tx, rx) = mpsc::channel(4);
        mgr.rx = rx;
        let (internal_tx, internal_rx) = mpsc::channel(1);
        mgr.internal_rx = Some(internal_rx);
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(1);
        let rib = tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        mgr.rib_tx = rib_tx;
        mgr.current_config.dynamic_neighbors[0].prefix = "10.30.0.0/16".to_string();
        mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
        let group_seconds = |config: &mut Config, seconds| {
            config
                .peer_groups
                .get_mut("ix-members")
                .unwrap()
                .max_prefix_restart_seconds = std::num::NonZeroU32::new(seconds);
        };
        group_seconds(&mut mgr.current_config, 30);
        let mut candidate = mgr.current_config.clone();
        if remove_range {
            candidate.dynamic_neighbors.clear();
        } else {
            group_seconds(&mut candidate, 60);
        }
        let addr = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));
        mgr.test_insert_latched_dynamic_peer(&key(addr), "ix-members", 30);
        let task = tokio::spawn(mgr.run());
        let peer = || async {
            let (reply, response) = oneshot::channel();
            tx.send(PeerManagerCommand::ListPeers { reply })
                .await
                .unwrap();
            let peers = response.await.unwrap();
            peers.into_iter().find(|p| p.address == addr)
        };
        let pass = |seconds| async move {
            tokio::time::advance(Duration::from_secs(seconds)).await;
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
        };

        let (reply, staged) = oneshot::channel();
        internal_tx
            .send(InternalCommand::StageTransactionConfig {
                candidate: Box::new(candidate),
                scope: TransactionConfigScope::Full,
                reply,
            })
            .await
            .unwrap();
        let rollback = staged.await.unwrap().expect("the candidate stages");
        pass(31).await;
        assert!(!peer().await.unwrap().enabled, "no restart while staged");

        if commit {
            let (reply, committed) = oneshot::channel();
            tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
                .await
                .unwrap();
            committed.await.unwrap().unwrap();
            if !remove_range {
                let locked = peer().await.unwrap();
                assert!(!locked.enabled);
                assert_eq!(locked.max_prefix_restart_remaining_millis, Some(60_000));
            }
            pass(61).await;
        } else {
            let (reply, restored) = oneshot::channel();
            internal_tx
                .send(InternalCommand::RestoreTransactionConfig { rollback, reply })
                .await
                .unwrap();
            restored.await.unwrap().unwrap();
            pass(0).await;
        }
        assert_eq!(
            peer().await.map(|p| p.enabled),
            (!(commit && remove_range)).then_some(true),
            "commit: {commit}, remove_range: {remove_range}"
        );
        tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        task.await.unwrap();
        rib.abort();
    }
}

/// While a transaction is staged, an expired dynamic countdown neither wakes
/// the run loop nor is consumed, and a static neighbor still restarts.
#[tokio::test(start_paused = true)]
async fn only_dynamic_restarts_wait_for_a_staged_transaction() {
    let mut mgr = dynamic_test_manager();
    let dynamic = key(IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5)));
    mgr.test_insert_latched_dynamic_peer(&dynamic, "ix-members", 10);
    let fixed = key(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        fixed.address,
        fake_peer_handle(fixed.address, SessionState::Idle, None, counters.clone()),
        false,
    );
    mgr.peers
        .get_mut(&fixed)
        .unwrap()
        .max_prefix_restart_seconds = Some(20);
    mgr.test_install_max_prefix_latch(&fixed, "max-prefix".to_string(), Some(20));
    let start = tokio::time::Instant::now();
    let after = |seconds| Some(start + Duration::from_secs(seconds));
    assert_eq!(mgr.max_prefix_restart_wake(), after(10));

    mgr.config_snapshot_staged = true;
    assert_eq!(mgr.max_prefix_restart_wake(), after(20));
    tokio::time::advance(Duration::from_secs(20)).await;
    mgr.handle_due_max_prefix_restarts().await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    assert!(mgr.peers[&fixed].enabled);
    assert_eq!(mgr.max_prefix_restart_wake(), None, "no wake while staged");
    assert_eq!(mgr.max_prefix_latches[&dynamic].deadline, after(10));

    mgr.config_snapshot_staged = false;
    assert_eq!(mgr.max_prefix_restart_wake(), after(10));
}

/// The timed latch logs the peer, the breach error, and the countdown once.
/// Mutation-red: dropping the INFO row leaves no record of the automatic
/// restart an operator must see.
#[tokio::test]
async fn scheduled_max_prefix_latch_logs_peer_error_and_seconds() {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let _guard = crate::test_support::capture_logs(subscriber);

    let mut measured = Vec::new();
    for attempt in 0..2 {
        let start = usize::try_from(std::fs::metadata(log.path()).unwrap().len()).unwrap();
        let mut mgr = test_peer_manager();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 75));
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
        mgr.peers
            .get_mut(&key(addr))
            .unwrap()
            .max_prefix_restart_seconds = Some(30);
        mgr.handle_session_notification(SessionNotification::MaxPrefixExceeded {
            session_id: 1,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: addr,
            count: 501,
            bound: 500,
            family: Some((Afi::Ipv4, Safi::Unicast)),
            received: false,
            path_limit: false,
        })
        .await;
        if attempt == 0 {
            // A sibling test may have cached this callsite interest-never
            // before this subscriber existed; warm it, then rebuild while
            // our subscriber is installed.
            tracing::callsite::rebuild_interest_cache();
        } else {
            let bytes = std::fs::read(log.path()).unwrap();
            measured = String::from_utf8_lossy(&bytes[start..])
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .collect();
        }
    }
    let message = "peer latched disabled after max-prefix breach; one automatic restart scheduled";
    let rows: Vec<_> = measured
        .iter()
        .filter(|row| row["fields"]["message"] == message)
        .collect();
    assert_eq!(rows.len(), 1, "{measured:?}");
    assert_eq!(rows[0]["level"], "INFO");
    assert_eq!(rows[0]["fields"]["peer"], "10.0.0.75");
    assert_eq!(
        rows[0]["fields"]["error"],
        "max-prefix limit exceeded for Ipv4/Unicast: 501 accepted, bound 500"
    );
    assert_eq!(rows[0]["fields"]["seconds"], 30);
}
