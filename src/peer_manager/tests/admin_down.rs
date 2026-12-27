use super::*;
use rustbgpd_transport::handle::FinalStop;

/// Session stub that records every `Stop` reason and counts `Start`, and keeps
/// running across both so a down/up cycle stays observable.
fn recording_admin_handle() -> (
    PeerHandle,
    Arc<AtomicU32>,
    mpsc::UnboundedReceiver<Option<bytes::Bytes>>,
) {
    use rustbgpd_transport::PeerCommand;

    let starts = Arc::new(AtomicU32::new(0));
    let (stop_tx, stop_rx) = mpsc::unbounded_channel();
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task_starts = starts.clone();
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            let command = crate::peer_manager::test_support::acknowledge_test_shutdown(command);
            match command {
                PeerCommand::Start => {
                    task_starts.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::Stop {
                    reason: FinalStop::Disable(reason),
                } => {
                    let _ = stop_tx.send(reason);
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    (PeerHandle::from_parts(session_tx, task), starts, stop_rx)
}

/// Barrier: the stub drops a `QueryState` reply only after every earlier
/// command, so once the query returns, earlier stops and starts are recorded.
async fn settle(mgr: &PeerManager, addr: IpAddr) {
    let _ = mgr.get_peer_info(&key(addr)).await;
}

/// The peer's live config as a forward reload target, not a rollback prior.
pub(super) fn forward_config(mgr: &PeerManager, addr: IpAddr) -> PeerManagerNeighborConfig {
    let mut config = PeerManager::removed_peer_config(&key(addr), &mgr.peers[&key(addr)]);
    config.restore_admin_enabled = None;
    config
}

/// Regression: a daemon (re)started with `admin_down` set never offers that
/// peer an OPEN. The configured-peer startup batch adds it disabled: its
/// session is never started (so it stays Idle and never connects), the admin
/// gauge reads 0, and an inbound connection is closed before any OPEN.
#[tokio::test]
async fn configured_admin_down_peer_boots_disabled_and_never_sends_open() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut config = make_config(addr, 65002);
    config.admin_down = Some("quarantined".to_string());

    mgr.add_configured_peers(vec![config]).await.unwrap();

    let info = mgr
        .get_peer_info(&key(addr))
        .await
        .expect("peer stays listed");
    assert!(
        !info.enabled,
        "config admin_down must add the peer disabled"
    );
    // Start is sent before the add returns and the session task handles
    // commands in order, so a started session would already report Connect.
    assert_eq!(info.state, SessionState::Idle, "no connection attempt");
    assert_eq!(
        peer_identity_gauge(&mgr.metrics, "bgp_peer_admin_enabled", "127.0.0.1", ""),
        Some(0.0)
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client_stream = client.await.unwrap();
    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;

    let mut buf = [0_u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), client_stream.read(&mut buf))
        .await
        .expect("refused inbound socket must close promptly");
    assert!(
        matches!(read, Ok(0) | Err(_)),
        "admin-down peer must not answer an inbound connection: {read:?}"
    );
    assert!(!mgr.peers[&key(addr)].enabled);
}

/// Reload edges on the in-place path reuse the operator disable/enable
/// paths, and an unchanged key keeps the runtime toggle.
#[tokio::test]
async fn config_admin_down_hot_edges_disable_enable_and_keep_runtime_toggle() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (handle, starts, mut stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let current = forward_config(&mgr, addr);
    let mut down = current.clone();
    down.admin_down = Some("maintenance".to_string());

    // Setting the key sends Cease/Administrative Shutdown with the reason.
    mgr.hot_update_peer_in_place(
        down.clone(),
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    settle(&mgr, addr).await;
    assert_eq!(
        stops.try_recv().unwrap(),
        Some(rustbgpd_wire::notification::encode_shutdown_communication(
            "maintenance"
        ))
    );
    assert!(!mgr.peers[&key(addr)].enabled);
    assert_eq!(
        peer_identity_gauge(&mgr.metrics, "bgp_peer_admin_enabled", "10.0.0.2", ""),
        Some(0.0)
    );

    // Clearing it enables the peer.
    mgr.hot_update_peer_in_place(
        current.clone(),
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    settle(&mgr, addr).await;
    assert!(mgr.peers[&key(addr)].enabled);
    assert_eq!(starts.load(Ordering::SeqCst), 1);

    // A runtime enable of a config-down peer survives a reload that keeps
    // the key: only a change to `admin_down` overrides the toggle.
    mgr.hot_update_peer_in_place(
        down.clone(),
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    assert!(!mgr.peers[&key(addr)].enabled);
    settle(&mgr, addr).await;
    assert!(stops.try_recv().unwrap().is_some());
    mgr.enable_peer(key(addr)).await.unwrap();
    settle(&mgr, addr).await;
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    let mut unchanged_key = down.clone();
    unchanged_key.description = "renamed".to_string();
    mgr.hot_update_peer_in_place(
        unchanged_key,
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    settle(&mgr, addr).await;
    assert!(mgr.peers[&key(addr)].enabled);
    assert_eq!(mgr.peers[&key(addr)].description, "renamed");
    assert!(
        stops.try_recv().is_err(),
        "unchanged key must not stop the peer"
    );

    // A reason-only edit is bookkeeping; the peer keeps its runtime state.
    let mut new_reason = down;
    new_reason.admin_down = Some("extended".to_string());
    mgr.hot_update_peer_in_place(
        new_reason,
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    settle(&mgr, addr).await;
    assert!(mgr.peers[&key(addr)].enabled);
    assert_eq!(
        mgr.peers[&key(addr)].admin_down.as_deref(),
        Some("extended")
    );
    assert!(stops.try_recv().is_err());
    assert_eq!(starts.load(Ordering::SeqCst), 2);
}

/// The session-replacing reload path applies the same rule: the key decides
/// the re-added admin state only when it changed.
#[tokio::test]
async fn config_admin_down_replacement_follows_key_changes_only() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let mut config = make_config(addr, 65002);
    config.admin_down = Some(String::new());
    mgr.add_configured_peers(vec![config.clone()])
        .await
        .unwrap();
    assert!(!mgr.peers[&key(addr)].enabled);

    // Runtime enable, then a session-reset edit that keeps the key.
    mgr.enable_peer(key(addr)).await.unwrap();
    config.hold_time = Some(30);
    mgr.reconfigure_peer(config.clone()).await.unwrap();
    assert!(
        mgr.peers[&key(addr)].enabled,
        "unchanged key keeps runtime enable"
    );

    // Runtime disable, then clear the key in a session-reset edit: enabled.
    mgr.disable_peer(key(addr), None).await.unwrap();
    config.admin_down = None;
    config.hold_time = Some(45);
    mgr.reconfigure_peer(config.clone()).await.unwrap();
    assert!(
        mgr.peers[&key(addr)].enabled,
        "cleared key enables the peer"
    );

    // Set it again together with another session-reset edit: disabled.
    config.admin_down = Some("bye".to_string());
    config.hold_time = Some(60);
    mgr.reconfigure_peer(config).await.unwrap();
    assert!(!mgr.peers[&key(addr)].enabled, "set key disables the peer");
    assert_eq!(mgr.peers[&key(addr)].admin_down.as_deref(), Some("bye"));
}

/// Free every slot at once, without yielding to the queued Stop. A delete
/// or replacement could enqueue its own teardown first and lose the reason.
#[tokio::test(start_paused = true)]
async fn queued_admin_down_precedes_delete_and_replacement() {
    for replace in [false, true] {
        let mut mgr = test_peer_manager();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let (handle, _, mut stops) = recording_admin_handle();
        let commands = handle.commands_sender();
        let slots = commands
            .reserve_many(commands.max_capacity())
            .await
            .unwrap();
        insert_test_managed_peer(&mut mgr, addr, handle, false);
        let mut down = forward_config(&mgr, addr);
        down.admin_down = Some("maintenance".into());
        let queued = mgr
            .hot_update_peer_in_place(
                down.clone(),
                rustbgpd_transport::ImportPolicyInstall::Change,
                false,
                &mut super::super::policy::CleanStateQueryWindow::default(),
                OperatorReadAdmission::Served,
            )
            .await
            .unwrap();
        assert!(queued);
        drop(slots);
        if replace {
            down.hold_time = Some(45);
            mgr.reconfigure_peer(down).await.unwrap();
            assert!(!mgr.peers[&key(addr)].enabled);
        } else {
            mgr.delete_peer(key(addr), false).await.unwrap();
            assert!(!mgr.peers.contains_key(&key(addr)));
        }
        assert_eq!(
            stops.try_recv().unwrap(),
            Some(rustbgpd_wire::notification::encode_shutdown_communication(
                "maintenance"
            )),
            "replace={replace}"
        );
    }
}

/// A replacement that also sets the key closes the Established session with
/// the configured shutdown communication, like the in-place disable.
#[tokio::test]
async fn config_admin_down_replacement_sends_the_configured_reason() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    let (handle, starts, mut stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let mut next = forward_config(&mgr, addr);
    next.admin_down = Some("abuse review".to_string());
    next.hold_time = Some(30);

    mgr.reconfigure_peer(next).await.unwrap();

    assert_eq!(
        stops.recv().await.expect("old session receives Stop"),
        Some(rustbgpd_wire::notification::encode_shutdown_communication(
            "abuse review"
        ))
    );
    let managed = &mgr.peers[&key(addr)];
    assert!(!managed.enabled);
    assert_eq!(managed.hold_time, Some(30));
    assert_eq!(starts.load(Ordering::SeqCst), 0);
}

/// The sequential reload route rebuilds through `reconcile_peers`. A rebuild
/// that also sets the key (here with a GTSM change, which keeps a candidate
/// on that route) closes the session with the configured reason too.
#[tokio::test]
async fn sequential_rebuild_that_sets_admin_down_sends_the_configured_reason() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let (handle, starts, mut stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let mut next = forward_config(&mgr, addr);
    next.admin_down = Some("gtsm rollout".to_string());
    next.ttl_security_hops = std::num::NonZeroU8::new(1);

    let outcome = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![next])
        .await;

    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    assert_eq!(
        stops.recv().await.expect("old session receives Stop"),
        Some(rustbgpd_wire::notification::encode_shutdown_communication(
            "gtsm rollout"
        ))
    );
    let managed = &mgr.peers[&key(addr)];
    assert!(!managed.enabled);
    assert_eq!(
        managed.transport_config.ttl_security_hops,
        std::num::NonZeroU8::new(1)
    );
    assert_eq!(starts.load(Ordering::SeqCst), 0);
}

/// The reconfigure restore path tears the replacement down before re-adding
/// the prior. When the prior was configured down and the replacement is
/// enabled, that teardown carries the prior's configured reason.
#[tokio::test]
async fn reconfigure_restore_that_takes_the_peer_down_sends_the_prior_reason() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
    let (handle, starts, mut stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let mut previous = forward_config(&mgr, addr);
    previous.admin_down = Some("restored quarantine".to_string());

    mgr.restore_reconfigured_peer(key(addr), previous, false, false, None)
        .await
        .unwrap();

    assert_eq!(
        stops
            .recv()
            .await
            .expect("replacement session receives Stop"),
        Some(rustbgpd_wire::notification::encode_shutdown_communication(
            "restored quarantine"
        ))
    );
    let managed = &mgr.peers[&key(addr)];
    assert!(!managed.enabled);
    assert_eq!(managed.admin_down.as_deref(), Some("restored quarantine"));
    assert_eq!(starts.load(Ordering::SeqCst), 0);
}

/// A config-driven disable that finds the session's queue full is recorded,
/// and its `Stop` keeps its place: it arrives with the configured reason ahead
/// of a later `Start`. A repeated disable adds no second one.
#[tokio::test(start_paused = true)]
async fn admin_down_stop_keeps_its_place_in_a_full_session_queue() {
    use rustbgpd_transport::PeerCommand;

    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(1);
    session_tx.try_send(PeerCommand::CheckLinks).unwrap();
    let task = tokio::spawn(std::future::pending());
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(session_tx, task),
        false,
    );
    let mut down = forward_config(&mgr, addr);
    down.admin_down = Some("maintenance".to_string());

    let stop_pending = mgr
        .hot_update_peer_in_place(
            down,
            rustbgpd_transport::ImportPolicyInstall::Change,
            false,
            &mut super::super::policy::CleanStateQueryWindow::default(),
            OperatorReadAdmission::Served,
        )
        .await
        .unwrap();
    assert!(stop_pending);
    let managed = &mgr.peers[&key(addr)];
    assert!(!managed.enabled);
    assert_eq!(managed.admin_down.as_deref(), Some("maintenance"));

    let repeated = mgr.disable_peer(key(addr), None).await.unwrap_err();
    assert_eq!(
        repeated.to_string(),
        "peer 10.0.0.7 is disabled, but its session has not taken the stop yet"
    );
    let mut enable = Box::pin(mgr.enable_peer(key(addr)));
    assert!(futures::poll!(&mut enable).is_pending());
    assert!(matches!(
        session_rx.recv().await,
        Some(PeerCommand::CheckLinks)
    ));
    let Some(PeerCommand::Stop {
        reason: FinalStop::Disable(reason),
    }) = session_rx.recv().await
    else {
        panic!("the late stop is next in line");
    };
    assert_eq!(
        reason,
        Some(rustbgpd_wire::notification::encode_shutdown_communication(
            "maintenance"
        ))
    );
    enable.await.unwrap();
    assert!(matches!(session_rx.recv().await, Some(PeerCommand::Start)));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(session_rx.try_recv().is_err(), "one stop in all");
}

/// Each administrative hold-down reports its owner, and enable clears it.
/// Load-bearing: dropping the reason from the snapshot, or the latch
/// override, leaves the matching assertion with the wrong owner or `None`.
#[tokio::test]
async fn neighbor_rows_report_the_owner_of_an_administrative_hold() {
    use rustbgpd_api::peer_types::AdminDownReason;

    async fn reason(mgr: &PeerManager, addr: IpAddr) -> (bool, Option<AdminDownReason>, String) {
        let info = mgr
            .list_peers()
            .await
            .into_iter()
            .find(|info| info.address == addr)
            .unwrap();
        (info.enabled, info.admin_down_reason, info.last_error)
    }

    let mut mgr = test_peer_manager();

    // Config admin_down.
    let configured = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21));
    let mut config = make_config(configured, 65002);
    config.admin_down = Some("quarantined".to_string());
    mgr.add_configured_peers(vec![config]).await.unwrap();
    assert_eq!(
        mgr.get_peer_info(&key(configured))
            .await
            .unwrap()
            .admin_down_reason,
        Some(AdminDownReason::ConfigAdminDown)
    );
    mgr.enable_peer(key(configured)).await.unwrap();
    assert_eq!(reason(&mgr, configured).await.1, None);

    // Operator disable, then enable.
    let operator = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 22));
    let (handle, _starts, _stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, operator, handle, false);
    assert_eq!(reason(&mgr, operator).await.1, None);
    mgr.disable_peer(key(operator), None).await.unwrap();
    let info = mgr.get_peer_info(&key(operator)).await.unwrap();
    assert!(!info.enabled);
    assert_eq!(info.admin_down_reason, Some(AdminDownReason::Operator));
    mgr.enable_peer(key(operator)).await.unwrap();
    assert_eq!(reason(&mgr, operator).await, (true, None, String::new()));

    // A max-prefix latch overrides the reason and supplies the error, and an
    // explicit disable keeps it latched.
    let latched = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 23));
    let (handle, _starts, _stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, latched, handle, false);
    mgr.peers.get_mut(&key(latched)).unwrap().enabled = false;
    mgr.install_max_prefix_latch(
        key(latched),
        1,
        "max-prefix limit exceeded".to_string(),
        None,
    );
    let expected = (
        false,
        Some(AdminDownReason::MaxPrefixLatched),
        "max-prefix limit exceeded".to_string(),
    );
    assert_eq!(reason(&mgr, latched).await, expected);
    let info = mgr.get_peer_info(&key(latched)).await.unwrap();
    assert_eq!(
        (info.enabled, info.admin_down_reason, info.last_error),
        expected
    );
    mgr.disable_peer(key(latched), None).await.unwrap();
    assert_eq!(reason(&mgr, latched).await, expected);
    mgr.enable_peer(key(latched)).await.unwrap();
    assert_eq!(reason(&mgr, latched).await, (true, None, String::new()));
}

/// An enable refused after earlier steps of a hot update may have applied is
/// not a no-effect refusal: clearing `admin_down` on a retained dynamic peer
/// no range admits any more reports `Internal`, never `Precondition`, so no
/// caller classifies the update as rejected without effect.
#[tokio::test]
async fn hot_update_enable_refusal_is_not_a_no_effect_precondition() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    let (handle, _starts, _stops) = recording_admin_handle();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        7,
        handle,
        false,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
        24,
        "retired-range",
    );
    mgr.peers.get_mut(&key(addr)).unwrap().admin_down = Some("maintenance".to_string());
    let mut config = forward_config(&mgr, addr);
    config.admin_down = None;

    let error = mgr
        .hot_update_peer_in_place(
            config,
            rustbgpd_transport::ImportPolicyInstall::Change,
            false,
            &mut super::super::policy::CleanStateQueryWindow::default(),
            OperatorReadAdmission::Served,
        )
        .await
        .expect_err("no configured range admits the peer");
    let rustbgpd_api::peer_types::PeerLifecycleError::Internal(message) = error else {
        panic!("a late enable refusal must not read as no effect: {error:?}");
    };
    assert!(message.contains("dynamic-neighbor range"), "{message}");
}

/// The latch that holds a peer down in the tests below.
#[derive(Clone, Copy, Debug)]
enum Latch {
    MaxPrefix,
    SessionCrash,
}

impl Latch {
    /// The hold the reload warning names.
    fn hold(self) -> &'static str {
        match self {
            Latch::MaxPrefix => "max-prefix latch",
            Latch::SessionCrash => "session-crash latch",
        }
    }
}

const LATCHED_PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// WARN lines logged on this thread while [`CapturedLog::install`]'s guard
/// lives.
#[derive(Clone, Default)]
pub(super) struct CapturedLog(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl CapturedLog {
    pub(super) fn install(&self) -> tracing::subscriber::DefaultGuard {
        let writer = self.clone();
        crate::test_support::capture_logs(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    /// The reload warned that `hold` keeps the peer down, naming the enable.
    fn assert_held_warning(&self, hold: &str) {
        let text = self.text();
        assert!(
            text.contains(&format!("its {hold} keeps it disabled"))
                && text.contains("run 'rbgp neighbor 127.0.0.1 enable'"),
            "{text}"
        );
    }
}

/// The thread of another test, without a subscriber, can be the first to reach
/// a log line.
#[test]
fn captured_log_keeps_a_line_first_logged_on_another_thread() {
    fn log() {
        tracing::warn!("logged on two threads");
    }
    let captured = CapturedLog::default();
    let _guard = captured.install();
    std::thread::spawn(log).join().unwrap();
    log();
    assert_eq!(captured.text().matches("logged on two threads").count(), 1);
}

/// A peer that `latch` took down and a reload then configured down. A
/// max-prefix latch had an armed restart countdown, which that disable
/// canceled. The current session records `Start`. Returns the configured-down
/// forward config and the `Start` count.
async fn latched_then_configured_down(
    latch: Latch,
) -> (PeerManager, PeerManagerNeighborConfig, Arc<AtomicU32>) {
    use super::session_crash::{SESSION_CRASH_LATCH, crash_primary, install_crashing_primary};

    let peer = key(LATCHED_PEER);
    let mut mgr = test_peer_manager();
    insert_test_managed_peer(&mut mgr, LATCHED_PEER, closed_peer_handle(), false);
    match latch {
        Latch::MaxPrefix => {
            let managed = mgr.peers.get_mut(&peer).unwrap();
            managed.enabled = false;
            managed.max_prefix_restart_seconds = Some(30);
            assert!(mgr.install_max_prefix_latch(
                peer.clone(),
                0,
                "max-prefix limit exceeded".to_string(),
                Some(30),
            ));
        }
        Latch::SessionCrash => {
            mgr.peers
                .get_mut(&peer)
                .unwrap()
                .transport_config
                .remote_addr = SocketAddr::new(LATCHED_PEER, 9);
            for _ in 0..SESSION_CRASH_LATCH {
                let trigger = install_crashing_primary(&mut mgr, &peer);
                crash_primary(&mut mgr, trigger).await;
            }
            assert!(mgr.session_crash_latched(&peer));
        }
    }
    let (handle, starts, _stops) = recording_admin_handle();
    let session_id = mgr.allocate_session_id();
    let (previous, previous_id) = mgr.peers.replace_handle(&peer, handle, session_id).unwrap();
    mgr.unregister_session(previous_id);
    mgr.register_session(session_id, &peer);
    drop(previous);

    let mut down = forward_config(&mgr, LATCHED_PEER);
    down.admin_down = Some("maintenance".to_string());
    mgr.hot_update_peer_in_place(
        down.clone(),
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    assert_eq!(
        mgr.max_prefix_latches
            .get(&peer)
            .map(|latch| latch.deadline.is_some()),
        matches!(latch, Latch::MaxPrefix).then_some(false),
        "the config disable cancels the countdown"
    );
    (mgr, down, starts)
}

/// The cleared key is recorded, but `latch` still holds the peer down with
/// its incident visible: the session is not started and an inbound connection
/// is refused.
async fn assert_held_by(mgr: &mut PeerManager, latch: Latch) {
    use rustbgpd_api::peer_types::AdminDownReason;

    let peer = key(LATCHED_PEER);
    let managed = &mgr.peers[&peer];
    assert!(managed.admin_down.is_none(), "the cleared key is recorded");
    assert!(!managed.enabled, "{latch:?} keeps the peer disabled");
    let info = mgr.get_peer_info(&peer).await.unwrap();
    // A started session would already report Connect: it handles commands
    // in order, and the state query follows the Start.
    assert_eq!(info.state, SessionState::Idle, "no connection attempt");
    let reason = match latch {
        Latch::MaxPrefix => {
            assert!(mgr.max_prefix_latches.contains_key(&peer));
            AdminDownReason::MaxPrefixLatched
        }
        Latch::SessionCrash => {
            assert!(mgr.session_crash_latched(&peer));
            assert!(
                info.last_error.contains("latched disabled"),
                "{}",
                info.last_error
            );
            AdminDownReason::SessionCrashLatched
        }
    };
    assert_eq!(info.admin_down_reason, Some(reason));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, remote_addr) = listener.accept().await.unwrap();
    let mut client_stream = client.await.unwrap();
    mgr.handle_inbound(server_stream, remote_addr, None, None)
        .await;
    let mut buf = [0_u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), client_stream.read(&mut buf))
        .await
        .expect("the refused inbound socket closes");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    let managed = &mgr.peers[&peer];
    assert!(!managed.enabled && managed.pending_inbound.is_none());
}

/// A hot reload that only clears `admin_down` is not an incident
/// acknowledgement: neither latch is released, no restart is resurrected,
/// and an explicit enable still recovers the peer.
/// Red proof: without the latch arm in `hot_update_peer_in_place` the clear
/// runs `enable_peer`, which starts the session and drops the latch.
async fn hot_clear_of_admin_down_keeps(latch: Latch) {
    let (mut mgr, down, starts) = latched_then_configured_down(latch).await;
    let mut cleared = down;
    cleared.admin_down = None;
    let log = CapturedLog::default();
    let guard = log.install();

    mgr.hot_update_peer_in_place(
        cleared,
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();

    drop(guard);
    log.assert_held_warning(latch.hold());
    assert_held_by(&mut mgr, latch).await;
    tokio::time::advance(Duration::from_secs(31)).await;
    mgr.handle_due_max_prefix_restarts().await;
    assert!(!mgr.peers[&key(LATCHED_PEER)].enabled, "no restart resumes");
    settle(&mgr, LATCHED_PEER).await;
    assert_eq!(starts.load(Ordering::SeqCst), 0);

    mgr.enable_peer(key(LATCHED_PEER)).await.unwrap();
    settle(&mgr, LATCHED_PEER).await;
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    assert!(mgr.peers[&key(LATCHED_PEER)].enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(LATCHED_PEER)));
    assert!(!mgr.session_crash_latched(&key(LATCHED_PEER)));
}

#[tokio::test(start_paused = true)]
async fn hot_clear_of_admin_down_keeps_a_max_prefix_latch() {
    Box::pin(hot_clear_of_admin_down_keeps(Latch::MaxPrefix)).await;
}

#[tokio::test(start_paused = true)]
async fn hot_clear_of_admin_down_keeps_a_session_crash_latch() {
    Box::pin(hot_clear_of_admin_down_keeps(Latch::SessionCrash)).await;
}

/// The same clear with a session-reset edit rebuilds the peer, through a
/// runtime reconfigure or the sequential reload's `reconcile_peers`, and the
/// rebuilt peer stays latched until an explicit enable. Both routes warn.
/// Red proof: without the latch checks in `add_peer_impl` the rebuilt peer
/// comes up enabled; without its warning both routes are silent.
async fn rebuild_clearing_admin_down_keeps(latch: Latch, reconcile: bool) {
    let (mut mgr, down, _starts) = latched_then_configured_down(latch).await;
    let mut cleared = down;
    cleared.admin_down = None;
    cleared.hold_time = Some(45);
    let log = CapturedLog::default();
    let guard = log.install();

    if reconcile {
        let outcome = mgr
            .reconcile_peers(Vec::new(), Vec::new(), vec![cleared])
            .await;
        assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    } else {
        mgr.reconfigure_peer(cleared).await.unwrap();
    }

    drop(guard);
    log.assert_held_warning(latch.hold());
    assert_eq!(mgr.peers[&key(LATCHED_PEER)].hold_time, Some(45));
    assert_held_by(&mut mgr, latch).await;
    mgr.enable_peer(key(LATCHED_PEER)).await.unwrap();
    assert!(mgr.peers[&key(LATCHED_PEER)].enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&key(LATCHED_PEER)));
    assert!(!mgr.session_crash_latched(&key(LATCHED_PEER)));
}

#[tokio::test(start_paused = true)]
async fn rebuild_clearing_admin_down_keeps_a_max_prefix_latch() {
    Box::pin(rebuild_clearing_admin_down_keeps(Latch::MaxPrefix, false)).await;
}

#[tokio::test(start_paused = true)]
async fn reconcile_clearing_admin_down_keeps_a_max_prefix_latch() {
    Box::pin(rebuild_clearing_admin_down_keeps(Latch::MaxPrefix, true)).await;
}

#[tokio::test(start_paused = true)]
async fn rebuild_clearing_admin_down_keeps_a_session_crash_latch() {
    Box::pin(rebuild_clearing_admin_down_keeps(
        Latch::SessionCrash,
        false,
    ))
    .await;
}

#[tokio::test(start_paused = true)]
async fn reconcile_clearing_admin_down_keeps_a_session_crash_latch() {
    Box::pin(rebuild_clearing_admin_down_keeps(Latch::SessionCrash, true)).await;
}

/// A dampening capacity block is a hold too: a reload that clears
/// `admin_down` records the key and leaves the peer down, and the reload
/// succeeds instead of failing on the enable refusal.
/// Red proof: without the dampening arm of `explicit_enable_hold` the clear
/// reaches `enable_peer`, whose `Invalid` refusal fails the hot update.
#[tokio::test]
async fn hot_clear_of_admin_down_keeps_a_dampening_capacity_block() {
    let admission = Box::pin(super::dampening_control::capacity_blocked_admission()).await;
    assert!(admission.is_blocked());
    let peer = key(LATCHED_PEER);
    let mut mgr = test_peer_manager();
    let (handle, starts, _stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, LATCHED_PEER, handle, false);
    let managed = mgr.peers.get_mut(&peer).unwrap();
    managed.enabled = false;
    managed.transport_config.dampening_admission = Some(admission);
    let mut down = forward_config(&mgr, LATCHED_PEER);
    down.admin_down = Some("maintenance".to_string());
    mgr.hot_update_peer_in_place(
        down.clone(),
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    let mut cleared = down;
    cleared.admin_down = None;
    let log = CapturedLog::default();
    let guard = log.install();

    mgr.hot_update_peer_in_place(
        cleared,
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .expect("a held peer does not fail the reload");

    drop(guard);
    log.assert_held_warning("dampening capacity block");
    let managed = &mgr.peers[&peer];
    assert!(managed.admin_down.is_none(), "the cleared key is recorded");
    assert!(!managed.enabled, "the capacity block keeps the peer down");
    settle(&mgr, LATCHED_PEER).await;
    assert_eq!(starts.load(Ordering::SeqCst), 0);
}

/// Crashes below the latch threshold survive a config clear of
/// `admin_down` on either reload path: the started peer keeps its crash
/// record. Only an explicit enable forgets it.
/// Red proof: an in-place clear through the acknowledging enable drops the
/// record.
async fn clear_of_admin_down_keeps_crash_history(rebuild: bool) {
    use super::session_crash::{SESSION_CRASH_LATCH, crash_primary, install_crashing_primary};

    let peer = key(LATCHED_PEER);
    let mut mgr = test_peer_manager();
    insert_test_managed_peer(&mut mgr, LATCHED_PEER, closed_peer_handle(), false);
    mgr.peers
        .get_mut(&peer)
        .unwrap()
        .transport_config
        .remote_addr = SocketAddr::new(LATCHED_PEER, 9);
    for _ in 1..SESSION_CRASH_LATCH {
        let trigger = install_crashing_primary(&mut mgr, &peer);
        crash_primary(&mut mgr, trigger).await;
    }
    let before = mgr
        .session_crash_error(&peer)
        .map(|(error, latched)| (error.to_string(), latched));
    assert!(matches!(&before, Some((_, false))), "{before:?}");
    let mut down = forward_config(&mgr, LATCHED_PEER);
    down.admin_down = Some("maintenance".to_string());
    mgr.hot_update_peer_in_place(
        down.clone(),
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    let mut cleared = down;
    cleared.admin_down = None;

    if rebuild {
        cleared.hold_time = Some(45);
        mgr.reconfigure_peer(cleared).await.unwrap();
    } else {
        mgr.hot_update_peer_in_place(
            cleared,
            rustbgpd_transport::ImportPolicyInstall::Change,
            false,
            &mut super::super::policy::CleanStateQueryWindow::default(),
            OperatorReadAdmission::Served,
        )
        .await
        .unwrap();
    }

    assert!(mgr.peers[&peer].enabled, "an unheld peer starts");
    assert_eq!(
        mgr.session_crash_error(&peer)
            .map(|(error, latched)| (error.to_string(), latched)),
        before,
        "the crash record survives the clear"
    );
}

#[tokio::test(start_paused = true)]
async fn hot_clear_of_admin_down_keeps_crash_history_below_the_latch() {
    Box::pin(clear_of_admin_down_keeps_crash_history(false)).await;
}

#[tokio::test(start_paused = true)]
async fn rebuild_clearing_admin_down_keeps_crash_history_below_the_latch() {
    Box::pin(clear_of_admin_down_keeps_crash_history(true)).await;
}

/// A max-prefix latch that arrives while `admin_down` is set, on a peer an
/// operator enabled at runtime, keeps its armed countdown through a config
/// clear, and the automatic restart still fires at its deadline.
#[tokio::test(start_paused = true)]
async fn clear_of_admin_down_keeps_an_armed_max_prefix_restart() {
    let peer = key(LATCHED_PEER);
    let mut mgr = test_peer_manager();
    let (handle, starts, _stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, LATCHED_PEER, handle, false);
    let managed = mgr.peers.get_mut(&peer).unwrap();
    managed.admin_down = Some("maintenance".to_string());
    managed.max_prefix_restart_seconds = Some(30);
    // Runtime-enabled despite the key, then the breach latches it.
    managed.enabled = false;
    assert!(mgr.install_max_prefix_latch(
        peer.clone(),
        0,
        "max-prefix limit exceeded".to_string(),
        Some(30),
    ));
    let latch = &mgr.max_prefix_latches[&peer];
    let (generation, deadline) = (latch.generation, latch.deadline.unwrap());
    let mut cleared = forward_config(&mgr, LATCHED_PEER);
    cleared.admin_down = None;

    mgr.hot_update_peer_in_place(
        cleared,
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();

    let managed = &mgr.peers[&peer];
    assert!(managed.admin_down.is_none() && !managed.enabled);
    let latch = &mgr.max_prefix_latches[&peer];
    assert_eq!(
        (latch.generation, latch.deadline),
        (generation, Some(deadline))
    );
    settle(&mgr, LATCHED_PEER).await;
    assert_eq!(starts.load(Ordering::SeqCst), 0);

    tokio::time::advance(deadline - tokio::time::Instant::now()).await;
    mgr.handle_due_max_prefix_restarts().await;
    settle(&mgr, LATCHED_PEER).await;
    assert_eq!(starts.load(Ordering::SeqCst), 1, "the restart fires");
    assert!(mgr.peers[&peer].enabled);
    assert!(!mgr.max_prefix_latches.contains_key(&peer));
}

/// A replayed rollback prior that asks for a held peer enabled keeps it down
/// on either path and logs nothing: the forward change that the rollback
/// undoes already warned, and a replay is not an operator's config change.
/// Red proof: dropping the replay check in `hold_against_config_enable` or in
/// `add_peer_impl` logs the warning.
#[tokio::test(start_paused = true)]
async fn rollback_replay_keeps_a_held_peer_down_without_warning() {
    let (mut mgr, down, starts) = latched_then_configured_down(Latch::MaxPrefix).await;
    let mut replay = down;
    replay.admin_down = None;
    replay.restore_admin_enabled = Some(true);
    let log = CapturedLog::default();
    let guard = log.install();

    mgr.hot_update_peer_in_place(
        replay.clone(),
        rustbgpd_transport::ImportPolicyInstall::Restore,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    assert!(!mgr.peers[&key(LATCHED_PEER)].enabled, "in place");
    replay.hold_time = Some(45);
    mgr.reconfigure_peer(replay).await.unwrap();
    assert!(!mgr.peers[&key(LATCHED_PEER)].enabled, "rebuilt");

    drop(guard);
    let text = log.text();
    assert!(!text.contains("keeps it disabled"), "{text}");
    assert!(mgr.max_prefix_latches.contains_key(&key(LATCHED_PEER)));
    settle(&mgr, LATCHED_PEER).await;
    assert_eq!(starts.load(Ordering::SeqCst), 0);
}

/// The rebuild decides the hold on the replacement's own dampening
/// admission. A rebuild that clears `admin_down` and changes `remote_asn`
/// gets an admission that is not blocked, so the peer starts and the reload
/// does not warn that it stays down.
/// Red proof: warning from the old peer's admission before the delete (as
/// an earlier revision did) logs the warning for a peer that then starts.
#[tokio::test]
async fn rebuild_with_an_unblocked_replacement_admission_starts_without_warning() {
    let admission = Box::pin(super::dampening_control::capacity_blocked_admission()).await;
    let peer = key(LATCHED_PEER);
    let mut mgr = test_peer_manager();
    let (handle, _starts, _stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, LATCHED_PEER, handle, false);
    let managed = mgr.peers.get_mut(&peer).unwrap();
    managed.enabled = false;
    managed.transport_config.dampening_admission = Some(admission);
    let mut down = forward_config(&mgr, LATCHED_PEER);
    down.admin_down = Some("maintenance".to_string());
    mgr.hot_update_peer_in_place(
        down.clone(),
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut super::super::policy::CleanStateQueryWindow::default(),
        OperatorReadAdmission::Served,
    )
    .await
    .unwrap();
    let mut cleared = down;
    cleared.admin_down = None;
    cleared.remote_asn = 65099;
    let log = CapturedLog::default();
    let guard = log.install();

    mgr.reconfigure_peer(cleared).await.unwrap();

    drop(guard);
    let managed = &mgr.peers[&peer];
    assert_eq!(managed.remote_asn, 65099);
    assert!(
        managed.enabled,
        "the replacement's admission is not blocked"
    );
    let text = log.text();
    assert!(!text.contains("keeps it disabled"), "{text}");
}

/// All slots open together. Shutdown must not overtake the queued Stop.
#[tokio::test(start_paused = true)]
async fn queued_admin_down_precedes_daemon_shutdown() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (handle, _, mut stops) = recording_admin_handle();
    let commands = handle.commands_sender();
    let slots = commands
        .reserve_many(commands.max_capacity())
        .await
        .unwrap();
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let mut down = forward_config(&mgr, addr);
    down.admin_down = Some("maintenance".into());
    assert!(
        mgr.hot_update_peer_in_place(
            down,
            rustbgpd_transport::ImportPolicyInstall::Change,
            false,
            &mut super::super::policy::CleanStateQueryWindow::default(),
            OperatorReadAdmission::Served,
        )
        .await
        .unwrap()
    );
    let (peer, managed) = mgr.peers.drain().pop().unwrap();
    drop(slots);
    // Poll the worker inline before the woken Stop task can run. Its
    // reservation leaves other slots free for Shutdown to overtake it.
    assert!(commands.capacity() > 0);
    tokio::task::unconstrained(PeerManager::shutdown_managed_peer(peer, managed, false)).await;
    assert_eq!(
        stops.try_recv().unwrap(),
        Some(rustbgpd_wire::notification::encode_shutdown_communication(
            "maintenance"
        ))
    );
}

/// A range member is released while its disable still waits for a slot.
#[tokio::test(start_paused = true)]
async fn queued_stop_precedes_dynamic_release() {
    let mut mgr = dynamic_test_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
    let (handle, _, mut stops) = recording_admin_handle();
    let commands = handle.commands_sender();
    let slots = commands
        .reserve_many(commands.max_capacity())
        .await
        .unwrap();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        addr,
        1,
        handle,
        true,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr.dynamic_ranges.clear();
    let reason = bytes::Bytes::from_static(b"\x03bye");
    mgr.disable_peer(key(addr), Some(reason.clone()))
        .await
        .unwrap_err();
    drop(slots);
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    assert_eq!(stops.try_recv().unwrap(), Some(reason));
}

/// An exhausted task budget must not make a free queue look full.
#[tokio::test(start_paused = true)]
async fn exhausted_budget_does_not_leave_a_stop_in_line() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (handle, _, _stops) = recording_admin_handle();
    insert_test_managed_peer(&mut mgr, addr, handle, false);
    let mut down = forward_config(&mgr, addr);
    down.admin_down = Some("maintenance".into());
    while tokio::task::coop::has_budget_remaining() {
        assert!(futures::poll!(Box::pin(tokio::task::coop::consume_budget())).is_ready());
    }
    let mut window = super::super::policy::CleanStateQueryWindow::default();
    let queued = futures::poll!(Box::pin(mgr.hot_update_peer_in_place(
        down,
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut window,
        OperatorReadAdmission::Served,
    )));
    assert!(
        matches!(queued, std::task::Poll::Ready(Ok(false))),
        "{queued:?}"
    );
}

/// A stop that won the race with rollback needs exactly one Start. A
/// cancelled send must leave neither command behind when the queue drains.
#[tokio::test(start_paused = true)]
async fn undo_starts_only_a_session_that_took_the_queued_stop() {
    for taken in [false, true] {
        let mut mgr = test_peer_manager();
        let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let (handle, starts, mut stops) = recording_admin_handle();
        let commands = handle.commands_sender();
        let mut slots = Some(
            commands
                .reserve_many(commands.max_capacity())
                .await
                .unwrap(),
        );
        insert_test_managed_peer(&mut mgr, addr, handle, false);
        let prior = PeerManager::removed_peer_config(&key(addr), &mgr.peers[&key(addr)]);
        let mut down = forward_config(&mgr, addr);
        down.admin_down = Some("maintenance".into());
        let mut window = super::super::policy::CleanStateQueryWindow::default();
        assert!(
            mgr.hot_update_peer_in_place(
                down,
                rustbgpd_transport::ImportPolicyInstall::Change,
                false,
                &mut window,
                OperatorReadAdmission::Served,
            )
            .await
            .unwrap()
        );
        if taken {
            drop(slots.take());
            stops.recv().await.unwrap();
        }
        mgr.hot_update_peer_in_place(
            prior,
            rustbgpd_transport::ImportPolicyInstall::Restore,
            false,
            &mut window,
            OperatorReadAdmission::Served,
        )
        .await
        .unwrap();
        drop(slots);
        settle(&mgr, addr).await;
        assert!(stops.try_recv().is_err());
        assert_eq!(starts.load(Ordering::SeqCst), u32::from(taken));
    }
}

/// A manager with one neighbor, up and running BFD, whose session has no room
/// for a command.
fn busy_neighbor(addr: IpAddr, strict: bool) -> (PeerManager, mpsc::Receiver<PeerCommand>) {
    let mut mgr = test_peer_manager();
    let (commands, queue) = mpsc::channel(2);
    for _ in 0..2 {
        commands.try_send(PeerCommand::Start).unwrap();
    }
    let handle = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
    insert_test_managed_peer_with_asn(&mut mgr, addr, 65002, handle, false);
    let (desired, _) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_, states) = crate::bfd_runtime::state_change_channel();
    let params = super::bfd::bfd_params(addr, strict);
    let mgr = mgr.with_bfd_coupling(desired, states, HashMap::from([(addr, params)]));
    (mgr, queue)
}

/// A failed reload whose disable found the queue full. Every retry comes due
/// while the neighbor is disabled.
async fn failed_reload(mgr: &mut PeerManager, addr: IpAddr, undone: bool) {
    let config = mgr.current_config.clone();
    mgr.prepare_bfd_reload(&config).unwrap();
    let prior = PeerManager::removed_peer_config(&key(addr), &mgr.peers[&key(addr)]);
    let mut down = forward_config(mgr, addr);
    down.admin_down = Some("maintenance".into());
    let mut window = super::super::policy::CleanStateQueryWindow::default();
    let change = rustbgpd_transport::ImportPolicyInstall::Change;
    let served = OperatorReadAdmission::Served;
    let stop = mgr.hot_update_peer_in_place(down, change, false, &mut window, served);
    assert!(stop.await.unwrap(), "the stop waits");
    tokio::time::advance(Duration::from_millis(150)).await;
    mgr.serve_bfd_events(1).await;
    mgr.retry_link_checks();
    if undone {
        mgr.restore_bfd_reload_lookup();
        let restore = rustbgpd_transport::ImportPolicyInstall::Restore;
        let undo = mgr.hot_update_peer_in_place(prior, restore, false, &mut window, served);
        undo.await.unwrap();
    }
    mgr.abort_bfd_reload();
}

/// Make room in the queue and return what the session then gets.
async fn commands_after(
    mgr: &mut PeerManager,
    queue: &mut mpsc::Receiver<PeerCommand>,
) -> Vec<&'static str> {
    for _ in 0..2 {
        assert!(matches!(queue.try_recv(), Ok(PeerCommand::Start)));
    }
    tokio::task::yield_now().await;
    mgr.retry_bfd_commands(None);
    mgr.retry_link_checks();
    assert_eq!(mgr.link_check.retry_at, None);
    assert_eq!(mgr.bfd_retry_deadline(), None);
    let mut commands = Vec::new();
    while let Ok(command) = queue.try_recv() {
        commands.push(match command {
            PeerCommand::Stop { .. } => "stop",
            PeerCommand::BfdDown => "bfd down",
            PeerCommand::CheckLinks => "check links",
            other => panic!("{other:?}"),
        });
    }
    commands
}

/// BFD and a link change each ask a busy session to stop, and a reload then
/// disables the neighbor. Undoing it takes back only the reload's own stop. A
/// disable that stands owes neither of the others.
#[tokio::test(start_paused = true)]
async fn undo_takes_back_only_the_stop_of_the_reload() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    for strict in [false, true] {
        for undone in [false, true] {
            let (mut mgr, mut queue) = busy_neighbor(addr, strict);
            mgr.handle_bfd_state_change(down(addr)).await;
            mgr.handle_links_changed();
            failed_reload(&mut mgr, addr, undone).await;
            let commands = commands_after(&mut mgr, &mut queue).await;
            let expected = if undone {
                vec!["bfd down", "check links"]
            } else {
                vec!["stop"]
            };
            assert_eq!(commands, expected, "strict: {strict}");
        }
    }
}

/// BFD fails and recovers while the queue is full: the session got neither
/// command and is still up. If BFD fails again during or after an undone
/// reload, the session must stop.
#[tokio::test(start_paused = true)]
async fn undo_lets_the_next_bfd_failure_stop_a_session_that_never_stopped() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    for strict in [false, true] {
        for reload in [false, true] {
            let (mut mgr, mut queue) = busy_neighbor(addr, strict);
            mgr.handle_bfd_state_change(down(addr)).await;
            mgr.handle_bfd_state_change(up(addr)).await;
            assert!(mgr.bfd_retry_deadline().is_some(), "the start waits");
            if reload {
                failed_reload(&mut mgr, addr, true).await;
            }
            mgr.handle_bfd_state_change(down(addr)).await;
            let mut commands = commands_after(&mut mgr, &mut queue).await;
            commands.retain(|command| *command != "check links");
            assert_eq!(commands, ["bfd down"], "strict: {strict}, reload: {reload}");
        }
    }
}
