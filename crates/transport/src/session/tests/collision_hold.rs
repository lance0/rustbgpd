//! RFC 4271 §6.8: an inbound collision candidate holds its KEEPALIVE in
//! `OpenConfirm` until `PeerManager` promotes or closes it.

use super::*;

fn encoded_peer_open_and_keepalive() -> Vec<u8> {
    let open = Message::Open(rustbgpd_wire::OpenMessage {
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
        ],
    });
    let mut bytes = rustbgpd_wire::encode_message(&open).unwrap();
    bytes.extend(rustbgpd_wire::encode_message(&Message::Keepalive).unwrap());
    bytes.to_vec()
}

/// A candidate whose peer's OPEN and KEEPALIVE arrive in one read: the OPEN
/// moves it to `OpenConfirm`, and nothing more happens until the verdict.
async fn candidate_waiting_for_verdict() -> (PeerSession, mpsc::Receiver<RibUpdate>, TcpStream) {
    let (mut candidate, rib_rx) = make_test_session_with_metrics_and_identity(
        BgpMetrics::new(),
        SessionIdentity::inbound_candidate(2),
    );
    let (local, mut remote) = connected_stream_pair().await;
    candidate.test_install_stream(local);
    candidate.drive_fsm(Event::ManualStart).await;
    assert!(matches!(
        read_single_bgp_message(&mut remote).await,
        Message::Open(_)
    ));

    candidate
        .read_buf
        .buf
        .extend_from_slice(&encoded_peer_open_and_keepalive());
    candidate.process_read_buffer().await;
    assert_eq!(
        candidate.fsm.state(),
        SessionState::OpenConfirm,
        "the peer KEEPALIVE must stay unread until the collision verdict"
    );
    assert!(candidate.collision_verdict_pending());
    (candidate, rib_rx, remote)
}

#[tokio::test]
async fn collision_candidate_holds_keepalive_and_input_until_promotion() {
    let (mut candidate, mut rib_rx, mut remote) = candidate_waiting_for_verdict().await;
    assert!(
        rib_rx.try_recv().is_err(),
        "an unpromoted candidate must not register with the RIB"
    );

    let (reply, done) = oneshot::channel();
    assert_eq!(
        candidate
            .handle_command(PeerCommand::ActivateMaxPrefixMetrics {
                notification_idle_failures: 0,
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap();

    // Promotion sends the held KEEPALIVE and consumes the buffered one.
    assert!(matches!(
        read_single_bgp_message(&mut remote).await,
        Message::Keepalive
    ));
    assert_eq!(candidate.fsm.state(), SessionState::Established);
    assert!(!candidate.collision_verdict_pending());
    assert!(candidate.collision_verdict_timer.is_none());
    assert!(matches!(
        recv_peer_up_after_export_context(&mut rib_rx).await,
        RibUpdate::PeerUp { session_id: 2, .. }
    ));
}

#[tokio::test]
async fn collision_candidate_loser_sends_cease_without_keepalive() {
    let (mut candidate, mut rib_rx, mut remote) = candidate_waiting_for_verdict().await;

    assert_eq!(
        candidate.handle_command(PeerCommand::CollisionDump).await,
        ControlFlow::Break(())
    );

    // The first message after our OPEN is the Cease: the peer never saw a
    // KEEPALIVE from the losing connection.
    let Message::Notification(notification) = read_single_bgp_message(&mut remote).await else {
        panic!("the loser must send Cease 6/7 before any KEEPALIVE");
    };
    assert_eq!(notification.code, NotificationCode::Cease);
    assert_eq!(
        notification.subcode,
        cease_subcode::CONNECTION_COLLISION_RESOLUTION
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "the loser never reached the RIB"
    );
}

#[tokio::test]
async fn primary_session_is_not_held_for_a_collision_verdict() {
    let (mut primary, _rib_rx) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(1));
    let (local, _remote) = connected_stream_pair().await;
    primary.test_install_stream(local);
    primary.drive_fsm(Event::ManualStart).await;
    primary
        .read_buf
        .buf
        .extend_from_slice(&encoded_peer_open_and_keepalive());
    primary.process_read_buffer().await;
    assert_eq!(primary.fsm.state(), SessionState::Established);
    assert!(primary.collision_verdict_timer.is_none());
}

/// A lost verdict must not wedge the candidate: through the real run loop it
/// leaves `OpenConfirm` after `COLLISION_VERDICT_TIMEOUT` and reports
/// `BackToIdle`, which is what makes `PeerManager` drop it.
#[tokio::test(start_paused = true)]
async fn collision_candidate_without_verdict_falls_to_idle() {
    let (local, mut remote) = connected_stream_pair().await;
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (notify_tx, mut notify_rx) = crate::handle::session_notification_channel(metrics.clone());
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut candidate = PeerSession::new_inbound_with_identity_and_lifecycle(
        config,
        metrics,
        cmd_rx,
        rib_tx,
        None,
        None,
        local,
        Some(notify_tx),
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::inbound_candidate(7),
        None,
        None,
        crate::TcpAoRotationGeneration::STARTUP,
    );
    let session = tokio::spawn(async move { candidate.run().await });
    cmd_tx.send(PeerCommand::Start).await.unwrap();
    assert!(matches!(
        read_single_bgp_message(&mut remote).await,
        Message::Open(_)
    ));
    remote
        .write_all(&encoded_peer_open_and_keepalive())
        .await
        .unwrap();

    let entered_open_confirm = tokio::time::Instant::now();
    assert!(matches!(
        notify_rx.recv().await.unwrap(),
        SessionNotification::OpenReceived { session_id: 7, .. }
    ));
    // The deadline is the verdict timer, not the 90 s hold timer.
    let Message::Notification(notification) = read_single_bgp_message(&mut remote).await else {
        panic!("a candidate without a verdict must close with a NOTIFICATION, not KEEPALIVE");
    };
    assert_eq!(notification.code, NotificationCode::HoldTimerExpired);
    let waited = entered_open_confirm.elapsed();
    assert!(
        waited >= fsm::COLLISION_VERDICT_TIMEOUT && waited < Duration::from_secs(90),
        "closed after {waited:?}"
    );
    assert!(matches!(
        notify_rx.recv().await.unwrap(),
        SessionNotification::BackToIdle { session_id: 7, .. }
    ));
    assert!(rib_rx.try_recv().is_err(), "never registered with the RIB");

    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    session.await.unwrap().unwrap();
}

async fn claim(candidate: &mut PeerSession) -> bool {
    let (reply, claimed) = oneshot::channel();
    assert_eq!(
        candidate
            .handle_command(PeerCommand::ClaimCollisionPromotion { reply })
            .await,
        ControlFlow::Continue(())
    );
    claimed.await.unwrap()
}

async fn committed_before_open() -> (
    PeerSession,
    mpsc::Receiver<RibUpdate>,
    TcpStream,
    mpsc::Receiver<SessionLifecycleNotification>,
) {
    let (mut candidate, rib) = make_test_session_with_metrics_and_identity(
        BgpMetrics::new(),
        SessionIdentity::inbound_candidate(2),
    );
    let (local, remote) = connected_stream_pair().await;
    candidate.test_install_stream(local);
    candidate.drive_fsm(Event::ManualStart).await;
    assert!(claim(&mut candidate).await);
    let (tx, lifecycle) = mpsc::channel(8);
    candidate.session_lifecycle_tx = Some(tx);
    candidate
        .established
        .registration()
        .commit_collision_promotion();
    (candidate, rib, remote, lifecycle)
}

#[tokio::test]
async fn activation_before_open_reports_open_sent_without_waiting_for_input() {
    let (mut candidate, _rib, _remote, mut lifecycle) = committed_before_open().await;
    candidate.release_collision_hold().await;
    assert!(matches!(
        lifecycle.try_recv(),
        Ok(SessionLifecycleNotification::StateChanged {
            role: SessionRole::Primary,
            old: None,
            new: SessionState::OpenSent,
            ..
        })
    ));
    assert!(lifecycle.try_recv().is_err());
}

async fn check_late_activation(timer: bool) {
    let (mut candidate, _rib, _remote, mut lifecycle) = committed_before_open().await;
    candidate
        .read_buf
        .buf
        .extend_from_slice(&encoded_peer_open_and_keepalive());
    candidate.process_read_buffer().await;
    assert!(matches!(
        lifecycle.try_recv(),
        Ok(SessionLifecycleNotification::StateChanged {
            role: SessionRole::Primary,
            old: Some(SessionState::OpenSent),
            new: SessionState::OpenConfirm,
            ..
        })
    ));
    if timer {
        candidate.expire_collision_verdict_wait().await;
    } else {
        candidate.release_collision_hold().await;
    }
    assert!(matches!(
        lifecycle.try_recv(),
        Ok(SessionLifecycleNotification::StateChanged {
            role: SessionRole::Primary,
            old: Some(SessionState::OpenConfirm),
            new: SessionState::Established,
            ..
        })
    ));
    assert!(lifecycle.try_recv().is_err());
}

#[tokio::test]
async fn late_activation_does_not_repeat_primary_open_confirm() {
    Box::pin(check_late_activation(false)).await;
}

#[tokio::test]
async fn verdict_timer_does_not_repeat_primary_open_confirm() {
    Box::pin(check_late_activation(true)).await;
}

#[tokio::test]
async fn committed_candidate_reports_open_confirm_before_a_remote_keepalive() {
    let (mut candidate, _rib, _remote) = candidate_waiting_for_verdict().await;
    candidate.read_buf.buf.clear();
    assert!(claim(&mut candidate).await);
    let (tx, mut lifecycle) = mpsc::channel(2);
    candidate.session_lifecycle_tx = Some(tx);
    candidate
        .established
        .registration()
        .commit_collision_promotion();
    candidate.expire_collision_verdict_wait().await;
    assert_eq!(candidate.fsm.state(), SessionState::OpenConfirm);
    assert!(matches!(
        lifecycle.try_recv(),
        Ok(SessionLifecycleNotification::StateChanged {
            role: SessionRole::Primary,
            old: None,
            new: SessionState::OpenConfirm,
            ..
        })
    ));
    assert!(lifecycle.try_recv().is_err());
}

#[tokio::test]
async fn committed_candidate_reports_primary_prefix_warning() {
    let (mut candidate, _rib, _remote) = candidate_waiting_for_verdict().await;
    assert!(claim(&mut candidate).await);
    candidate
        .established
        .registration()
        .commit_collision_promotion();
    candidate.expire_collision_verdict_wait().await;
    assert_eq!(candidate.fsm.state(), SessionState::Established);
    let (tx, mut warnings) = crate::session_notification_channel(BgpMetrics::new());
    candidate.session_notify_tx = Some(tx);
    candidate.config.max_prefixes_ipv4 = Some(2);
    candidate.config.max_prefix_warning_percent = Some(50);
    candidate
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    let SessionNotification::MaxPrefixWarning { role, .. } = warnings.try_recv().unwrap() else {
        panic!("expected a max-prefix warning");
    };
    assert_eq!(role, SessionRole::Primary);
}

/// If promotion commits but activation is lost, the timer releases the winner.
#[tokio::test]
async fn committed_candidate_completes_promotion_without_activation() {
    let (mut candidate, mut rib_rx, mut remote) = candidate_waiting_for_verdict().await;
    candidate.set_retain_pre_policy(true);
    let metrics = candidate.metrics.clone();
    let retained = || {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_import_retained_routes")
            .map(|family| family.get_metric()[0].get_gauge().get_value())
    };
    assert_eq!(retained(), None);
    assert!(claim(&mut candidate).await);
    assert!(candidate.collision_verdict_pending(), "still holding");
    assert_eq!(candidate.fsm.state(), SessionState::OpenConfirm);
    assert!(rib_rx.try_recv().is_err());

    let (event_tx, mut events) = mpsc::channel(2);
    candidate.session_event_tx = Some(event_tx);
    candidate.emit_notification_event(
        SessionNotificationDirection::Received,
        &test_notification(),
        None,
    );
    assert_eq!(
        events.try_recv().unwrap().role,
        SessionRole::InboundCandidate
    );
    // The manager finished inheriting the predecessor's state.
    assert!(candidate.collision_verdict_timer.is_some());
    candidate
        .established
        .registration()
        .commit_collision_promotion();
    candidate.emit_notification_event(
        SessionNotificationDirection::Received,
        &test_notification(),
        None,
    );
    assert_eq!(events.try_recv().unwrap().role, SessionRole::Primary);
    let (tx, mut lifecycle) = mpsc::channel(2);
    candidate.session_lifecycle_tx = Some(tx);
    candidate.expire_collision_verdict_wait().await;
    assert!(matches!(
        lifecycle.try_recv().unwrap(),
        SessionLifecycleNotification::StateChanged {
            role: SessionRole::Primary,
            old: None,
            new: SessionState::OpenConfirm,
            ..
        }
    ));
    assert!(matches!(
        lifecycle.try_recv().unwrap(),
        SessionLifecycleNotification::StateChanged {
            role: SessionRole::Primary,
            new: SessionState::Established,
            ..
        }
    ));
    assert!(matches!(
        read_single_bgp_message(&mut remote).await,
        Message::Keepalive
    ));
    assert_eq!(candidate.fsm.state(), SessionState::Established);
    assert!(!candidate.collision_verdict_pending());
    assert!(matches!(
        recv_peer_up_after_export_context(&mut rib_rx).await,
        RibUpdate::PeerUp { session_id: 2, .. }
    ));
    candidate.publish_retained_routes();
    assert_eq!(retained(), Some(0.0));
    candidate
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    candidate.publish_retained_routes();
    assert_eq!(retained(), Some(1.0));
    drop(candidate);
    assert_eq!(retained(), Some(0.0));
}

/// A candidate that already fell to Idle refuses the claim, so the manager
/// keeps its primary.
#[tokio::test]
async fn idle_candidate_refuses_promotion_claim() {
    let (mut candidate, mut rib_rx, _remote) = candidate_waiting_for_verdict().await;
    candidate.expire_collision_verdict_wait().await;
    assert_eq!(candidate.fsm.state(), SessionState::Idle);
    assert!(!claim(&mut candidate).await);
    assert!(rib_rx.try_recv().is_err());
}

/// A candidate running its real event loop, after our OPEN went out on the
/// accepted connection. Outbound reconnects dial `redial_to`.
struct RunningCandidate {
    commands: mpsc::Sender<PeerCommand>,
    notify_rx: crate::handle::SessionNotificationReceiver,
    rib_rx: mpsc::Receiver<RibUpdate>,
    remote: TcpStream,
    session: tokio::task::JoinHandle<Result<(), TransportError>>,
    registration: crate::handle::RibRegistrationState,
}

impl RunningCandidate {
    async fn start(redial_to: std::net::SocketAddr) -> Self {
        let (local, mut remote) = connected_stream_pair().await;
        let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
        peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
        peer_config.connect_retry_secs = 5;
        let config = TransportConfig::new(peer_config, redial_to);
        let metrics = BgpMetrics::new();
        let (notify_tx, notify_rx) = crate::handle::session_notification_channel(metrics.clone());
        let (commands, cmd_rx) = mpsc::channel(8);
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let mut candidate = PeerSession::new_inbound_with_identity_and_lifecycle(
            config,
            metrics,
            cmd_rx,
            rib_tx,
            None,
            None,
            local,
            Some(notify_tx),
            None,
            None,
            None,
            None,
            false,
            SessionIdentity::inbound_candidate(7),
            None,
            None,
            crate::TcpAoRotationGeneration::STARTUP,
        );
        let registration = candidate.established.registration().clone();
        let session = tokio::spawn(async move { candidate.run().await });
        commands.send(PeerCommand::Start).await.unwrap();
        assert!(matches!(
            read_single_bgp_message(&mut remote).await,
            Message::Open(_)
        ));
        Self {
            commands,
            notify_rx,
            rib_rx,
            remote,
            session,
            registration,
        }
    }

    async fn claim(&self) -> bool {
        let (reply, claimed) = oneshot::channel();
        self.commands
            .send(PeerCommand::ClaimCollisionPromotion { reply })
            .await
            .unwrap();
        claimed.await.unwrap()
    }

    async fn peer_open(&mut self) {
        self.remote
            .write_all(&encoded_peer_open_and_keepalive())
            .await
            .unwrap();
        assert!(matches!(
            self.notify_rx.recv().await.unwrap(),
            SessionNotification::OpenReceived { session_id: 7, .. }
        ));
    }

    async fn shutdown(self) {
        self.commands.send(PeerCommand::Shutdown).await.unwrap();
        self.session.await.unwrap().unwrap();
    }
}

/// A candidate that lost its accepted connection keeps its reconnect timer and
/// dials the peer again. On the new connection it reaches the same FSM and
/// hold states as a candidate still on its accepted socket, so the claim must
/// remember the fall to Idle rather than read the current state.
#[tokio::test(start_paused = true)]
async fn candidate_redialed_after_idle_refuses_promotion_claim() {
    let redial = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut candidate = RunningCandidate::start(redial.local_addr().unwrap()).await;
    candidate.peer_open().await;

    // The verdict timer closes the accepted connection...
    tokio::time::advance(fsm::COLLISION_VERDICT_TIMEOUT).await;
    assert!(matches!(
        candidate.notify_rx.recv().await.unwrap(),
        SessionNotification::BackToIdle { session_id: 7, .. }
    ));
    // ...and the reconnect timer dials a new one, which sends our OPEN. The
    // peer answers, so the redialed session is held for a verdict exactly as
    // the accepted one was.
    tokio::time::advance(Duration::from_secs(6)).await;
    let (redialed, _) = redial.accept().await.unwrap();
    candidate.remote = redialed;
    assert!(matches!(
        read_single_bgp_message(&mut candidate.remote).await,
        Message::Open(_)
    ));
    candidate.peer_open().await;

    assert!(
        !candidate.claim().await,
        "a redialed session no longer represents the OPEN that was resolved"
    );
    candidate.shutdown().await;
}

/// A claimed candidate whose promotion never committed inherits no
/// registration: when the verdict timer fires it must close like an unclaimed
/// candidate, not release itself as a second live writer beside the primary.
#[tokio::test(start_paused = true)]
async fn claimed_uncommitted_candidate_closes_on_verdict_timeout() {
    let mut candidate = RunningCandidate::start("127.0.0.1:1".parse().unwrap()).await;
    assert!(candidate.claim().await);
    candidate.peer_open().await;

    tokio::time::advance(fsm::COLLISION_VERDICT_TIMEOUT).await;
    let message = read_single_bgp_message(&mut candidate.remote).await;
    assert!(
        matches!(
            &message,
            Message::Notification(notification)
                if notification.code == NotificationCode::HoldTimerExpired
        ),
        "an uncommitted claimed candidate must close: {message:?}"
    );
    assert!(matches!(
        candidate.notify_rx.recv().await.unwrap(),
        SessionNotification::BackToIdle { session_id: 7, .. }
    ));
    assert!(
        candidate.rib_rx.try_recv().is_err(),
        "an uncommitted candidate must never report PeerUp"
    );
    candidate.shutdown().await;
}

/// A candidate promoted before the peer's OPEN (the primary fell to Idle
/// first) is released by activation, so its later OPEN runs the normal FSM.
#[tokio::test(start_paused = true)]
async fn candidate_promoted_before_open_is_not_held_after_activation() {
    let mut candidate = RunningCandidate::start("127.0.0.1:1".parse().unwrap()).await;
    assert!(candidate.claim().await);
    let (reply, activated) = oneshot::channel();
    candidate
        .commands
        .send(PeerCommand::ActivateMaxPrefixMetrics {
            notification_idle_failures: 0,
            reply,
        })
        .await
        .unwrap();
    activated.await.unwrap();

    candidate.peer_open().await;
    assert!(matches!(
        read_single_bgp_message(&mut candidate.remote).await,
        Message::Keepalive
    ));
    assert!(matches!(
        recv_peer_up_after_export_context(&mut candidate.rib_rx).await,
        RibUpdate::PeerUp { session_id: 7, .. }
    ));
    candidate.shutdown().await;
}

/// A candidate promoted before OPEN still completes if activation is lost.
#[tokio::test(start_paused = true)]
async fn candidate_claimed_before_open_is_released_without_activation() {
    let mut candidate = RunningCandidate::start("127.0.0.1:1".parse().unwrap()).await;
    assert!(candidate.claim().await);
    candidate.registration.commit_collision_promotion();

    candidate.peer_open().await;
    tokio::time::advance(fsm::COLLISION_VERDICT_TIMEOUT).await;
    let message = read_single_bgp_message(&mut candidate.remote).await;
    assert!(
        matches!(message, Message::Keepalive),
        "the claimed winner must not be closed: {message:?}"
    );
    assert!(matches!(
        recv_peer_up_after_export_context(&mut candidate.rib_rx).await,
        RibUpdate::PeerUp { session_id: 7, .. }
    ));
    candidate.shutdown().await;
}

/// Promotion committed and activation lost, as above, but the peer closes in
/// `OpenConfirm` and again before its next OPEN. The winner is the neighbor's
/// only session, so it keeps retrying and can still establish.
#[tokio::test]
async fn committed_candidate_keeps_retrying_after_losing_its_connection() {
    let (mut candidate, mut rib_rx, _remote) = candidate_waiting_for_verdict().await;
    assert!(claim(&mut candidate).await);
    candidate
        .established
        .registration()
        .commit_collision_promotion();
    candidate.handle_tcp_read_result(Ok(0)).await;
    assert_eq!(candidate.fsm.state(), SessionState::Idle);
    assert!(candidate.reconnect_timer.is_some());

    let (local, _remote) = connected_stream_pair().await;
    candidate.test_install_stream(local);
    candidate.drive_fsm(Event::ManualStart).await;
    assert_eq!(candidate.fsm.state(), SessionState::OpenSent);
    candidate.handle_tcp_read_result(Ok(0)).await;
    assert_eq!(candidate.fsm.state(), SessionState::Active);
    assert!(candidate.timers.connect_retry.is_some());

    let (local, _remote) = connected_stream_pair().await;
    candidate.test_install_stream(local);
    candidate.drive_fsm(Event::TcpConnectionConfirmed).await;
    candidate
        .read_buf
        .buf
        .extend_from_slice(&encoded_peer_open_and_keepalive());
    candidate.process_read_buffer().await;
    assert_eq!(candidate.fsm.state(), SessionState::OpenConfirm);
    candidate.expire_collision_verdict_wait().await;
    assert_eq!(candidate.fsm.state(), SessionState::Established);
    assert!(matches!(
        recv_peer_up_after_export_context(&mut rib_rx).await,
        RibUpdate::PeerUp { session_id: 2, .. }
    ));
}

/// Only a connection that waits for the collision verdict can be promoted,
/// and a promotion that is asked for twice keeps its claim.
#[tokio::test]
async fn only_a_waiting_candidate_can_be_claimed_for_promotion() {
    let (mut primary, _rib) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(1));
    assert!(!claim(&mut primary).await);
    assert!(matches!(
        primary.collision_hold,
        fsm::CollisionHold::Released
    ));

    let (mut candidate, _rib, _remote) = candidate_waiting_for_verdict().await;
    assert!(claim(&mut candidate).await);
    assert!(claim(&mut candidate).await);
    assert!(matches!(
        candidate.collision_hold,
        fsm::CollisionHold::Claimed(_)
    ));
}
