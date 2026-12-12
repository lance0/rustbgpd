use super::*;
use rustbgpd_rib::{EvpnRecoveryExhaustionCause, EvpnRecoveryReset, EvpnRecoveryResetOutcome};

fn request(session: &PeerSession) -> EvpnRecoveryReset {
    EvpnRecoveryReset {
        peer: PeerId::from_addr(session.peer_ip),
        session_id: session.session_identity.id,
        outbound: session.outbound_tx.clone(),
        cause: EvpnRecoveryExhaustionCause::PeerLimit,
        limiting_peer: Some(PeerId::from_addr(session.peer_ip)),
        attempted_peer_bytes: 17,
        attempted_daemon_bytes: 18,
        peer_limit_bytes: 16,
        daemon_limit_bytes: 256,
    }
}

async fn execute_reset(
    session: &mut PeerSession,
    request: EvpnRecoveryReset,
) -> EvpnRecoveryResetOutcome {
    let (reply, receipt) = tokio::sync::oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::ResetEvpnRecoverySession { request, reply })
            .await,
        ControlFlow::Continue(())
    );
    receipt.await.expect("session execution receipt")
}

fn accepted_resets(session: &PeerSession) -> f64 {
    counter_samples(
        &session.metrics,
        "bgp_evpn_recovery_provenance_exhausted_total",
    )
    .iter()
    .map(|(_, count)| count)
    .sum()
}

#[tokio::test]
async fn evpn_recovery_guard_current_idle_token_does_not_start_or_count() {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);
    let reset = request(&session);
    assert!(!reset.outbound.is_closed());
    assert_eq!(
        execute_reset(&mut session, reset).await,
        EvpnRecoveryResetOutcome::Rejected
    );
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_eq!(accepted_resets(&session), 0.0);
    assert!(rib.try_recv().is_err());
}

#[tokio::test]
async fn evpn_recovery_queued_before_tcp_loss_cannot_reset_same_actor_reconnect() {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let reset = request(&session);
    session.drive_fsm(Event::TcpConnectionFails).await;
    assert!(reset.outbound.is_closed());
    assert_eq!(session.fsm.state(), SessionState::Idle);
    while rib.try_recv().is_ok() {}
    assert_eq!(
        execute_reset(&mut session, reset.clone()).await,
        EvpnRecoveryResetOutcome::Rejected
    );
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_eq!(accepted_resets(&session), 0.0);
    let (client, _replacement_server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert_eq!(session.session_identity.id, reset.session_id);
    assert_eq!(
        execute_reset(&mut session, reset).await,
        EvpnRecoveryResetOutcome::Rejected
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_eq!(accepted_resets(&session), 0.0);
}

#[tokio::test]
async fn evpn_recovery_guard_reset_counts_once_and_fences_same_actor_reconnect() {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib.try_recv().is_ok() {}
    let reset = request(&session);
    assert_eq!(
        execute_reset(&mut session, reset.clone()).await,
        EvpnRecoveryResetOutcome::Executed
    );
    let notification = read_until_notification(&mut server).await;
    assert_eq!(notification.subcode, cease_subcode::ADMINISTRATIVE_RESET);
    assert_eq!(
        rustbgpd_wire::notification::decode_shutdown_communication(&notification.data).unwrap(),
        "recovery_provenance_exhausted"
    );
    assert_eq!(accepted_resets(&session), 1.0);
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert!(reset.outbound.is_closed());
    assert_eq!(
        execute_reset(&mut session, reset.clone()).await,
        EvpnRecoveryResetOutcome::Rejected
    );
    assert_eq!(
        session.fsm.state(),
        SessionState::Idle,
        "stale reset must not invoke ManualStart"
    );
    assert_eq!(accepted_resets(&session), 1.0);

    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert_eq!(session.session_identity.id, reset.session_id);
    assert!(!session.outbound_tx.same_channel(&reset.outbound));
    assert_eq!(
        execute_reset(&mut session, reset).await,
        EvpnRecoveryResetOutcome::Rejected
    );
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_eq!(accepted_resets(&session), 1.0);
    let fresh = request(&session);
    assert_eq!(
        execute_reset(&mut session, fresh).await,
        EvpnRecoveryResetOutcome::Executed
    );
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_eq!(accepted_resets(&session), 2.0);
}

#[tokio::test]
async fn evpn_recovery_guard_rejects_wrong_actor_peer_or_connection() {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib.try_recv().is_ok() {}
    let original = request(&session);
    for wrong in ["actor", "peer", "connection", "closed"] {
        let mut reset = original.clone();
        let (_keep_receiver, _keep_sender) = match wrong {
            "actor" => {
                reset.session_id += 1;
                (None, None)
            }
            "peer" => {
                reset.peer = PeerId::from_addr("192.0.2.99".parse().unwrap());
                (None, None)
            }
            _ => {
                let (sender, receiver) = mpsc::channel(1);
                reset.outbound = sender.clone();
                if wrong == "closed" {
                    drop(receiver);
                    (None, Some(sender))
                } else {
                    (Some(receiver), Some(sender))
                }
            }
        };
        assert_eq!(
            execute_reset(&mut session, reset).await,
            EvpnRecoveryResetOutcome::Rejected
        );
        assert_eq!(session.fsm.state(), SessionState::Established, "{wrong}");
        assert_eq!(accepted_resets(&session), 0.0, "{wrong}");
        assert!(rib.try_recv().is_err(), "{wrong}");
    }
}

fn pending_reconnect_secs(session: &PeerSession) -> u64 {
    session
        .reconnect_timer
        .as_ref()
        .expect("fall to Idle must arm the deferred reconnect")
        .deadline()
        .saturating_duration_since(tokio::time::Instant::now())
        .as_secs()
}

/// Two consecutive automated EVPN recovery resets must keep and escalate the
/// NOTIFICATION reconnect backoff streak (same doubling curve as a sent
/// Cease/8), while keeping the wire NOTIFICATION (`Cease/4` with
/// `recovery_provenance_exhausted`) and GR purge unchanged. An operator
/// administrative reset afterwards still clears the streak.
#[tokio::test(start_paused = true)]
async fn evpn_recovery_reset_escalates_notification_backoff_and_operator_reset_clears_it() {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);

    // Cycle 1: first automated recovery reset -> base wait (30s), streak = 1.
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib.try_recv().is_ok() {}
    let reset1 = request(&session);
    assert_eq!(
        execute_reset(&mut session, reset1).await,
        EvpnRecoveryResetOutcome::Executed
    );
    let notif1 = read_until_notification(&mut server).await;
    assert_eq!(notif1.code, NotificationCode::Cease);
    assert_eq!(notif1.subcode, cease_subcode::ADMINISTRATIVE_RESET);
    assert_eq!(
        rustbgpd_wire::notification::decode_shutdown_communication(&notif1.data).unwrap(),
        "recovery_provenance_exhausted"
    );
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert!(session.gr_retained_connection.get().is_none());
    assert!(!session.local_notification_teardown);
    assert_eq!(
        (
            pending_reconnect_secs(&session),
            session.notification_idle_failures,
        ),
        (30, 1),
        "first automated EVPN recovery reset must record streak 1 at base wait"
    );

    // Cycle 2: second consecutive automated recovery reset -> doubled wait (60s), streak = 2.
    session.reconnect_timer = None;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib.try_recv().is_ok() {}
    let reset2 = request(&session);
    assert_eq!(
        execute_reset(&mut session, reset2).await,
        EvpnRecoveryResetOutcome::Executed
    );
    let notif2 = read_until_notification(&mut server).await;
    assert_eq!(notif2.code, NotificationCode::Cease);
    assert_eq!(notif2.subcode, cease_subcode::ADMINISTRATIVE_RESET);
    assert_eq!(
        rustbgpd_wire::notification::decode_shutdown_communication(&notif2.data).unwrap(),
        "recovery_provenance_exhausted"
    );
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert!(session.gr_retained_connection.get().is_none());
    assert!(!session.local_notification_teardown);
    assert_eq!(
        (
            pending_reconnect_secs(&session),
            session.notification_idle_failures,
        ),
        (60, 2),
        "second consecutive automated EVPN recovery reset must double wait and reach streak 2"
    );

    // Operator administrative reset still clears the streak back to (30, 0).
    session.reconnect_timer = None;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert_eq!(
        session
            .handle_command(PeerCommand::AdministrativeReset { reason: None })
            .await,
        ControlFlow::Continue(())
    );
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_eq!(
        (
            pending_reconnect_secs(&session),
            session.notification_idle_failures,
        ),
        (30, 0),
        "operator administrative reset must still clear the reconnect backoff streak"
    );
}

/// Under RFC 8538 Notification GR (N-bit), automated EVPN recovery resets keep
/// wrapping Cease/4 in Cease/9 (Hard Reset) and purging GR routes while still
/// escalating the NOTIFICATION reconnect backoff streak.
#[tokio::test(start_paused = true)]
async fn evpn_recovery_reset_under_notification_gr_keeps_hard_reset_and_escalates_backoff() {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);
    let expected_inner =
        rustbgpd_wire::notification::encode_shutdown_communication("recovery_provenance_exhausted");
    let mut expected_data = vec![
        NotificationCode::Cease.as_u8(),
        cease_subcode::ADMINISTRATIVE_RESET,
    ];
    expected_data.extend_from_slice(&expected_inner);

    for (expected_wait, expected_streak) in [(30, 1), (60, 2)] {
        session.reconnect_timer = None;
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        super::run_loop::negotiate_graceful_restart(&mut session, true);
        while rib.try_recv().is_ok() {}

        let reset = request(&session);
        assert_eq!(
            execute_reset(&mut session, reset).await,
            EvpnRecoveryResetOutcome::Executed
        );
        let notif = read_until_notification(&mut server).await;
        assert_eq!(notif.code, NotificationCode::Cease);
        assert_eq!(notif.subcode, cease_subcode::HARD_RESET);
        assert_eq!(notif.data.as_ref(), expected_data.as_slice());
        assert_eq!(session.fsm.state(), SessionState::Idle);
        assert!(
            session.gr_retained_connection.get().is_none(),
            "EVPN recovery reset must not retain routes under Notification GR"
        );
        let mut saw_peer_down = false;
        while let Ok(update) = rib.try_recv() {
            assert!(
                !matches!(update, RibUpdate::PeerGracefulRestart { .. }),
                "EVPN recovery reset must purge rather than retain routes"
            );
            if matches!(update, RibUpdate::PeerDown { .. }) {
                saw_peer_down = true;
            }
        }
        assert!(saw_peer_down, "RIB must receive PeerDown");
        assert_eq!(
            (
                pending_reconnect_secs(&session),
                session.notification_idle_failures,
            ),
            (expected_wait, expected_streak),
        );
    }
}
