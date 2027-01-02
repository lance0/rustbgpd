use super::*;

/// Load-bearing: storing raw I/O text leaks the sentinel, and dropping the
/// read cause or the clean EOF leaves an older error as the last one.
#[tokio::test]
async fn tcp_reader_error_is_bounded_and_clean_eof_replaces_an_older_error() {
    let (mut failed, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (event_tx, mut event_rx) = mpsc::channel(1);
    failed.session_event_tx = Some(event_tx);
    failed.last_error = "prior".to_string();
    failed
        .handle_tcp_read_result(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "secret reader detail",
        )))
        .await;
    assert_eq!(
        failed.last_error,
        "TCP reader I/O failure (ConnectionReset)"
    );
    assert!(!failed.last_error.contains("secret"));
    assert!(matches!(
        event_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let (mut eof, _rib_rx) = make_test_session_with_rib(65001, 65002);
    eof.last_error = "prior".to_string();
    eof.handle_tcp_read_result(Ok(0)).await;
    assert_eq!(eof.last_error, "closed without NOTIFICATION");
    assert_ne!(eof.last_error_unix_ms, 0);

    // Before Established it says less than the NOTIFICATION of an earlier try.
    let refusal = "received NOTIFICATION 2/2 (Bad Peer AS)";
    let (mut refused, _rib_rx) = make_test_session_with_rib(65001, 65002);
    refused.last_error = refusal.to_string();
    refused.handle_tcp_read_result(Ok(0)).await;
    assert_eq!(refused.last_error, refusal);

    // The close that follows our own maintenance Cease is not a new error.
    let (mut stopped, _rib_rx) = make_test_session_with_rib(65001, 65002);
    stopped.last_error = "prior".to_string();
    stopped.record_notification_cause(
        SessionNotificationDirection::Sent,
        &rustbgpd_wire::NotificationMessage::new(
            rustbgpd_wire::NotificationCode::Cease,
            rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_SHUTDOWN,
            Bytes::new(),
        ),
        None,
    );
    stopped.handle_tcp_read_result(Ok(0)).await;
    assert_eq!(stopped.last_error, "prior");
}

/// An iBGP neighbor that peers with a loopback refuses or closes connections
/// from the interface address the system picks. The error names both.
#[tokio::test]
async fn a_neighbor_that_ends_our_connection_shows_the_source_address() {
    async fn errors(flaps: u64, change: impl Fn(&mut TransportConfig)) -> [String; 2] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
        session.flap_count = flaps;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        session.config.remote_addr = listener.local_addr().unwrap();
        change(&mut session.config);
        session.test_install_stream(
            TcpStream::connect(session.config.remote_addr)
                .await
                .unwrap(),
        );
        session.handle_tcp_read_result(Ok(0)).await;
        let closed = session.last_error.clone();
        drop(listener);
        session.start_connect_attempt();
        let refused = io::poll_connect(&mut session.connect_task).await;
        let refused = refused.unwrap().unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        [closed, refused.to_string()]
    }
    for error in errors(0, |_| ()).await {
        assert!(
            error.contains("; connected from 127.0.0.1 because local_address is not set"),
            "{error}"
        );
    }
    // The configured address is no surprise, and eBGP rarely uses a loopback.
    let configured = |config: &mut TransportConfig| {
        config.local_address = Some("127.0.0.1".parse().unwrap());
    };
    let external = |config: &mut TransportConfig| config.peer.remote_asn = 65002;
    // A session that was up before did not fail because of its address.
    let worked = errors(1, |_| ()).await;
    for error in [
        errors(0, configured).await,
        errors(0, external).await,
        worked,
    ]
    .concat()
    {
        assert!(!error.contains("local_address"), "{error}");
    }
}

/// Load-bearing: a local administrative stop deliberately leaves `last_error`
/// alone, and transport and Cease/8 teardowns record their own causes. Reading
/// `last_error` at the transition reports the seeded value for all three.
#[tokio::test]
async fn established_loss_carries_its_own_teardown_cause() {
    async fn lost_cause(teardown: impl AsyncFnOnce(&mut PeerSession)) -> (String, String) {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::channel(16);
        session.session_lifecycle_tx = Some(lifecycle_tx);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        session.last_error = "prior".to_string();
        teardown(&mut session).await;
        let mut lost = Vec::new();
        while let Ok(SessionLifecycleNotification::StateChanged {
            old,
            teardown_cause,
            ..
        }) = lifecycle_rx.try_recv()
        {
            if old == Some(SessionState::Established) {
                lost.push(teardown_cause.expect("loss carries a cause"));
            } else {
                assert_eq!(teardown_cause, None);
            }
        }
        let [cause] = <[String; 1]>::try_from(lost).expect("exactly one loss");
        (cause, session.last_error.clone())
    }

    let (cause, last_error) = lost_cause(async |session| {
        session
            .drive_fsm(Event::ManualStop {
                reason: Some(Bytes::from_static(b"\x03bye")),
            })
            .await;
    })
    .await;
    assert_eq!(
        cause,
        "sent NOTIFICATION 6/2 (Administrative Shutdown): \"bye\""
    );
    assert_eq!(last_error, "prior");

    let (cause, _) = lost_cause(async |session| {
        session
            .handle_tcp_read_result(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "secret reader detail",
            )))
            .await;
    })
    .await;
    assert_eq!(cause, "TCP reader I/O failure (ConnectionReset)");

    let (cause, _) = lost_cause(async |session| {
        session.trigger_outbound_out_of_resources_teardown(
            crate::handle::SessionFailureCause::OutboundSaturation,
        );
        session
            .handle_writer_exit(Ok(Err(super::writer::WriterExit::TornDown)))
            .await;
    })
    .await;
    assert_eq!(
        cause,
        "sent NOTIFICATION 6/8 (Out of Resources); outbound writer queue saturated"
    );
}

/// Load-bearing: raw writer or `JoinError` rendering leaks either sentinel;
/// collapsing panic and cancellation or changing a clean exit replaces one of
/// the exact bounded/seeded assertions.
#[tokio::test]
async fn writer_io_and_join_failure_are_bounded() {
    let (mut io_session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (event_tx, mut event_rx) = mpsc::channel(1);
    io_session.session_event_tx = Some(event_tx);
    io_session
        .handle_writer_exit(Ok(Err(super::writer::WriterExit::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "secret writer detail",
        )))))
        .await;
    assert_eq!(io_session.last_error, "TCP writer I/O failure (BrokenPipe)");
    assert!(!io_session.last_error.contains("secret"));
    assert!(matches!(
        event_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let join = tokio::spawn(async { panic!("secret panic detail") }).await;
    let (mut panic_session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    panic_session.handle_writer_exit(join.map(|_| Ok(()))).await;
    assert_eq!(panic_session.last_error, "TCP writer task panicked");
    assert!(!panic_session.last_error.contains("secret"));

    let cancelled = tokio::spawn(std::future::pending::<()>());
    cancelled.abort();
    let cancelled = cancelled.await;
    let (mut cancelled_session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    cancelled_session
        .handle_writer_exit(cancelled.map(|()| Ok(())))
        .await;
    assert_eq!(cancelled_session.last_error, "TCP writer task cancelled");

    let (mut clean, _rib_rx) = make_test_session_with_rib(65001, 65002);
    clean.last_error = "prior actionable failure".to_string();
    clean.handle_writer_exit(Ok(Ok(()))).await;
    assert_eq!(clean.last_error, "prior actionable failure");
}

/// Load-bearing: removing the pending-cause guards lets consequential writer
/// or reader I/O replace the exact-export cause; never clearing the latch keeps
/// the final independent read failure from becoming visible.
#[tokio::test]
async fn outbound_root_cause_survives_writer_exit() {
    let cause = crate::handle::SessionFailureCause::PostCommitInvariant;
    for exit in [
        super::writer::WriterExit::TornDown,
        super::writer::WriterExit::Io(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "secondary writer detail",
        )),
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        session.pending_outbound_teardown_cause = Some(cause);
        session.last_error = cause.to_string();
        session.handle_writer_exit(Ok(Err(exit))).await;
        assert_eq!(session.last_error, cause.to_string());
        assert!(session.pending_outbound_teardown_cause.is_none());
    }

    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.pending_outbound_teardown_cause = Some(cause);
    session.last_error = cause.to_string();
    session
        .handle_tcp_read_result(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "consequential reader detail",
        )))
        .await;
    assert_eq!(session.last_error, cause.to_string());
    assert_eq!(session.pending_outbound_teardown_cause, Some(cause));
    session
        .handle_writer_exit(Ok(Err(super::writer::WriterExit::TornDown)))
        .await;
    assert!(session.pending_outbound_teardown_cause.is_none());
    session
        .handle_tcp_read_result(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "later independent reader detail",
        )))
        .await;
    assert_eq!(
        session.last_error,
        "TCP reader I/O failure (ConnectionAborted)"
    );
}

/// Snapshot breaches have distinct causes. Only admission expiry uses
/// saturation here. The post-commit cases share the bulk writer's failure
/// path and are exercised with mismatched envelopes in `exact_export`.
#[test]
fn outbound_out_of_resources_sites_have_specific_cause_inventory() {
    let source = include_str!("../outbound.rs");
    let production = source
        .split_once("\n#[cfg(test)]\nmod tests")
        .expect("outbound module keeps production before tests")
        .0;
    assert_eq!(
        production
            .matches("SessionFailureCause::ExportSnapshotMissing")
            .count(),
        1
    );
    assert_eq!(
        production
            .matches("SessionFailureCause::ExportSnapshotIncompatible")
            .count(),
        1
    );
    assert_eq!(
        production
            .matches("SessionFailureCause::ExportSnapshotWrongOwner")
            .count(),
        1
    );
    let (before_expiry, expiry_and_after) = production
        .split_once("pub(super) fn expire_outbound_admission(")
        .expect("admission expiry has a dedicated handler");
    let (expiry, after_expiry) = expiry_and_after
        .split_once("pub(super) fn advance_pending_outbound(")
        .expect("bounded admission follows its expiry handler");
    assert_eq!(
        expiry
            .matches("trigger_outbound_out_of_resources_teardown(")
            .count(),
        1
    );
    assert_eq!(
        expiry
            .matches("SessionFailureCause::OutboundSaturation")
            .count(),
        1
    );
    assert!(!before_expiry.contains("SessionFailureCause::OutboundSaturation"));
    assert!(!after_expiry.contains("SessionFailureCause::OutboundSaturation"));
}

/// A local Cease/8 caller class, by the session input that raises it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalCease8 {
    /// The writer's bulk queue saturates.
    BulkSaturation,
    /// The writer admission deadline expires.
    AdmissionExpiry,
    /// A route-bearing envelope arrives without its export snapshot.
    ExportSnapshot,
    /// A single route cannot fit the negotiated message size.
    UnsendableOutput,
}

/// Negotiate graceful restart for IPv4 unicast on an Established session,
/// with or without the RFC 8538 N bit.
pub(super) fn negotiate_graceful_restart(session: &mut PeerSession, notification_gr: bool) {
    session.config.peer.graceful_restart = true;
    let mut negotiated = (*session.negotiated.clone().unwrap()).clone();
    negotiated.peer_gr_capable = true;
    negotiated.peer_restart_time = 120;
    negotiated.peer_notification_gr = notification_gr;
    negotiated.peer_gr_families = vec![rustbgpd_wire::GracefulRestartFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: false,
    }];
    session.negotiated = Some(Arc::new(negotiated));
}

/// The session-end messages queued for the RIB, in order.
fn session_ends(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> Vec<&'static str> {
    let mut ends = Vec::new();
    while let Ok(update) = rib_rx.try_recv() {
        match update {
            RibUpdate::PeerDown { .. } => ends.push("PeerDown"),
            RibUpdate::PeerGracefulRestart { .. } => ends.push("PeerGracefulRestart"),
            _ => {}
        }
    }
    ends
}

/// The session end RFC 4724 §4 and RFC 8538 §4 require after a NOTIFICATION
/// that is not a Hard Reset: retention only with the N bit.
fn notification_end(notification_gr: bool) -> Vec<&'static str> {
    vec![if notification_gr {
        "PeerGracefulRestart"
    } else {
        "PeerDown"
    }]
}

/// Drive one local Cease/8 teardown of an Established graceful-restart
/// session through writer exit, from a NOTIFICATION backoff streak of 2;
/// return the session-end messages it queued and the resulting
/// `(reconnect wait in seconds, streak)`.
async fn local_cease8_end(
    caller: LocalCease8,
    notification_gr: bool,
) -> (Vec<&'static str>, (u128, u32)) {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    negotiate_graceful_restart(&mut session, notification_gr);
    session.notification_idle_failures = 2;
    let cause = match caller {
        LocalCease8::BulkSaturation => {
            session.trigger_outbound_saturation_teardown();
            crate::handle::SessionFailureCause::OutboundSaturation
        }
        LocalCease8::AdmissionExpiry => {
            session.expire_outbound_admission();
            crate::handle::SessionFailureCause::OutboundSaturation
        }
        LocalCease8::ExportSnapshot => {
            let mut update = empty_outbound_update();
            update.announce = vec![make_route(100)].into();
            update.next_hop_override = vec![None].into();
            session.send_route_update(update);
            crate::handle::SessionFailureCause::ExportSnapshotMissing
        }
        LocalCease8::UnsendableOutput => {
            let mut route = make_route(100);
            let mut attributes = route.attributes.to_vec();
            attributes.push(PathAttribute::Communities((0..1_100).collect()));
            route.attributes = AttrSet::new(attributes);
            let mut update = empty_outbound_update();
            update.exact_export_snapshot = Some(session.publish_export_profile());
            update.announce = vec![route].into();
            update.next_hop_override = vec![None].into();
            session.send_route_update(update);
            crate::handle::SessionFailureCause::PostCommitInvariant
        }
    };
    assert_eq!(
        session.pending_outbound_teardown_cause,
        Some(cause),
        "{caller:?}: the Cease/8 path fired"
    );
    let join = session.writer_join.take().expect("writer join");
    let exit = join.await;
    session.handle_writer_exit(exit).await;
    assert_eq!(session.fsm.state(), SessionState::Idle, "{caller:?}");
    assert!(
        !session.notification_teardown,
        "SessionDown clears the latch"
    );
    let wait = session
        .reconnect_timer
        .as_ref()
        .expect("the fall to Idle arms the reconnect")
        .deadline()
        .saturating_duration_since(tokio::time::Instant::now())
        .as_millis()
        .div_ceil(1000);
    (
        session_ends(&mut rib_rx),
        (wait, session.notification_idle_failures),
    )
}

/// Every local Cease/8 is a NOTIFICATION we sent, so a graceful-restart peer
/// without the N bit has its routes purged (`PeerDown`, RFC 4724 §4); with
/// the N bit they stay on the graceful-restart path (RFC 8538 §4). It also
/// escalates the reconnect backoff, here from a streak of 2 to a 120 s wait
/// and a streak of 3. The close-drain class is pinned below and the
/// RIB-stall class in `rib_park.rs`.
/// Mutation-red: without the latch in the shared Cease/8 teardown, every
/// N-bit-less case queues `PeerGracefulRestart`; without the backoff latch,
/// every case keeps `(30, 2)`.
#[tokio::test]
async fn local_cease8_purges_without_notification_gr_for_every_caller() {
    let mut got = Vec::new();
    let mut want = Vec::new();
    for caller in [
        LocalCease8::BulkSaturation,
        LocalCease8::AdmissionExpiry,
        LocalCease8::ExportSnapshot,
        LocalCease8::UnsendableOutput,
    ] {
        for notification_gr in [false, true] {
            got.push((
                caller,
                notification_gr,
                local_cease8_end(caller, notification_gr).await,
            ));
            want.push((
                caller,
                notification_gr,
                (notification_end(notification_gr), (120, 3)),
            ));
        }
    }
    // Compared whole, so a failure names every caller class that regressed.
    assert_eq!(got, want);
}

/// A Cease/8 raised by the drain before a close ends the session through
/// `finish_drain_teardown`, for every command that drains; it gets the same
/// RFC 4724 §4 / RFC 8538 §4 session end as any other local Cease/8, except
/// that an administrative reset and a final stop send it as a Hard Reset
/// under the N bit and so never retain (see `admin_reset_retention.rs`).
/// Mutation-red: without the latch in the shared Cease/8 teardown, every
/// N-bit-less command queues `PeerGracefulRestart`.
#[tokio::test]
async fn close_drain_cease8_purges_without_notification_gr() {
    let mut got = Vec::new();
    let mut want = Vec::new();
    for path in ["stop", "reconnect stop", "shutdown", "reset"] {
        for notification_gr in [false, true] {
            let command = match path {
                "stop" => PeerCommand::disable(None),
                "reconnect stop" => PeerCommand::StopForReconnect { reason: None },
                "shutdown" => PeerCommand::Shutdown,
                _ => PeerCommand::AdministrativeReset { reason: None },
            };
            let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
            let (client, _peer) = connected_stream_pair().await;
            session.test_install_stream(client);
            establish_test_session(&mut session, 65002).await;
            negotiate_graceful_restart(&mut session, notification_gr);
            // No export snapshot: the drain raises Cease/8 on this envelope.
            session
                .outbound_tx
                .send(OutboundRouteUpdate {
                    announce: vec![make_route(100)].into(),
                    next_hop_override: vec![None].into(),
                    ..OutboundRouteUpdate::default()
                })
                .await
                .unwrap();
            let _ = session.handle_command(command).await;
            assert_eq!(session.fsm.state(), SessionState::Idle, "{path}");
            assert_eq!(
                session.config.neighbor_counters.notifications_sent(),
                1,
                "{path}: only the drain's Cease/8 was sent"
            );
            assert!(!session.notification_teardown, "{path}: latch cleared");
            got.push((path, notification_gr, session_ends(&mut rib_rx)));
            want.push((
                path,
                notification_gr,
                notification_end(notification_gr && matches!(path, "reconnect stop" | "shutdown")),
            ));
        }
    }
    assert_eq!(got, want);
}

/// Before Established the writer-exit `TcpConnectionFails` emits no
/// `SessionDown` to consume the latch, so a Cease/8 there (`OpenConfirm` here)
/// must not leave it set: the next Established session of an N-bit-less
/// graceful-restart peer, lost to a plain TCP close, still retains.
/// Mutation-red: latching regardless of state turns that loss into `PeerDown`.
#[tokio::test]
async fn local_cease8_before_established_does_not_leak_into_next_session() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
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
        }))
        .await;
    assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
    session.trigger_outbound_out_of_resources_teardown(
        crate::handle::SessionFailureCause::OutboundSaturation,
    );
    assert!(session.pending_outbound_teardown_cause.is_some());
    assert!(!session.notification_teardown);
    let join = session.writer_join.take().expect("writer join");
    let exit = join.await;
    session.handle_writer_exit(exit).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_eq!(session_ends(&mut rib_rx), Vec::<&str>::new());

    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    negotiate_graceful_restart(&mut session, false);
    session.handle_tcp_read_result(Ok(0)).await;
    assert_eq!(session_ends(&mut rib_rx), vec!["PeerGracefulRestart"]);
}

/// ADR-0051: when the writer's bulk channel saturates, the session must
/// emit a `Cease` / `Out of Resources` (RFC 4486 §4 subcode 8)
/// NOTIFICATION on the priority channel and tear the session down,
/// rather than blackholing routes silently. Drives
/// `trigger_outbound_saturation_teardown` directly to verify the
/// invariants without trying to force kernel TCP buffer saturation
/// from a unit test. Load-bearing idempotency proof: removing the live-writer
/// guard makes the second trigger increment both notification counters and
/// emit a second `SessionNotificationEvent`, while removing the cause recorder
/// loses the exact `last_error`; its notification cannot reach the closed writer.
#[tokio::test]
async fn outbound_saturation_teardown_emits_cease_out_of_resources() {
    use rustbgpd_wire::notification::{NotificationCode, cease_subcode};
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (event_tx, mut event_rx) = mpsc::channel(4);
    session.session_event_tx = Some(event_tx);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    // Sanity: writer is up before the trigger.
    assert!(session.read_half.is_some());
    assert!(session.writer_bulk_tx.is_some());
    assert!(session.writer_priority_tx.is_some());
    assert!(session.writer_join.is_some());
    session.trigger_outbound_saturation_teardown();
    session.trigger_outbound_saturation_teardown();
    assert_eq!(
        session.config.neighbor_counters.notifications_sent(),
        1,
        "a duplicate saturation trigger must not invent another sent notification"
    );
    assert_eq!(session.last_error, "outbound writer queue saturated");
    let prometheus_count = counter_value(
        &session.metrics,
        "bgp_notifications_sent_total",
        &session.peer_label,
    );
    assert!(
        (prometheus_count - 1.0).abs() < f64::EPSILON,
        "Prometheus must count the Cease/8 once"
    );
    let event = event_rx.try_recv().expect("one sent-notification event");
    assert_eq!(event.direction, SessionNotificationDirection::Sent);
    assert_eq!(event.code, NotificationCode::Cease.as_u8());
    assert_eq!(event.subcode, cease_subcode::OUT_OF_RESOURCES);
    assert_eq!(
        event.failure_cause,
        Some(crate::handle::SessionFailureCause::OutboundSaturation)
    );
    assert!(
        matches!(event_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "duplicate trigger must not publish another sent-notification event"
    );
    // Post-trigger invariants: read half + writer senders dropped, but
    // the JoinHandle stays in place so the run loop's writer-exit arm
    // can still observe the writer's natural exit.
    assert!(
        session.read_half.is_none(),
        "trigger_outbound_saturation_teardown must clear read_half"
    );
    assert!(
        session.writer_bulk_tx.is_none(),
        "writer_bulk_tx must be dropped to signal writer to exit"
    );
    assert!(
        session.writer_priority_tx.is_none(),
        "writer_priority_tx must be dropped to signal writer to exit"
    );
    let join = session
        .writer_join
        .take()
        .expect("writer_join should outlive the trigger so the run loop observes exit");
    // The writer pulled the Cease/8 from the priority channel before
    // seeing both senders dropped, so it should be on the wire now.
    let msg = read_single_bgp_message(&mut server).await;
    let Message::Notification(notif) = msg else {
        panic!("expected NOTIFICATION on saturation, got {msg:?}");
    };
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(
        notif.subcode,
        cease_subcode::OUT_OF_RESOURCES,
        "saturation must surface as Cease/Out-of-Resources, not silent drop"
    );
    // After flushing the Cease the writer hard-closes with `TornDown`
    // (never draining any bulk backlog), which is what the run loop's
    // writer-exit arm maps to `TcpConnectionFails` + FSM/RIB cleanup.
    let result = tokio::time::timeout(Duration::from_secs(2), join)
        .await
        .expect("writer should exit within 2s of the teardown signal")
        .expect("writer task should not panic");
    assert!(
        matches!(result, Err(super::writer::WriterExit::TornDown)),
        "writer should exit TornDown after the saturation hard close, got: {result:?}"
    );
}

/// LAN-280 end-to-end regression: outbound saturation detected on the
/// REAL run-loop path — a peer draining too slowly while outbound
/// updates flood in through the RIB channel — must:
///
/// 1. put the `Cease/8` NOTIFICATION on the wire as the FINAL frame:
///    the queued UPDATE backlog is discarded, never drained after the
///    NOTIFICATION;
/// 2. deregister the peer from the RIB (`PeerDown`) via the
///    writer-exit → `TcpConnectionFails` wiring, with **no manually
///    injected FSM events** (the vacuity this test exists to prevent);
/// 3. leave the session task alive and responsive afterwards.
#[expect(
    clippy::too_many_lines,
    reason = "stopped reader handshake, production teardown, and final wire assertions form one regression"
)]
#[tokio::test]
async fn saturation_teardown_from_run_loop_ceases_closes_and_deregisters() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    // The harness drops its command sender, which would end `run()`
    // immediately — install a live command channel instead.
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    session.commands = cmd_rx;
    // Small socket buffers so the writer wedges in `write_all` after a
    // few KiB and the bounded bulk queue actually fills.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connect = tokio::spawn(async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.connect(addr).await.unwrap()
    });
    let (server, _) = listener.accept().await.unwrap();
    socket2::SockRef::from(&server)
        .set_send_buffer_size(4096)
        .unwrap();
    let peer = connect.await.unwrap();
    session.test_install_stream(server);
    establish_test_session(&mut session, 65002).await;
    match recv_peer_up_after_export_context(&mut rib_rx).await {
        RibUpdate::PeerUp { .. } => {}
        _ => panic!("expected RIB PeerUp after establishment"),
    }
    let outbound_tx = session.outbound_tx.clone();
    let exact_export_snapshot: Arc<dyn rustbgpd_rib::ExactExportSnapshot> =
        session.publish_export_profile();
    // Keep the independent writer timer at its original interval; shorten only
    // the session's resource-admission interval for this stopped-reader proof.
    session.config.peer.send_hold_time = 1;
    let mut teardown = session.writer_teardown_tx.as_ref().unwrap().subscribe();
    let (metrics, label) = (session.metrics.clone(), session.peer_label.clone());
    let session_task = tokio::spawn(async move { session.run().await });
    // The peer stops reading until resource expiry. The teardown handshake
    // then releases it to observe the final Cease during the writer's linger.
    let reader = tokio::spawn(async move {
        teardown.changed().await.unwrap();
        let mut peer = peer;
        let mut collected = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match peer.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => collected.extend_from_slice(&buf[..n]),
            }
        }
        collected
    });
    // Flood through the REAL outbound path (outbound channel → run
    // loop → send_route_update → enqueue_bulk). 3× the writer queue
    // depth fills the writer and leaves pending output until resource expiry.
    // No direct teardown call and no injected FSM events.
    let flood_total = 3 * OUTBOUND_BUFFER;
    for _ in 0..flood_total {
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(Arc::clone(&exact_export_snapshot));
        update.announce = vec![make_route(100)].into();
        update.next_hop_override = vec![None].into();
        if outbound_tx.send(update).await.is_err() {
            // SessionDown already recreated the outbound channel.
            break;
        }
    }
    // (2) Production wiring: the RIB observes the PeerDown without any
    // manually injected `TcpConnectionFails`. Skip other session-up
    // messages (e.g. `SetPeerPolicyContext`) on the way.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let msg = tokio::time::timeout_at(deadline, rib_rx.recv())
            .await
            .expect("RIB must observe the saturation teardown (writer-exit → TcpConnectionFails)")
            .expect("rib channel must stay open");
        match msg {
            RibUpdate::PeerDown { peer, .. } => {
                assert_eq!(
                    peer,
                    PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
                );
                break;
            }
            RibUpdate::PeerGracefulRestart { .. } => {
                panic!("saturation teardown must deregister via PeerDown, not GR-preserve")
            }
            _ => {}
        }
    }
    // (3) The session task survived the teardown and terminates
    // cleanly on command.
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), session_task)
        .await
        .expect("session task must terminate on Shutdown")
        .expect("session task must not panic")
        .expect("run() must return Ok");
    // (1) The wire: the writer hard-closed, so the peer reaches EOF;
    // the Cease/8 is the FINAL frame and no UPDATE follows it.
    let wire = tokio::time::timeout(Duration::from_secs(15), reader)
        .await
        .expect("peer must observe EOF after the hard close")
        .unwrap();
    let frames = parse_wire_frames(&wire);
    let notif_idx = frames
        .iter()
        .position(|(msg_type, _)| *msg_type == 3)
        .expect("the Cease NOTIFICATION must reach the wire");
    assert_eq!(
        &frames[notif_idx].1[19..21],
        &[6, 8],
        "NOTIFICATION must be Cease/Out of Resources"
    );
    assert_eq!(
        notif_idx,
        frames.len() - 1,
        "the NOTIFICATION must be the final frame — the saturated backlog \
         must be discarded, never drained after the Cease"
    );
    let updates_on_wire = frames.iter().filter(|(t, _)| *t == 2).count();
    assert!(
        updates_on_wire > 0,
        "sanity: UPDATEs must have flowed before saturation"
    );
    assert!(
        updates_on_wire < flood_total,
        "sanity: the flood must have outrun the wire"
    );
    assert_eq!(
        metrics.peer_outbound_queue_depth(&label),
        0,
        "the discarded backlog must not stay on the queue-depth gauge"
    );
}

const WEDGED_BACKLOG: usize = 256;

/// An Established session whose writer is wedged behind a stopped reader,
/// with [`WEDGED_BACKLOG`] 4 KiB UPDATE frames still queued: small socket
/// buffers fill after a few frames, so any close runs with a real backlog.
async fn wedged_session_with_backlog() -> (
    PeerSession,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<RibUpdate>,
    tokio::net::TcpStream,
) {
    let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    session.commands = cmd_rx;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connect = tokio::spawn(async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.connect(addr).await.unwrap()
    });
    let (server, _) = listener.accept().await.unwrap();
    socket2::SockRef::from(&server)
        .set_send_buffer_size(4096)
        .unwrap();
    let peer = connect.await.unwrap();
    // No send-hold timer: a paused clock must not expire the wedged write.
    session.config.peer.send_hold_time = 0;
    session.test_install_stream(server);
    establish_test_session(&mut session, 65002).await;
    // Bind at zero so only a writer drain can signal the first batch.
    session.sample_outbound_queue_depth();
    let mut frame = vec![0u8; 4096];
    frame[..16].fill(0xff);
    frame[16..18].copy_from_slice(&4096u16.to_be_bytes());
    frame[18] = 2;
    let frame = Bytes::from(frame);
    for _ in 0..WEDGED_BACKLOG {
        session.enqueue_bulk_encoded(frame.clone(), false).unwrap();
    }
    (session, cmd_tx, rib_rx, peer)
}

/// A session task that ends on `Shutdown` must not resolve while its writer
/// still holds the Cease. The daemon exits right after the peer manager joins
/// every session task, and a detached writer dies with the runtime, so an
/// early return lets the socket close with no NOTIFICATION on the wire.
#[tokio::test]
async fn shutdown_resolves_only_after_the_writer_flushes_the_cease() {
    let (session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    let mut senders_dropped = session.writer_teardown_tx.as_ref().unwrap().subscribe();
    let mut session = session;
    let session_task = tokio::spawn(async move { session.run().await });

    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    // `close_tcp` drops the teardown sender after the Cease is queued.
    assert!(senders_dropped.changed().await.is_err());
    assert!(
        !session_task.is_finished(),
        "the session task resolved while its writer still held the Cease"
    );

    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), session_task)
        .await
        .expect("session task must finish once the writer drains")
        .expect("session task must not panic")
        .expect("run() must return Ok");
    let cease = parse_wire_frames(&wire)
        .into_iter()
        .find(|(msg_type, _)| *msg_type == 3)
        .expect("the Cease NOTIFICATION must reach the wire");
    assert_eq!(
        &cease.1[19..21],
        &[6, cease_subcode::ADMINISTRATIVE_SHUTDOWN],
        "NOTIFICATION must be Cease/Administrative Shutdown"
    );
}

/// RFC 4271 §4.5: the connection closes right after a NOTIFICATION, so no
/// frame may follow it. Every ordinary close flushes the UPDATEs it had
/// already queued (shutdown drains EVPN withdraws ahead of the Cease for
/// this), then ends with its NOTIFICATION. The Cease/8 hard teardown, which
/// discards its backlog, is pinned by
/// `saturation_teardown_from_run_loop_ceases_closes_and_deregisters`.
#[tokio::test]
async fn ordinary_closes_flush_queued_updates_then_end_with_the_notification() {
    let cases = [
        (
            "stop",
            PeerCommand::disable(None),
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
        ),
        (
            "shutdown",
            PeerCommand::Shutdown,
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
        ),
        (
            "purge reset",
            PeerCommand::PurgeReset,
            cease_subcode::ADMINISTRATIVE_RESET,
        ),
        (
            "collision dump",
            PeerCommand::CollisionDump,
            cease_subcode::CONNECTION_COLLISION_RESOLUTION,
        ),
    ];
    for (path, command, subcode) in cases {
        let (mut session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
        let (metrics, label) = (session.metrics.clone(), session.peer_label.clone());
        let mut senders_dropped = session.writer_teardown_tx.as_ref().unwrap().subscribe();
        session.sample_outbound_queue_depth();
        assert!(metrics.peer_outbound_queue_depth(&label) > 0, "{path}");
        let session_task = tokio::spawn(async move { session.run().await });
        cmd_tx.send(command).await.unwrap();
        // The close is queued behind the backlog before the peer reads.
        assert!(senders_dropped.changed().await.is_err(), "{path}");
        assert_eq!(metrics.peer_outbound_queue_depth(&label), 0, "{path}");

        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), peer.read_to_end(&mut wire))
            .await
            .unwrap_or_else(|_| panic!("{path}: the writer must close after the NOTIFICATION"))
            .unwrap();
        let frames = parse_wire_frames(&wire);
        let (last_type, last) = frames.last().expect("frames on the wire");
        assert_eq!(
            *last_type, 3,
            "{path}: the NOTIFICATION must be the final frame"
        );
        assert_eq!(&last[19..21], &[6, subcode], "{path}: NOTIFICATION code");
        assert_eq!(
            frames.iter().filter(|(msg_type, _)| *msg_type == 3).count(),
            1,
            "{path}: exactly one NOTIFICATION"
        );
        assert_eq!(
            frames.iter().filter(|(msg_type, _)| *msg_type == 2).count(),
            WEDGED_BACKLOG,
            "{path}: every UPDATE queued before the close is flushed ahead of the Cease"
        );
        assert_eq!(
            metrics.peer_outbound_queue_depth(&label),
            0,
            "{path}: the queue-depth gauge must read empty once the writer is gone"
        );

        cmd_tx.send(PeerCommand::Shutdown).await.ok();
        tokio::time::timeout(Duration::from_secs(15), session_task)
            .await
            .unwrap_or_else(|_| panic!("{path}: session task must finish"))
            .expect("session task must not panic")
            .expect("run() must return Ok");
    }
}

/// An administrative stop whose backlog cannot drain within the close flush
/// budget discards the rest, still ends with the Cease, and leaves the
/// queue-depth gauge at zero: the session actor stays alive after a stop, so
/// a stale sample would otherwise persist. The paused clock passes the
/// budget while the peer is not reading.
#[tokio::test(start_paused = true)]
async fn stop_past_the_flush_budget_discards_the_backlog_and_clears_the_queue_gauge() {
    let (mut session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    let (metrics, label) = (session.metrics.clone(), session.peer_label.clone());
    session.sample_outbound_queue_depth();
    assert!(metrics.peer_outbound_queue_depth(&label) > 0);
    let mut senders_dropped = session.writer_teardown_tx.as_ref().unwrap().subscribe();
    let session_task = tokio::spawn(async move { session.run().await });
    cmd_tx.send(PeerCommand::disable(None)).await.unwrap();
    assert!(senders_dropped.changed().await.is_err());
    assert_eq!(metrics.peer_outbound_queue_depth(&label), 0);
    // Let the writer, parked in a bulk write, record the close.
    tokio::task::yield_now().await;
    tokio::time::advance(writer::CLOSE_FLUSH_BUDGET + Duration::from_millis(1)).await;

    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    let frames = parse_wire_frames(&wire);
    let (last_type, last) = frames.last().expect("frames on the wire");
    assert_eq!(*last_type, 3, "the NOTIFICATION must be the final frame");
    assert_eq!(&last[19..21], &[6, cease_subcode::ADMINISTRATIVE_SHUTDOWN]);
    assert!(
        frames.iter().filter(|(msg_type, _)| *msg_type == 2).count() < WEDGED_BACKLOG,
        "the backlog left after the budget must be discarded"
    );
    assert_eq!(
        metrics.peer_outbound_queue_depth(&label),
        0,
        "the queue-depth gauge must read empty after the discard"
    );

    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    session_task
        .await
        .expect("session task must not panic")
        .expect("run() must return Ok");
}

/// Close a session whose writer is parked in a bulk write, spend the whole
/// bulk budget, and read from the peer at the cutoff so that every write the
/// writer started can finish. Returns the wire bytes and the final queue
/// depth. The NOTIFICATION is already queued when the budget expires, so the
/// writer must write it after its last completed bulk write instead of
/// closing without it.
async fn close_past_the_bulk_budget_with_a_reading_peer(notification_gr: bool) -> (Vec<u8>, i64) {
    let (mut session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    if notification_gr {
        negotiate_graceful_restart(&mut session, true);
    }
    let (metrics, label) = (session.metrics.clone(), session.peer_label.clone());
    let mut senders_dropped = session.writer_teardown_tx.as_ref().unwrap().subscribe();
    let session_task = tokio::spawn(async move { session.run().await });

    cmd_tx.send(PeerCommand::disable(None)).await.unwrap();
    // The drain is done and the Cease is queued while the writer is still
    // parked in a bulk write behind the peer that has not read yet.
    assert!(senders_dropped.changed().await.is_err());
    tokio::task::yield_now().await;
    // The peer reads through the cutoff, so the in-flight write completes
    // rather than being abandoned; the writer must then stop draining bulk
    // and send the NOTIFICATION as the final frame. The reader is spawned
    // before the clock moves, so it is reading when the budget expires.
    let reader = tokio::spawn(async move {
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire)
            .await
            .expect("the peer must read to EOF");
        wire
    });
    tokio::time::advance(writer::CLOSE_FLUSH_BUDGET + Duration::from_millis(1)).await;
    let wire = tokio::time::timeout(Duration::from_secs(15), reader)
        .await
        .expect("the writer must close after spending its bulk budget")
        .expect("the reader must not panic");
    let queue_depth = metrics.peer_outbound_queue_depth(&label);

    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), session_task)
        .await
        .expect("session task must finish")
        .expect("session task must not panic")
        .expect("run() must return Ok");
    (wire, queue_depth)
}

/// A close whose drain spends the whole bulk budget against a peer that is
/// reading at the cutoff still ends with its Cease: the budget stops bulk
/// draining between frames, and the last write completed, so the queued
/// NOTIFICATION must follow it rather than be dropped with the backlog.
#[tokio::test(start_paused = true)]
async fn a_stop_past_the_bulk_budget_with_a_reading_peer_ends_with_the_cease() {
    let (wire, queue_depth) = close_past_the_bulk_budget_with_a_reading_peer(false).await;
    let frames = parse_wire_frames(&wire);
    let (last_type, last) = frames.last().expect("frames on the wire");
    assert_eq!(*last_type, 3, "the NOTIFICATION must be the final frame");
    assert_eq!(
        &last[19..21],
        &[
            NotificationCode::Cease.as_u8(),
            cease_subcode::ADMINISTRATIVE_SHUTDOWN
        ]
    );
    assert!(
        frames.iter().filter(|(msg_type, _)| *msg_type == 2).count() < WEDGED_BACKLOG,
        "the backlog left after the budget must be discarded"
    );
    assert_eq!(
        queue_depth, 0,
        "the queue-depth gauge must read empty after the discard"
    );
}

/// A disable or deletion (a final stop) of a peer that negotiated the RFC
/// 8538 N bit must deliver its Hard Reset even when the close spends the
/// whole bulk budget: the final NOTIFICATION wraps Cease / Administrative
/// Shutdown, so a Notification-GR helper cannot keep our routes.
#[tokio::test(start_paused = true)]
async fn a_disable_past_the_bulk_budget_still_writes_its_hard_reset_cease() {
    let (wire, queue_depth) = close_past_the_bulk_budget_with_a_reading_peer(true).await;
    let frames = parse_wire_frames(&wire);
    let (last_type, last) = frames.last().expect("frames on the wire");
    assert_eq!(*last_type, 3, "the NOTIFICATION must be the final frame");
    assert_eq!(
        &last[19..21],
        &[NotificationCode::Cease.as_u8(), cease_subcode::HARD_RESET],
        "the disable must send a Hard Reset"
    );
    assert_eq!(
        &last[21..],
        &[
            NotificationCode::Cease.as_u8(),
            cease_subcode::ADMINISTRATIVE_SHUTDOWN
        ],
        "the Hard Reset wraps Cease / Administrative Shutdown"
    );
    assert_eq!(
        frames.iter().filter(|(msg_type, _)| *msg_type == 3).count(),
        1,
        "exactly one NOTIFICATION"
    );
    assert!(
        frames.iter().filter(|(msg_type, _)| *msg_type == 2).count() < WEDGED_BACKLOG,
        "the backlog left after the budget must be discarded"
    );
    assert_eq!(
        queue_depth, 0,
        "the queue-depth gauge must read empty after the discard"
    );
}

/// A shutdown can be abandoned before the NOTIFICATION is even queued: on the
/// Established path `SessionDown` first waits for RIB delivery, and a full
/// RIB channel parks it there. When the owner drops the session task at its
/// deadline, the session's writer must stop with it rather than keep
/// flushing the backlog from a detached task.
#[tokio::test]
async fn shutdown_abandoned_before_the_cease_is_queued_aborts_the_writer() {
    let (mut session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    let (rib_peer, session_id) = (session.rib_peer(), session.session_identity.id);
    while session
        .rib_tx
        .try_send(RibUpdate::PeerDown {
            peer: rib_peer,
            session_id,
        })
        .is_ok()
    {}
    let session_task = tokio::spawn(async move { session.run().await });
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    // Handshake: the session has taken the command off its channel.
    while cmd_tx.capacity() < cmd_tx.max_capacity() {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    // The wire check below shows no NOTIFICATION was queued.
    assert!(
        !session_task.is_finished(),
        "the session must still be parked on RIB delivery"
    );
    session_task.abort();
    assert!(session_task.await.unwrap_err().is_cancelled());

    let mut wire = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), peer.read_to_end(&mut wire))
        .await
        .expect("the aborted writer must close the socket")
        .unwrap();
    let mut rest = wire.as_slice();
    let mut updates = 0;
    while rest.len() >= 19 {
        let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if rest.len() < len {
            break;
        }
        assert_ne!(rest[18], 3, "no NOTIFICATION was queued before the drop");
        updates += usize::from(rest[18] == 2);
        rest = &rest[len..];
    }
    assert!(
        updates < WEDGED_BACKLOG,
        "the writer kept flushing after its session was dropped"
    );
}

/// An owner that stops a session and then drops its handle ends the session
/// task while the stop's NOTIFICATION may still be queued behind a backlog.
/// The task joins that in-progress close before it returns, since dropping
/// the session aborts its writer.
#[tokio::test]
async fn dropping_the_handle_after_a_stop_still_flushes_the_cease() {
    let (mut session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    let mut senders_dropped = session.writer_teardown_tx.as_ref().unwrap().subscribe();
    let session_task = tokio::spawn(async move { session.run().await });
    cmd_tx.send(PeerCommand::disable(None)).await.unwrap();
    assert!(senders_dropped.changed().await.is_err());
    drop(cmd_tx);

    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    session_task
        .await
        .expect("session task must not panic")
        .expect("run() must return Ok");
    let frames = parse_wire_frames(&wire);
    let (last_type, last) = frames.last().expect("frames on the wire");
    assert_eq!(
        *last_type, 3,
        "the stop's NOTIFICATION must reach the wire last"
    );
    assert_eq!(&last[19..21], &[6, cease_subcode::ADMINISTRATIVE_SHUTDOWN]);
}

/// An outbound update the RIB has queued for a session but the session has
/// not yet taken off its channel when an administrative close arrives (for
/// example the EVPN withdraws shutdown stages just before closing sessions)
/// is admitted to the writer before the NOTIFICATION, so the peer sees the
/// withdraw ahead of the Cease. The close is installed as the deferred
/// command, so it runs before the run loop polls the outbound channel.
#[tokio::test]
async fn administrative_closes_drain_a_queued_withdraw_before_the_cease() {
    let cases = [
        (
            "stop",
            PeerCommand::disable(None),
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
        ),
        (
            "shutdown",
            PeerCommand::Shutdown,
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
        ),
        (
            "administrative reset",
            PeerCommand::AdministrativeReset { reason: None },
            cease_subcode::ADMINISTRATIVE_RESET,
        ),
    ];
    for (path, command, subcode) in cases {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        session.commands = cmd_rx;
        let (client, mut peer) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let withdrawn = make_route(100).prefix;
        session
            .outbound_tx
            .send(OutboundRouteUpdate {
                exact_export_snapshot: Some(session.publish_export_profile()),
                withdraw: vec![(withdrawn, 0)],
                ..OutboundRouteUpdate::default()
            })
            .await
            .unwrap();
        session.deferred_commands.push_back(command);
        let session_task = tokio::spawn(async move { session.run().await });

        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), peer.read_to_end(&mut wire))
            .await
            .unwrap_or_else(|_| panic!("{path}: the close must end the connection"))
            .unwrap();
        let frames = parse_wire_frames(&wire);
        let (last_type, last) = frames.last().expect("frames on the wire");
        assert_eq!(
            *last_type, 3,
            "{path}: the NOTIFICATION must be the final frame"
        );
        assert_eq!(&last[19..21], &[6, subcode], "{path}: NOTIFICATION code");
        assert!(
            frames.iter().any(|(msg_type, frame)| *msg_type == 2
                && u16::from_be_bytes([frame[19], frame[20]]) > 0),
            "{path}: the queued withdraw must reach the wire before the Cease"
        );

        cmd_tx.send(PeerCommand::Shutdown).await.ok();
        tokio::time::timeout(Duration::from_secs(15), session_task)
            .await
            .unwrap_or_else(|_| panic!("{path}: session task must finish"))
            .expect("session task must not panic")
            .expect("run() must return Ok");
    }
}

/// The close drain shares the writer's flush budget instead of adding its
/// own: with the writer's queue full behind a peer that is not reading, the
/// drain cannot admit the queued withdraw, gives up at the budget, and the
/// writer, whose budget started when the drain did, discards its backlog
/// and still ends with the Cease.
#[tokio::test(start_paused = true)]
async fn close_drain_shares_the_flush_budget_with_the_writer() {
    let (mut session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    // Handshake: the writer has taken its first batch and is parked writing
    // it, so it takes nothing more off the queue filled below.
    while session
        .metrics
        .peer_outbound_queue_depth(&session.peer_label)
        == 0
    {
        tokio::task::yield_now().await;
    }
    let bulk = session.writer_bulk_tx.clone().unwrap();
    let mut end_of_rib = vec![0xffu8; 16];
    end_of_rib.extend_from_slice(&[0, 23, 2, 0, 0, 0, 0]);
    let end_of_rib = Bytes::from(end_of_rib);
    let mut queued = WEDGED_BACKLOG;
    while bulk.try_send(end_of_rib.clone()).is_ok() {
        queued += 1;
    }
    drop(bulk);
    session
        .outbound_tx
        .send(OutboundRouteUpdate {
            exact_export_snapshot: Some(session.publish_export_profile()),
            withdraw: vec![(make_route(100).prefix, 0)],
            ..OutboundRouteUpdate::default()
        })
        .await
        .unwrap();
    session
        .deferred_commands
        .push_back(PeerCommand::disable(None));
    let session_task = tokio::spawn(async move { session.run().await });
    // Virtual time: this wakes only once every task is idle, after the drain
    // has hit its deadline and queued the Cease. The peer reads only then.
    tokio::time::sleep(writer::CLOSE_FLUSH_BUDGET + Duration::from_millis(1)).await;

    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    let frames = parse_wire_frames(&wire);
    let (last_type, last) = frames.last().expect("frames on the wire");
    assert_eq!(*last_type, 3, "the NOTIFICATION must be the final frame");
    assert_eq!(&last[19..21], &[6, cease_subcode::ADMINISTRATIVE_SHUTDOWN]);
    let updates = frames.iter().filter(|(msg_type, _)| *msg_type == 2).count();
    assert!(
        updates < queued,
        "the writer must discard its backlog at the shared budget, not flush all {queued} frames"
    );
    assert!(
        !frames
            .iter()
            .any(|(msg_type, frame)| *msg_type == 2
                && u16::from_be_bytes([frame[19], frame[20]]) > 0),
        "a withdraw that could not be admitted within the budget is not sent"
    );

    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    session_task
        .await
        .expect("session task must not panic")
        .expect("run() must return Ok");
}

/// The close drain keeps the hard-teardown path: when admitting a queued
/// update fails during the drain (here a route-bearing envelope without its
/// exact export snapshot), the session still raises Cease/8 with the writer's
/// backlog discarded, rather than an ordinary flush of it.
#[tokio::test]
async fn admission_failure_during_the_close_drain_still_hard_tears_down() {
    let (mut session, _cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    session
        .outbound_tx
        .send(OutboundRouteUpdate {
            announce: vec![make_route(100)].into(),
            next_hop_override: vec![None].into(),
            ..OutboundRouteUpdate::default()
        })
        .await
        .unwrap();
    session
        .deferred_commands
        .push_back(PeerCommand::disable(None));
    let session_task = tokio::spawn(async move { session.run().await });

    let mut wire = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), peer.read_to_end(&mut wire))
        .await
        .expect("the hard teardown must close the connection")
        .unwrap();
    let mut rest = wire.as_slice();
    let (mut updates, mut notifications) = (0, Vec::new());
    while rest.len() >= 19 {
        let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        updates += usize::from(rest[18] == 2);
        if rest[18] == 3 {
            notifications.push(rest[19..21].to_vec());
        }
        rest = &rest[len..];
    }
    assert!(
        rest.is_empty(),
        "the Cease/8 must be the final, whole frame"
    );
    assert_eq!(
        notifications,
        vec![vec![6, cease_subcode::OUT_OF_RESOURCES]],
        "exactly one NOTIFICATION, the hard teardown's Cease/8"
    );
    assert!(
        updates < WEDGED_BACKLOG,
        "the hard teardown must discard the backlog, not flush all {updates} frames"
    );
    session_task.abort();
}

/// When the drain's Cease/8 has already closed the connection, the stop,
/// shutdown or reset that asked for the close must not record a second
/// NOTIFICATION it can no longer send: the counters, the BMP Peer Down
/// reason and the lost session's teardown cause all describe the Cease/8
/// that reached the wire, and the session still goes down.
#[tokio::test]
async fn admission_failure_during_the_close_drain_records_only_the_cease_8() {
    let cases = [
        ("stop", PeerCommand::disable(None)),
        ("shutdown", PeerCommand::Shutdown),
        (
            "administrative reset",
            PeerCommand::AdministrativeReset { reason: None },
        ),
    ];
    for (path, command) in cases {
        let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
        let (lifecycle_tx, mut lifecycle_rx) = mpsc::channel(16);
        session.session_lifecycle_tx = Some(lifecycle_tx);
        let (client, mut peer) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let reader = tokio::spawn(async move {
            let mut wire = Vec::new();
            let _ = peer.read_to_end(&mut wire).await;
            wire
        });
        session
            .outbound_tx
            .send(OutboundRouteUpdate {
                announce: vec![make_route(100)].into(),
                next_hop_override: vec![None].into(),
                ..OutboundRouteUpdate::default()
            })
            .await
            .unwrap();

        let _ = session.handle_command(command).await;

        assert_eq!(
            session.fsm.state(),
            SessionState::Idle,
            "{path}: the session must go down"
        );
        assert_eq!(
            session.config.neighbor_counters.notifications_sent(),
            1,
            "{path}: only the Cease/8 that reached the wire counts as sent"
        );
        let mut losses = Vec::new();
        while let Ok(SessionLifecycleNotification::StateChanged {
            old,
            teardown_cause,
            ..
        }) = lifecycle_rx.try_recv()
        {
            if old == Some(SessionState::Established) {
                losses.push(teardown_cause.unwrap_or_default());
            }
        }
        assert_eq!(losses.len(), 1, "{path}: one Established loss");
        assert!(
            losses[0].starts_with("sent NOTIFICATION 6/8"),
            "{path}: the teardown cause must be the Cease/8, got {:?}",
            losses[0]
        );
        let mut peer_downs = Vec::new();
        while let Ok(event) = bmp_rx.try_recv() {
            if let BmpEvent::PeerDown { reason, .. } = event {
                peer_downs.push(reason);
            }
        }
        match peer_downs.as_slice() {
            [PeerDownReason::LocalNotification(pdu)] => assert_eq!(
                &pdu[19..21],
                &[6, cease_subcode::OUT_OF_RESOURCES],
                "{path}: BMP must report the Cease/8"
            ),
            other => panic!("{path}: expected one BMP Peer Down with the Cease/8, got {other:?}"),
        }

        drop(session);
        let wire = reader.await.unwrap();
        let frames = parse_wire_frames(&wire);
        let notifications: Vec<_> = frames
            .iter()
            .filter(|(msg_type, _)| *msg_type == 3)
            .map(|(_, frame)| frame[19..21].to_vec())
            .collect();
        assert_eq!(
            notifications,
            vec![vec![6, cease_subcode::OUT_OF_RESOURCES]],
            "{path}: the wire carries only the Cease/8"
        );
    }
}

/// The close drain stops at its budget even when every admission step is
/// ready immediately: it checks the deadline and yields after each step, so
/// a long run of queued envelopes cannot finish in one uninterruptible
/// poll. The paused clock advances only from a ticker task, which can run
/// only when the drain yields.
#[tokio::test(start_paused = true)]
async fn close_drain_yields_and_stops_at_the_budget_with_ready_admission() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let reader = tokio::spawn(async move {
        let mut sink = vec![0u8; 64 * 1024];
        while peer.read(&mut sink).await.is_ok_and(|n| n > 0) {}
    });
    let queued = 200;
    for local_pref in 0..queued {
        session
            .outbound_tx
            .try_send(OutboundRouteUpdate {
                exact_export_snapshot: Some(session.publish_export_profile()),
                announce: vec![make_route(local_pref)].into(),
                next_hop_override: vec![None].into(),
                ..OutboundRouteUpdate::default()
            })
            .unwrap();
    }
    let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ticker = tokio::spawn({
        let ticks = Arc::clone(&ticks);
        async move {
            loop {
                tokio::time::advance(Duration::from_millis(10)).await;
                ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });

    let started = tokio::time::Instant::now();
    assert!(!session.drain_outbound_before_close().await);
    ticker.abort();
    reader.abort();
    assert!(
        ticks.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "the drain must yield between admission steps"
    );
    assert!(
        started.elapsed() >= writer::CLOSE_FLUSH_BUDGET,
        "the drain returned before its budget"
    );
    assert!(
        !session.outbound_rx.is_empty(),
        "the drain must stop at the budget, not admit all {queued} queued envelopes"
    );
}

/// The flush ahead of the Cease stays inside the per-peer shutdown bound: when
/// the owner gives up on a session whose peer stopped reading (as
/// `PeerHandle::shutdown_timeout` does by aborting the task), the writer is
/// aborted with it instead of draining on, detached, past the deadline. The
/// Cease is then lost, but nothing ever follows one.
#[tokio::test]
async fn abandoned_shutdown_aborts_the_flushing_writer() {
    let (mut session, cmd_tx, _rib_rx, mut peer) = wedged_session_with_backlog().await;
    let mut senders_dropped = session.writer_teardown_tx.as_ref().unwrap().subscribe();
    let session_task = tokio::spawn(async move { session.run().await });
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    assert!(senders_dropped.changed().await.is_err());
    session_task.abort();
    assert!(session_task.await.unwrap_err().is_cancelled());

    let mut wire = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), peer.read_to_end(&mut wire))
        .await
        .expect("the aborted writer must close the socket")
        .unwrap();
    let mut rest = wire.as_slice();
    let mut updates = 0;
    while rest.len() >= 19 {
        let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if rest.len() < len {
            break;
        }
        assert_ne!(
            rest[18], 3,
            "no NOTIFICATION may be written after the deadline"
        );
        updates += usize::from(rest[18] == 2);
        rest = &rest[len..];
    }
    assert!(
        updates < WEDGED_BACKLOG,
        "the writer kept flushing after its session was abandoned"
    );
}

/// Joining the writer must not slow an ordinary shutdown: with a peer whose
/// socket accepts the Cease, the writer exits as soon as it has flushed, so
/// the session task resolves without waiting on any timer. The paused clock
/// makes this deterministic: a writer that waited on a linger, a keepalive
/// tick or a sender that is never dropped would let the clock auto-advance
/// past the ceiling, far below the peer manager's 500 ms per-peer bound.
#[tokio::test(start_paused = true)]
async fn shutdown_with_a_draining_peer_resolves_without_waiting_on_a_timer() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    session.commands = cmd_rx;
    let (client, mut peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let session_task = tokio::spawn(async move { session.run().await });

    let started = tokio::time::Instant::now();
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_millis(50), session_task)
        .await
        .expect("an ordinary shutdown must not wait on a timer")
        .expect("session task must not panic")
        .expect("run() must return Ok");
    assert_eq!(started.elapsed(), Duration::ZERO);

    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).await.unwrap();
    let frames = parse_wire_frames(&wire);
    let (msg_type, cease) = frames.last().expect("the peer must receive frames");
    assert_eq!(*msg_type, 3, "the Cease must be the final frame");
    assert_eq!(&cease[19..21], &[6, cease_subcode::ADMINISTRATIVE_SHUTDOWN]);
}

/// ADR-0078 rule 1: a full RIB channel holds the batch and parks the
/// session's input instead of dropping the batch — the routes arrive once the
/// channel drains, and the saturation counter records the blocked send.
#[tokio::test]
async fn full_rib_channel_parks_session_and_never_drops_routes() {
    let (mut session, mut rib_rx, metrics) = backpressure_test_session(1);
    let negotiated = negotiated_session(65002, false);
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    // Fill the capacity-1 channel so the delivery must wait.
    session
        .rib_tx
        .try_send(placeholder_routes_received())
        .unwrap();
    session
        .read_buf
        .buf
        .extend_from_slice(&sample_update_message());
    let peer_label = session.peer_label.clone();
    session.process_read_buffer().await;
    assert_eq!(
        session.rib_backlog.len(),
        1,
        "the batch must be held for the full RIB channel, not dropped"
    );
    let deliver = deliver_held_rib_messages(&mut session);
    tokio::pin!(deliver);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut deliver)
            .await
            .is_err(),
        "delivery must wait for the full RIB channel"
    );
    // Drain the pre-fill; the held delivery completes.
    let placeholder = rib_rx.recv().await.expect("pre-filled update");
    assert!(matches!(
        placeholder,
        RibUpdate::RoutesReceived { peer, .. } if peer == PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)))
    ));
    tokio::time::timeout(Duration::from_secs(5), &mut deliver)
        .await
        .expect("delivery must complete once the RIB drains");
    match rib_rx.recv().await.expect("delivered batch") {
        RibUpdate::RoutesReceived { announced, .. } => {
            assert_eq!(announced.len(), 1);
            assert_eq!(
                announced[0].prefix,
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24))
            );
        }
        _ => panic!("expected RoutesReceived"),
    }
    let blocked = counter_value(&metrics, "bgp_inbound_rib_backpressure_total", &peer_label);
    assert!((blocked - 1.0).abs() < f64::EPSILON, "got {blocked}");
}

/// RFC 7854 section 4.9: Peer Down reason 3 carries the NOTIFICATION that
/// the peer sent.
#[tokio::test]
async fn a_received_notification_is_in_the_bmp_peer_down() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while bmp_rx.try_recv().is_ok() {}
    let received = rustbgpd_wire::encode_message(&Message::Notification(NotificationMessage::new(
        NotificationCode::Cease,
        cease_subcode::ADMINISTRATIVE_SHUTDOWN,
        Bytes::from_static(b"\x03bye"),
    )))
    .unwrap();
    session.read_buf.buf.extend_from_slice(&received);
    session.process_read_buffer().await;
    match bmp_rx.try_recv() {
        Ok(BmpEvent::PeerDown {
            reason: PeerDownReason::RemoteNotification(pdu),
            ..
        }) => assert_eq!(pdu, received),
        other => panic!("expected a Peer Down with the NOTIFICATION, got {other:?}"),
    }
}

/// ADR-0078 rule 3: a hold-timer expiry with an unprocessed COMPLETE
/// frame already in the read buffer re-arms instead of expiring — we
/// were the bottleneck, not the peer. The buffered bytes are a full
/// encoded KEEPALIVE on purpose: liveness is counted in complete
/// frames, so partial bytes would not qualify (see
/// `hold_expiry_with_partial_frame_expires`).
#[tokio::test]
async fn hold_expiry_with_buffered_input_rearms_instead_of_expiring() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    session.read_buf.buf.extend_from_slice(&keepalive);
    session.timers.hold = None; // the expiry the select loop observed
    session.handle_hold_timer_expiry().await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "pending input must not let the hold timer tear the session down"
    );
    assert!(
        session.timers.hold.is_some(),
        "processing the buffered KEEPALIVE must re-arm the hold timer"
    );
    let rearmed = counter_value(
        &session.metrics.clone(),
        "bgp_hold_timer_rearmed_pending_input_total",
        &session.peer_label,
    );
    assert!((rearmed - 1.0).abs() < f64::EPSILON, "got {rearmed}");
}

/// ADR-0078 rule 3, socket flavor: a complete frame sitting unread in
/// the kernel receive buffer also counts as liveness at hold expiry.
/// As above, the peer writes a full encoded KEEPALIVE — completeness
/// is what qualifies it as liveness, not the mere presence of bytes.
#[tokio::test]
async fn hold_expiry_with_unread_socket_data_rearms() {
    use tokio::io::AsyncWriteExt;
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    server.write_all(&keepalive).await.unwrap();
    server.flush().await.unwrap();
    // Let the bytes land in the local receive buffer.
    tokio::time::sleep(Duration::from_millis(50)).await;
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert!(session.timers.hold.is_some());
}

/// A partial frame in the read buffer is NOT liveness: a peer whose
/// application hangs mid-frame while its kernel keeps acknowledging must not
/// re-arm the hold timer forever (zombie session). RFC 4271 resets the
/// hold timer on receipt of a complete message; ten bytes of a header
/// don't qualify, so the expiry stands.
#[tokio::test]
async fn hold_expiry_with_partial_frame_expires() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    session.read_buf.buf.extend_from_slice(&keepalive[..10]);
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;
    assert_ne!(
        session.fsm.state(),
        SessionState::Established,
        "a permanently incomplete frame must not hold the session open"
    );
    assert!(
        session.timers.hold.is_none(),
        "partial input must not re-arm the hold timer"
    );
}

/// Partial frame, socket flavor: the peer wrote ten bytes of a frame
/// and then hung. The socket probe drains them into the read buffer,
/// but without a complete frame there is no liveness — the session
/// expires instead of zombieing.
#[tokio::test]
async fn hold_expiry_with_partial_socket_frame_expires() {
    use tokio::io::AsyncWriteExt;
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    server.write_all(&keepalive[..10]).await.unwrap();
    server.flush().await.unwrap();
    // Let the bytes land in the local receive buffer.
    tokio::time::sleep(Duration::from_millis(50)).await;
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;
    assert_ne!(
        session.fsm.state(),
        SessionState::Established,
        "a peer hung mid-frame must still expire the hold timer"
    );
}

/// Boundary: one complete frame followed by a partial second frame
/// re-arms — the complete frame is liveness, and the trailing partial
/// simply waits in the buffer for the rest of its bytes.
#[tokio::test]
async fn hold_expiry_with_complete_frame_then_partial_rearms() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    session.read_buf.buf.extend_from_slice(&keepalive);
    session.read_buf.buf.extend_from_slice(&keepalive[..10]);
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "the complete leading frame is liveness even with a partial tail"
    );
    assert!(
        session.timers.hold.is_some(),
        "processing the complete KEEPALIVE must re-arm the hold timer"
    );
    assert_eq!(
        session.read_buf.buf.len(),
        10,
        "the partial second frame stays buffered for the normal read path"
    );
}

/// When the pending input itself tears the session down (here: a
/// NOTIFICATION), the manual re-arm after processing must be skipped.
/// The FSM stopped the hold timer and closed the connection during
/// teardown; re-arming would plant a hold timer on the dead session
/// that later fires in Idle and logs a spurious stale-timer
/// "daemon-side timer-management bug" warning.
#[tokio::test]
async fn hold_expiry_teardown_during_processing_does_not_rearm() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let notification =
        rustbgpd_wire::encode_message(&Message::Notification(NotificationMessage::new(
            NotificationCode::Cease,
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
            Bytes::new(),
        )))
        .unwrap();
    session.read_buf.buf.extend_from_slice(&notification);
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;
    assert_ne!(
        session.fsm.state(),
        SessionState::Established,
        "the buffered NOTIFICATION must tear the session down"
    );
    assert!(
        session.read_half.is_none(),
        "teardown must have dropped the read half"
    );
    assert!(
        session.timers.hold.is_none(),
        "a torn-down session must not get its hold timer re-armed"
    );
}

/// A genuinely silent peer still expires: no buffered or readable input
/// means the hold expiry stands and the session leaves Established.
#[tokio::test]
async fn hold_expiry_without_pending_input_expires() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;
    assert_ne!(
        session.fsm.state(),
        SessionState::Established,
        "a silent peer must still expire the hold timer"
    );
}

/// ADR-0078 rule 2: negotiating a session routes the KEEPALIVE cadence
/// to the writer task (watch holds the negotiated interval) instead of
/// arming the session-loop keepalive timer.
#[tokio::test]
async fn established_session_routes_keepalive_cadence_to_writer() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert!(
        session.timers.keepalive.is_none(),
        "the session loop must not own the keepalive cadence"
    );
    let cadence = *session
        .writer_keepalive_tx
        .as_ref()
        .expect("writer keepalive control must exist")
        .borrow();
    assert_eq!(
        cadence,
        Some(Duration::from_secs(30)),
        "hold 90 negotiates a 30 s keepalive cadence owned by the writer"
    );
}

#[tokio::test]
async fn send_hold_expiry_during_cease_keeps_both_loss_causes() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let (tx, mut lifecycle) = mpsc::channel(2);
    session.session_lifecycle_tx = Some(tx);
    session.trigger_outbound_saturation_teardown();
    session
        .handle_writer_exit(Ok(Err(super::writer::WriterExit::SendHoldExpired {
            limit: Duration::from_secs(2),
        })))
        .await;
    let SessionLifecycleNotification::StateChanged { teardown_cause, .. } =
        lifecycle.try_recv().unwrap();
    let cause = teardown_cause.unwrap();
    assert!(cause.contains("outbound writer queue saturated"), "{cause}");
    assert!(cause.contains("8/0"), "{cause}");
    assert_eq!(session.last_error, "outbound writer queue saturated");
}

/// RFC 9687 §4.3 teardown semantics at the session layer: a writer
/// exit of `SendHoldExpired` must (1) tear the session down to Idle
/// through the TCP-failure path, (2) emit a BMP Peer Down with reason
/// 2 — local close, *no* NOTIFICATION — carrying FSM event code 29
/// (`SendHoldTimer_Expires`, RFC 9687 §4.2), (3) increment
/// `bgp_send_hold_expirations_total`, and (4) put no NOTIFICATION on
/// the wire (the peer observes a bare FIN after the handshake bytes).
#[tokio::test]
async fn send_hold_expiry_tears_down_without_notification() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;

    // Drain the handshake bytes we sent (OPEN + KEEPALIVE) and the BMP
    // Peer Up so the assertions below observe only the teardown.
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Open(_)
    ));
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Keepalive
    ));
    assert!(matches!(
        bmp_rx.recv().await.unwrap(),
        BmpEvent::PeerUp { .. }
    ));

    let (tx, mut notifications) = mpsc::channel(1);
    session.session_event_tx = Some(tx);
    let (tx, mut lifecycle) = mpsc::channel(2);
    session.session_lifecycle_tx = Some(tx);
    // The writer observed a wedged peer and exited with SendHoldExpired.
    session
        .handle_writer_exit(Ok(Err(super::writer::WriterExit::SendHoldExpired {
            limit: Duration::from_secs(2),
        })))
        .await;

    assert_eq!(session.fsm.state(), SessionState::Idle);
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::PeerDown { reason, .. } => {
            assert!(
                matches!(reason, PeerDownReason::LocalNoNotification(29)),
                "expected reason 2 with FSM event 29, got {reason:?}"
            );
        }
        other => panic!("expected BMP PeerDown, got {other:?}"),
    }
    let expirations = counter_value(
        &session.metrics.clone(),
        "bgp_send_hold_expirations_total",
        &session.peer_label,
    );
    assert!(
        (expirations - 1.0).abs() < f64::EPSILON,
        "got {expirations}"
    );
    assert!(session.last_error.contains("send hold timer expired"));
    assert!(notifications.try_recv().is_err());
    let SessionLifecycleNotification::StateChanged {
        old,
        teardown_cause,
        ..
    } = lifecycle.try_recv().unwrap();
    assert_eq!(old, Some(SessionState::Established));
    assert!(teardown_cause.unwrap().contains("8/0"));

    // No NOTIFICATION follows the handshake: the teardown dropped the
    // writer senders, so the peer sees EOF as the very next event.
    let mut trailing = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), server.read(&mut trailing))
        .await
        .expect("peer must observe EOF promptly")
        .unwrap();
    assert_eq!(
        n,
        0,
        "unexpected bytes after teardown: {:?}",
        &trailing[..n]
    );
}

fn assert_read_reset(
    session: &mut PeerSession,
    teardown: fn(&mut PeerSession),
    initial_capacity: usize,
) {
    teardown(session);
    assert!(session.read_half.is_none());
    assert!(session.read_buf.buf.is_empty());
    assert_eq!(session.read_buf.buf.capacity(), initial_capacity);
}

async fn assert_reconnected_extended_update_decodes(
    session: &mut PeerSession,
    encoded: &[u8],
    initial_capacity: usize,
) {
    let (reconnected, mut reconnected_peer) = connected_stream_pair().await;
    session.test_install_stream(reconnected);
    reconnected_peer.write_all(encoded).await.unwrap();
    while !session.read_buf.has_complete_frame() {
        let bytes_read = tokio::time::timeout(
            Duration::from_secs(5),
            read_tcp(&mut session.read_half, &mut session.read_buf.buf),
        )
        .await
        .expect("reconnected session must read the extended UPDATE promptly")
        .unwrap();
        assert!(
            bytes_read > 0,
            "reconnected peer closed before the UPDATE was complete"
        );
    }
    assert!(session.read_buf.buf.capacity() > initial_capacity);
    let (decoded, raw) = session.read_buf.try_decode().unwrap().unwrap();
    assert!(matches!(decoded, Message::Update(_)));
    assert_eq!(raw.as_ref(), encoded);
}

/// RFC 8654 §2 directionality, inbound: OUR advertised Extended Message
/// capability governs what we accept. The peer here did NOT advertise the
/// capability (see `establish_test_session`'s OPEN), yet a >4096-byte
/// UPDATE from it must be accepted because we always advertise it.
#[tokio::test]
async fn inbound_extended_message_accepted_from_peer_without_capability() {
    let (mut session, mut rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let initial_capacity = session.read_buf.buf.capacity();
    assert_eq!(
        initial_capacity,
        usize::from(rustbgpd_wire::MAX_MESSAGE_LEN)
    );
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert!(
        !session.negotiated.as_ref().unwrap().peer_extended_message,
        "test premise: the peer did not advertise Extended Messages"
    );
    assert_eq!(
        session.read_buf.buf.capacity(),
        initial_capacity,
        "negotiating the extended inbound limit must not eagerly grow the buffer"
    );
    // ~1100 /24 prefixes at 4 bytes of NLRI each pushes the UPDATE past 4096.
    let entries: Vec<Ipv4NlriEntry> = (0..1100_u32)
        .map(|i| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    0,
                ),
                24,
            ),
        })
        .collect();
    let update = rustbgpd_wire::UpdateMessage::build(
        &entries,
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    );
    let encoded = rustbgpd_wire::encode_message_with_limit(
        &Message::Update(update),
        rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN,
    )
    .unwrap();
    assert!(
        encoded.len() > usize::from(rustbgpd_wire::MAX_MESSAGE_LEN),
        "test premise: the UPDATE exceeds 4096 bytes (got {})",
        encoded.len()
    );
    server.write_all(&encoded).await.unwrap();
    while !session.read_buf.has_complete_frame() {
        let bytes_read = tokio::time::timeout(
            Duration::from_secs(5),
            read_tcp(&mut session.read_half, &mut session.read_buf.buf),
        )
        .await
        .expect("session must read the extended UPDATE promptly")
        .unwrap();
        assert!(bytes_read > 0, "peer closed before the UPDATE was complete");
    }
    assert!(
        session.read_buf.buf.capacity() > initial_capacity,
        "the buffer must grow on demand after extended UPDATE bytes arrive"
    );
    session.process_read_buffer().await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "an extended inbound message must not tear the session down"
    );
    // Establishment emits its own RibUpdate first; skip to the routes.
    loop {
        if let RibUpdate::RoutesReceived { announced, .. } =
            rib_rx.recv().await.expect("routes delivered")
        {
            assert_eq!(announced.len(), 1100);
            break;
        }
    }
    loop {
        if let BmpEvent::RouteMonitoring { update_pdu, .. } =
            bmp_rx.recv().await.expect("BMP event delivered")
        {
            assert_eq!(update_pdu.as_ref(), encoded.as_ref());
            break;
        }
    }

    // The same PeerSession actor survives reconnects. A cold close must drop
    // the grown backing allocation after taking the read half, while retaining
    // the current logical framing limit until SessionDown resets it.
    assert_read_reset(&mut session, PeerSession::close_tcp, initial_capacity);
    drop(server);

    // Reinstall a stream on the same actor and feed the same extended UPDATE.
    // No limit setter is called here: successful decode proves the cold storage
    // reset did not overwrite the independently-owned negotiated limit.
    assert_reconnected_extended_update_decodes(&mut session, encoded.as_ref(), initial_capacity)
        .await;

    // The socket-error teardown site has the same cold-storage contract as
    // close_tcp and likewise runs only after clearing read_half.
    let disconnect = PeerSession::handle_tcp_disconnect;
    assert_read_reset(&mut session, disconnect, initial_capacity);
}

/// RFC 8654 §2 directionality, outbound: the PEER's advertised Extended
/// Message capability governs what we may send. Without it, an oversized
/// message must fail to encode; with it, the extended limit applies.
#[tokio::test]
async fn outbound_extended_message_gated_on_peer_capability() {
    let mut session = make_test_session(65001, 65002);
    let (priority_tx, _priority_rx) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority_tx);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    assert_eq!(
        session.outbound_max_message_len(),
        rustbgpd_wire::MAX_MESSAGE_LEN
    );
    let big = Message::Notification(rustbgpd_wire::NotificationMessage::new(
        rustbgpd_wire::NotificationCode::Cease,
        2,
        Bytes::from(vec![0_u8; 5000]),
    ));
    assert!(
        session.enqueue_priority(&big).is_err(),
        "oversized NOTIFICATION must not encode toward a peer without the capability"
    );
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated.peer_extended_message = true;
    session.negotiated = Some(Arc::new(negotiated));
    assert_eq!(
        session.outbound_max_message_len(),
        rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN
    );
    assert!(
        session.enqueue_priority(&big).is_ok(),
        "the peer advertised Extended Messages — the extended limit applies"
    );
}

#[test]
fn enqueue_priority_without_writer_returns_writer_closed() {
    let mut session = make_test_session(65001, 65002);
    assert!(matches!(
        session.enqueue_priority(&Message::Keepalive),
        Err(TransportError::WriterClosed)
    ));
}

#[test]
fn enqueue_bulk_without_writer_returns_writer_closed() {
    let mut session = make_test_session(65001, 65002);
    assert!(matches!(
        session.enqueue_bulk(&Message::RouteRefresh(RouteRefreshMessage::new(
            Afi::Ipv4,
            Safi::Unicast,
        ))),
        Err(TransportError::WriterClosed)
    ));
}

#[test]
fn enqueue_bulk_encoded_without_writer_returns_writer_closed() {
    let mut session = make_test_session(65001, 65002);
    assert!(matches!(
        session.enqueue_bulk_encoded(Bytes::new(), false),
        Err(TransportError::WriterClosed)
    ));
}

// ─────────────────────────────────────────────────────────────────────
// Slow-peer detection (LAN-470)
// ─────────────────────────────────────────────────────────────────────

/// End-to-end detector proof on a real wedged socket (the #962 writer
/// test pattern: shrunk socket buffers + burst): the flag must NOT
/// raise before the configured duration, MUST raise once the backlog
/// has persisted past it, and MUST clear — flag and `bgp_peer_slow`
/// gauge both — after the peer drains. A flag that never clears is a
/// false-alarm generator.
#[tokio::test]
async fn slow_peer_flag_fires_on_wedged_backlog_and_clears_after_drain() {
    const FRAMES: usize = 3000;
    const FRAME_LEN: usize = 1024;

    let mut session = make_test_session(65001, 65002);
    session.config.slow_peer_duration = 1;
    session.config.slow_peer_threshold_pct = 50;

    // Wedged TCP pair: tiny buffers on both sides, peer never reads.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connect = tokio::spawn(async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.connect(addr).await.unwrap()
    });
    let (server, _) = listener.accept().await.unwrap();
    socket2::SockRef::from(&server)
        .set_send_buffer_size(4096)
        .unwrap();
    let mut peer = connect.await.unwrap();
    session.test_install_stream(server);

    // Burst far beyond the wedged socket: > threshold (50% of
    // OUTBOUND_BUFFER = 2048) frames stay queued behind the parked
    // writer.
    let bulk_tx = session.writer_bulk_tx.clone().unwrap();
    for _ in 0..FRAMES {
        bulk_tx
            .send(Bytes::from(vec![0u8; FRAME_LEN]))
            .await
            .unwrap();
    }

    // Above threshold but duration not yet elapsed: candidate, not slow.
    session.evaluate_slow_peer();
    assert!(
        !session.slow_peer,
        "flag must not raise before the configured duration"
    );
    assert!(
        session.slow_peer_backlog_since.is_some(),
        "backlog episode must be tracked from the first over-threshold sample"
    );
    assert_eq!(session.metrics.peer_slow(&session.peer_label), 0);

    // Backlog persists past the duration: the flag raises.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    session.evaluate_slow_peer();
    assert!(session.slow_peer, "flag must raise after the duration");
    assert_eq!(session.metrics.peer_slow(&session.peer_label), 1);

    // Peer recovers: drain everything the writer sends.
    let mut sink = vec![0u8; FRAMES * FRAME_LEN];
    peer.read_exact(&mut sink).await.unwrap();

    // Fully drained: the flag and the gauge both clear.
    session.evaluate_slow_peer();
    assert!(!session.slow_peer, "flag must clear after the queue drains");
    assert_eq!(session.metrics.peer_slow(&session.peer_label), 0);
    assert!(session.slow_peer_backlog_since.is_none());

    // Teardown resets detector state without leaving the gauge high.
    session.handle_tcp_disconnect();
    assert_eq!(session.metrics.peer_slow(&session.peer_label), 0);
}

/// `slow_peer_duration = 0` disables detection entirely: no episode
/// tracking, no flag, no re-check timer — the documented off switch.
#[tokio::test]
async fn slow_peer_detection_disabled_by_zero_duration() {
    let mut session = make_test_session(65001, 65002);
    session.config.slow_peer_duration = 0;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connect = tokio::spawn(async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.connect(addr).await.unwrap()
    });
    let (server, _) = listener.accept().await.unwrap();
    socket2::SockRef::from(&server)
        .set_send_buffer_size(4096)
        .unwrap();
    let _peer = connect.await.unwrap();
    session.test_install_stream(server);

    let bulk_tx = session.writer_bulk_tx.clone().unwrap();
    for _ in 0..3000 {
        bulk_tx.send(Bytes::from(vec![0u8; 1024])).await.unwrap();
    }
    session.evaluate_slow_peer();
    assert!(!session.slow_peer);
    assert!(session.slow_peer_backlog_since.is_none());
    assert!(session.slow_peer_timer.is_none());
}

/// A closing session's flush delivers the held head through its queued
/// reservation, ahead of a sender that started waiting after it, so the
/// shutdown deadline is not spent re-queueing at the back.
/// Mutation-red: dropping the reservation before the blocking sends lets
/// the later sender's message overtake the held one.
#[tokio::test]
async fn flush_keeps_the_held_reservation_place() {
    let (mut session, mut rib_rx, _metrics) = backpressure_test_session(1);
    session
        .rib_tx
        .try_send(placeholder_routes_received())
        .unwrap();
    session
        .send_to_rib(RibUpdate::PeerDown {
            peer: PeerId::from_addr(session.peer_ip),
            session_id: 7,
        })
        .unwrap();
    assert_eq!(session.rib_backlog.len(), 1);
    // Queue the reservation once, as a run-loop turn does.
    std::future::poll_fn(|cx| {
        let _ = session.rib_reserve.as_mut().unwrap().poll_reserve(cx);
        std::task::Poll::Ready(())
    })
    .await;
    let other = session.rib_tx.clone();
    let late_send = other.send(placeholder_routes_received());
    let mut late = std::pin::pin!(late_send);
    let polled = std::future::poll_fn(|cx| std::task::Poll::Ready(late.as_mut().poll(cx))).await;
    assert!(
        polled.is_pending(),
        "the later sender waits behind the reservation"
    );
    let flush = tokio::spawn(async move {
        session.flush_rib_backlog().await;
        session
    });
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::RoutesReceived { .. })
    ));
    // Bounded: if the later sender took the freed slot, its unpolled send
    // holds it and nothing more arrives.
    let next = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv()).await;
    assert!(
        matches!(next, Ok(Some(RibUpdate::PeerDown { session_id: 7, .. }))),
        "the held message must keep its place ahead of the later sender"
    );
    late.await.unwrap();
    assert!(rib_rx.recv().await.is_some());
    assert!(flush.await.unwrap().rib_backlog.is_empty());
}

/// Load-bearing: `last_error` is sticky across Established, so the operator
/// needs its record time to tell a stale failure from the current one. A
/// session with no error reports 0; every setter stamps the wall clock.
#[tokio::test]
async fn last_error_is_stamped_when_recorded() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    assert_eq!(session.last_error_unix_ms, 0);

    let before = rustbgpd_rib::event::unix_time_ms_now();
    session.record_transport_cause("connection reset".to_string());
    let after = rustbgpd_rib::event::unix_time_ms_now();

    assert_eq!(session.last_error, "connection reset");
    assert!((before..=after).contains(&session.last_error_unix_ms));
}

/// Regression: when the existing `OpenSent` Hold timer expires while an
/// inbound GTSM connection is still awaiting a hop-count-verified ACK for our
/// outbound `OPEN`, `handle_hold_timer_expiry` must tear down immediately
/// without probing or admitting the unread pipelined `OPEN + KEEPALIVE` sitting
/// in the kernel receive buffer.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn gtsm_open_ack_gate_hold_expiry_tears_down_without_reading_pipelined_open() {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::Write;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // Low-TTL client writes OPEN + KEEPALIVE before accept() so the entire
    // first flight sits in the child socket's receive queue.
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
    let mut flight = rustbgpd_wire::encode_message(&open).unwrap().to_vec();
    flight.extend_from_slice(&rustbgpd_wire::encode_message(&Message::Keepalive).unwrap());

    let client = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    client.set_ttl_v4(254).unwrap();
    client.connect(&addr.into()).unwrap();
    let mut client: std::net::TcpStream = client.into();
    client.write_all(&flight).unwrap();
    client.flush().unwrap();

    let (server, peer_addr) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();
    let server = tokio::net::TcpStream::from_std(server).unwrap();

    let mut peer = rustbgpd_fsm::PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer, peer_addr);
    config.ttl_security_hops = Some(std::num::NonZeroU8::MIN);
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(32);
    let mut session = PeerSession::new_inbound_with_identity_and_lifecycle(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        server,
        None,
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::primary(1),
        None,
        None,
        crate::TcpAoRotationGeneration::new(1).unwrap(),
    );

    session.drive_fsm(Event::ManualStart).await;
    assert_eq!(session.fsm.state(), SessionState::OpenSent);
    assert!(
        session.gtsm_read_gated(),
        "inbound GTSM session must arm the OPEN-ACK gate on SendOpen"
    );
    assert!(
        session.timers.hold.is_some(),
        "existing OpenSent Hold timer must bound the gated wait"
    );
    assert!(
        session.read_buf.buf.is_empty(),
        "no pipelined bytes may be read while gated"
    );

    // Expire the existing OpenSent Hold timer: must tear down to Idle without
    // reading the pipelined OPEN sitting in the socket receive buffer.
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;

    assert_eq!(
        session.fsm.state(),
        SessionState::Idle,
        "hold expiry while GTSM-gated must tear down to Idle, not parse pipelined OPEN"
    );
    assert!(session.read_half.is_none(), "TCP socket must be closed");
    assert!(
        !session.gtsm_read_gated() && !session.inbound_gtsm_gate_pending,
        "teardown must clear GTSM gate state so later active reconnects are unaffected"
    );
    assert!(
        session.negotiated.is_none(),
        "pipelined OPEN must never be parsed"
    );
    assert!(
        session.read_buf.buf.is_empty(),
        "pipelined bytes must never enter read_buf"
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "no RIB updates may be emitted on gated teardown"
    );
    drop(client);
}

/// A real installed connection whose NOTIFICATION reason is already in
/// `last_error`; its later writer I/O error is secondary and must not replace
/// the reason.
#[tokio::test]
async fn late_writer_error_keeps_the_notification_reason() {
    use rustbgpd_wire::{NotificationCode, NotificationMessage};
    for (direction, expected) in [
        (
            SessionNotificationDirection::Received,
            "received NOTIFICATION 6/4 (Administrative Reset)",
        ),
        (
            SessionNotificationDirection::Sent,
            "sent NOTIFICATION 6/8 (Out of Resources)",
        ),
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        let notification = NotificationMessage::new(
            NotificationCode::Cease,
            if direction == SessionNotificationDirection::Received {
                4
            } else {
                8
            },
            Bytes::new(),
        );
        session.record_notification_cause(direction, &notification, None);
        session
            .handle_writer_exit(Ok(Err(super::writer::WriterExit::Io(
                std::io::Error::from(std::io::ErrorKind::ConnectionReset),
            ))))
            .await;
        assert_eq!(
            session.last_error, expected,
            "{direction:?}: late writer error replaced the notification reason"
        );
        let (reply, state) = oneshot::channel();
        session.answer_state_query(reply);
        assert_eq!(
            state.await.unwrap().last_error,
            expected,
            "{direction:?}: neighbor state query lost the notification reason"
        );
        if let Some(writer) = session.writer_join.take() {
            writer.abort();
            let _ = writer.await;
        }
    }
}

/// A local maintenance Cease also ends the connection: later
/// socket errors are secondary and must not replace the earlier last error.
#[tokio::test]
async fn maintenance_cease_keeps_the_earlier_error_through_late_io_errors() {
    use rustbgpd_wire::{NotificationCode, NotificationMessage};
    for subcode in [
        rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_SHUTDOWN,
        rustbgpd_wire::notification::cease_subcode::PEER_DECONFIGURED,
        rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_RESET,
        rustbgpd_wire::notification::cease_subcode::OTHER_CONFIGURATION_CHANGE,
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        session.last_error = "earlier real cause".to_string();
        let notification = NotificationMessage::new(NotificationCode::Cease, subcode, Bytes::new());
        session.record_notification_cause(SessionNotificationDirection::Sent, &notification, None);
        session
            .handle_writer_exit(Ok(Err(super::writer::WriterExit::Io(
                std::io::Error::from(std::io::ErrorKind::BrokenPipe),
            ))))
            .await;
        assert_eq!(
            session.last_error, "earlier real cause",
            "late writer error replaced the maintenance cause"
        );
        session
            .handle_tcp_read_result(Err(std::io::Error::from(
                std::io::ErrorKind::ConnectionReset,
            )))
            .await;
        assert_eq!(
            session.last_error, "earlier real cause",
            "late reader error replaced the maintenance cause"
        );
    }
}

/// A notification on the first connection must not suppress a real error on
/// the next connection after `handle_connect_success`.
#[tokio::test]
async fn reconnect_clears_the_notification_connection_marker() {
    use rustbgpd_wire::{NotificationCode, NotificationMessage};
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let notification = NotificationMessage::new(
        NotificationCode::Cease,
        rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_RESET,
        Bytes::new(),
    );
    session.record_notification_cause(SessionNotificationDirection::Received, &notification, None);
    let (client, _peer) = connected_stream_pair().await;
    session.handle_connect_success(client, None).await;
    session
        .handle_tcp_read_result(Err(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )))
        .await;
    assert_eq!(
        session.last_error, "TCP reader I/O failure (ConnectionReset)",
        "new connection's real error was hidden"
    );
    if let Some(writer) = session.writer_join.take() {
        writer.abort();
        let _ = writer.await;
    }
}

/// Start then Stop before the replacement dial is up: the old writer's late
/// error still belongs to the notification-ended connection.
#[tokio::test]
async fn stop_before_the_dial_finishes_keeps_the_notification_reason() {
    use rustbgpd_wire::{NotificationCode, NotificationMessage};
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let notification = NotificationMessage::new(
        NotificationCode::Cease,
        rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_RESET,
        Bytes::new(),
    );
    session.record_notification_cause(SessionNotificationDirection::Received, &notification, None);
    session
        .drive_fsm(Event::NotificationReceived(notification))
        .await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    session.config.remote_addr = "127.0.0.1:9".parse().unwrap();
    let _ = session.handle_command(PeerCommand::Start).await;
    assert!(session.connect_task.is_some(), "Start must launch the dial");
    let _ = session.handle_command(PeerCommand::disable(None)).await;
    session
        .handle_writer_exit(Ok(Err(super::writer::WriterExit::Io(
            std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        ))))
        .await;
    assert_eq!(
        session.last_error, "received NOTIFICATION 6/4 (Administrative Reset)",
        "late writer error replaced the reason after Start/Stop before dial"
    );
    if let Some(writer) = session.writer_join.take() {
        writer.abort();
        let _ = writer.await;
    }
}

/// A dial that never connects records its own failure directly, even after a
/// notification on the previous connection.
#[tokio::test]
async fn failed_dial_after_notification_still_shows_its_error() {
    use rustbgpd_wire::{NotificationCode, NotificationMessage};
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let notification = NotificationMessage::new(
        NotificationCode::Cease,
        rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_RESET,
        Bytes::new(),
    );
    session.record_notification_cause(SessionNotificationDirection::Received, &notification, None);
    session
        .handle_connect_error(&std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        .await;
    assert!(
        session.last_error.contains("connection refused"),
        "failed dial did not record its own error: {}",
        session.last_error
    );
}

/// Without an OPEN on the wire the peer never answers, so the connection is
/// closed at once and dialed again.
#[tokio::test]
async fn a_connection_whose_open_cannot_be_sent_is_retried() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.writer_priority_tx = None;
    session.drive_fsm(Event::ManualStart).await;
    assert_eq!(session.fsm.state(), SessionState::Active);
    assert!(session.read_half.is_none());
    assert!(session.timers.connect_retry.is_some());
}

/// Writer room that appears after the budget does not extend a close, and
/// updates queued behind a running outbound replay stay behind it.
#[tokio::test(start_paused = true)]
async fn close_drain_sends_nothing_past_its_budget_or_past_a_replay() {
    use std::task::{Context, Poll, Waker};

    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    enter_test_fsm_established(&mut session);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let (priority, _priority_rx) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);
    let (bulk, mut frames) = mpsc::channel(1);
    bulk.try_send(Bytes::new()).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let update = OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce: vec![make_route(100)].into(),
        next_hop_override: vec![None].into(),
        ..OutboundRouteUpdate::default()
    };
    session.outbound_tx.try_send(update).unwrap();
    {
        let mut drain = std::pin::pin!(session.drain_outbound_before_close());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(drain.as_mut().poll(&mut cx).is_pending());
        assert!(drain.as_mut().poll(&mut cx).is_pending());
        tokio::time::advance(writer::CLOSE_FLUSH_BUDGET + Duration::from_millis(1)).await;
        assert!(frames.try_recv().is_ok_and(|frame| frame.is_empty()));
        assert!(matches!(drain.as_mut().poll(&mut cx), Poll::Ready(false)));
    }
    assert!(session.pending_outbound.is_some(), "the route still waited");
    assert!(
        frames.try_recv().is_err(),
        "nothing is sent past the budget"
    );

    session.pending_outbound = None;
    let (token, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_mins(1));
    let mut replay = super::replay::pending(&session, token);
    replay.target = Some(u64::MAX);
    session.pending_replay = Some(replay);
    session
        .outbound_tx
        .try_send(OutboundRouteUpdate::default())
        .unwrap();
    assert!(!session.drain_outbound_before_close().await);
    assert!(!session.outbound_rx.is_empty(), "the replay is unfinished");
}

/// While reads wait for the acknowledgement of our OPEN, only this check can
/// see that the peer has closed the connection.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_peer_close_before_the_open_is_acknowledged_ends_the_connection() {
    let (mut session, _rib) = make_test_session_with_rib(65001, 65002);
    let (client, peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    let snapshot =
        crate::socket_opts::tcp_ack_snapshot(session.read_half.as_ref().unwrap().as_ref()).unwrap();
    session.arm_gtsm_open_ack_gate(snapshot.bytes_acked, 100);
    drop(peer);
    tokio::time::timeout(Duration::from_secs(10), async {
        while session.gtsm_read_gated() {
            session.poll_gtsm_open_ack_gate().await;
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the closed peer ends the wait");
    assert!(session.read_half.is_none());
}
