use super::*;

/// Replace the established session's writer with one whose sink never
/// completes a write, keeping the read half and the connection. Returns the
/// signal its first polled write fires.
async fn install_stalled_writer(session: &mut PeerSession) -> tokio::sync::oneshot::Receiver<()> {
    if let Some(join) = session.writer_join.take() {
        join.abort();
        // The old writer's exit publishes the empty gauge; join it so its
        // drop cannot race the replacement's first sample.
        let _ = join.await;
    }
    let (handle, polled) = writer::spawn_stalled(
        super::super::OUTBOUND_BUFFER,
        session.metrics.clone(),
        session.peer_label.clone(),
        super::super::send_hold_duration(&session.config),
    );
    session.writer_bulk_admitted = 0;
    session.writer_completed = Some(handle.completed);
    session.writer_bytes = Some(handle.bytes);
    session.writer_bulk_tx = Some(handle.bulk_tx);
    session.writer_priority_tx = Some(handle.priority_tx);
    session.writer_refresh_pending = Some(handle.refresh_pending);
    session.writer_keepalive_tx = Some(handle.keepalive_tx);
    session.writer_teardown_tx = Some(handle.teardown_tx);
    session.writer_close_started = Some(handle.close_started);
    session.sample_outbound_queue_depth();
    session.writer_join = Some(handle.join);
    polled
}

async fn backlogged_primary(metrics: &BgpMetrics, id: u64) -> PeerSession {
    let (mut session, _rib_rx) =
        make_test_session_with_metrics_and_identity(metrics.clone(), SessionIdentity::primary(id));
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let polled = install_stalled_writer(&mut session).await;
    let frame = Bytes::from_static(b"frame");
    session.enqueue_bulk_encoded(frame.clone(), false).unwrap();
    polled.await.unwrap();
    for _ in 0..2 {
        session.enqueue_bulk_encoded(frame.clone(), false).unwrap();
    }
    session.sample_outbound_queue_depth();
    session
}

fn flag_slow(session: &mut PeerSession) {
    session.config.slow_peer_duration = 1;
    session.config.slow_peer_threshold_pct = 1;
    session.slow_peer_backlog_since =
        Some(Instant::now().checked_sub(Duration::from_secs(2)).unwrap());
    // Exceed 1% of the default frame capacity while the writer stays blocked.
    for _ in 0..64 {
        session
            .enqueue_bulk_encoded(Bytes::from_static(b"frame"), false)
            .unwrap();
    }
    session.evaluate_slow_peer();
    assert!(session.slow_peer);
    assert_eq!(session.metrics.peer_slow(&session.peer_label), 1);
}

#[tokio::test]
async fn slow_gauge_clears_on_actor_abort_but_not_candidate_loss() {
    let metrics = BgpMetrics::new();
    let mut primary = backlogged_primary(&metrics, 1).await;
    let peer = primary.peer_label.clone();
    flag_slow(&mut primary);
    let (candidate, _) = make_test_session_with_metrics_and_identity(
        metrics.clone(),
        SessionIdentity::inbound_candidate(2),
    );
    drop(candidate);
    assert_eq!(metrics.peer_slow(&peer), 1);

    let actor = tokio::spawn(async move { primary.run().await });
    actor.abort();
    assert!(actor.await.unwrap_err().is_cancelled());
    assert_eq!(metrics.peer_slow(&peer), 0, "aborted owner still flagged");
    let mut replacement = backlogged_primary(&metrics, 3).await;
    replacement.evaluate_slow_peer();
    assert_eq!(metrics.peer_slow(&peer), 0);
}

#[tokio::test]
async fn slow_gauge_late_owner_cannot_clear_replacement_or_restore_deleted_peer() {
    let metrics = BgpMetrics::new();
    let mut old = backlogged_primary(&metrics, 1).await;
    flag_slow(&mut old);
    let mut replacement = backlogged_primary(&metrics, 2).await;
    let peer = replacement.peer_label.clone();
    assert_eq!(metrics.peer_slow(&peer), 0, "new owner inherited old flag");
    flag_slow(&mut replacement);
    drop(old);
    assert_eq!(metrics.peer_slow(&peer), 1);
    metrics.reap_peer_series(&peer);
    drop(replacement);
    assert!(
        !metrics
            .registry()
            .gather()
            .iter()
            .any(|f| f.name() == "bgp_peer_slow")
    );
}

#[tokio::test]
async fn queue_gauge_losing_writer_leaves_primary_backlog_alone() {
    let metrics = BgpMetrics::new();
    let primary = backlogged_primary(&metrics, 1).await;
    let peer = &primary.peer_label;
    assert_eq!(metrics.peer_outbound_queue_depth(peer), 2);
    let (mut candidate, _) = make_test_session_with_metrics_and_identity(
        metrics.clone(),
        SessionIdentity::inbound_candidate(2),
    );
    let (client, _peer) = connected_stream_pair().await;
    candidate.test_install_stream(client);
    candidate.close_tcp();
    candidate.join_closed_writer().await;
    assert_eq!(
        metrics.peer_outbound_queue_depth(peer),
        2,
        "loser erased primary backlog"
    );
}

#[tokio::test]
async fn queue_gauge_aborted_writer_cannot_recreate_deleted_series() {
    let metrics = BgpMetrics::new();
    let mut old = backlogged_primary(&metrics, 1).await;
    let join = old.writer_join.take().unwrap();
    let peer = old.peer_label.clone();
    join.abort();
    drop(old);
    metrics.reap_peer_series(&peer);
    assert!(join.await.unwrap_err().is_cancelled());
    assert!(
        !metrics
            .registry()
            .gather()
            .iter()
            .any(|f| f.name() == "bgp_peer_outbound_queue_depth"),
        "late writer restored the deleted series"
    );
}

#[tokio::test]
async fn queue_gauge_aborted_actor_retires_before_late_writer_exit() {
    let metrics = BgpMetrics::new();
    let mut old = backlogged_primary(&metrics, 1).await;
    let join = old.writer_join.take().unwrap();
    let peer = old.peer_label.clone();
    let _senders = (old.writer_bulk_tx.take(), old.writer_priority_tx.take());
    drop(old);
    assert_eq!(
        metrics.peer_outbound_queue_depth(&peer),
        0,
        "actor left its backlog behind"
    );
    let mut replacement = backlogged_primary(&metrics, 2).await;
    join.abort();
    assert!(join.await.unwrap_err().is_cancelled());
    assert_eq!(metrics.peer_outbound_queue_depth(&peer), 2);
    replacement.handle_tcp_disconnect();
    assert_eq!(metrics.peer_outbound_queue_depth(&peer), 0);
}

#[test]
fn rfc_rule_stalled_writer_reports_send_hold_and_increments_retry_once() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let events = super::notification::capture_session_logs(|| {
        runtime.block_on(async {
            let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
            let (client, _peer) = connected_stream_pair().await;
            session.test_install_stream(client);
            establish_test_session(&mut session, 65002).await;
            let before = session.fsm.connect_retry_counter();
            let (tx, mut rx) = mpsc::channel(4);
            session.session_event_tx = Some(tx);
            let (tx, mut lifecycle) = mpsc::channel(4);
            session.session_lifecycle_tx = Some(tx);
            session.config.peer.send_hold_time = 2;
            let polled = install_stalled_writer(&mut session).await;
            session
                .enqueue_bulk_encoded(Bytes::from_static(b"frame"), false)
                .unwrap();
            polled.await.unwrap();
            let exit =
                tokio::time::timeout(Duration::from_secs(3), session.writer_join.take().unwrap())
                    .await
                    .expect("send hold expiry");
            assert!(matches!(
                exit,
                Ok(Err(writer::WriterExit::SendHoldExpired { .. }))
            ));
            session.handle_writer_exit(exit).await;
            // Nothing was sent, so the loss names the error instead.
            assert!(rx.try_recv().is_err());
            let SessionLifecycleNotification::StateChanged { teardown_cause, .. } =
                lifecycle.try_recv().unwrap();
            assert!(teardown_cause.unwrap().contains("8/0"));
            assert_eq!(session.fsm.state(), SessionState::Idle);
            assert!(session.timers.connect_retry.is_none());
            assert_eq!(session.fsm.connect_retry_counter(), before + 1);
        });
    });
    assert!(
        events.iter().any(|log| {
            log.contains_key("send_hold_time")
                && log
                    .get("message")
                    .is_some_and(|msg| msg.contains("send hold timer expired"))
        }),
        "{events:?}"
    );
}

#[tokio::test]
async fn rfc_rule_max_prefix_stop_increments_retry_once_without_rearming() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut remote) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.config.max_prefixes_ipv4 = Some(1);
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.known_prefix_count(), 1);
    let before = session.fsm.connect_retry_counter();
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    let cease = tokio::time::timeout(Duration::from_secs(3), read_until_notification(&mut remote))
        .await
        .expect("max-prefix Cease");
    assert_eq!(cease.code, NotificationCode::Cease);
    assert_eq!(cease.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert!(session.timers.connect_retry.is_none());
    assert_eq!(session.fsm.connect_retry_counter(), before + 1);
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_dial_can_complete_just_inside_shortest_retry_window() {
    let (stream, _remote) = connected_stream_pair().await;
    let mut config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    config.connect_retry_secs = 5;
    let mut session = make_test_session_with_peer_config(config);
    session.drive_fsm(Event::ManualStart).await;
    session.connect_task.take().unwrap().abort();
    // Unit tests arm the unjittered delay. Exercise its shortest jitter window.
    let timer = session.timers.connect_retry.as_mut().unwrap();
    let now = tokio::time::Instant::now();
    let base = timer.deadline() - now;
    timer.as_mut().reset(now + base * 3 / 4);
    tokio::select! {
        biased;
        () = timer => panic!("retry fired before the dial completed"),
        () = tokio::time::sleep(Duration::from_millis(3749)) => {}
    }
    session.handle_connect_success(stream, None).await;
    assert_eq!(session.fsm.state(), SessionState::OpenSent);
    assert!(session.timers.connect_retry.is_none());
    assert_eq!(session.fsm.connect_retry_counter(), 0);
}

/// A hold timer expiry with the send hold timer disabled (`send_hold_time =
/// 0`) must still end the writer within the absolute close-write bound. The
/// session queues its Hold Timer Expired NOTIFICATION, closes TCP, and retains
/// `writer_join`; a stalled in-process sink must not keep that join (and
/// `join_closed_writer`) pending. Without the bound the writer waits on the
/// stalled frame forever.
#[tokio::test(start_paused = true)]
async fn hold_timer_expiry_joins_a_stalled_writer_with_the_send_hold_disabled() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.config.peer.send_hold_time = 0;
    let polled = install_stalled_writer(&mut session).await;
    let (metrics, label) = (session.metrics.clone(), session.peer_label.clone());
    // A full coalesce batch in flight and a backlog behind it, so the writer
    // is parked in the stalled write and the queue-depth gauge is non-zero.
    let frame = Bytes::from(vec![0u8; 4096]);
    for _ in 0..66 {
        session.enqueue_bulk_encoded(frame.clone(), false).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(1), polled)
        .await
        .expect("the writer must take its first stalled write")
        .unwrap();
    assert_eq!(metrics.peer_outbound_queue_depth(&label), 2);
    // The real hold-timer arm's handler: sends Hold Timer Expired, closes
    // TCP, and leaves the writer join for the session's close path.
    session.handle_hold_timer_expiry().await;
    assert!(
        session.writer_bulk_tx.is_none(),
        "close_tcp must drop the writer senders"
    );
    let join = session
        .writer_join
        .take()
        .expect("the session retains writer_join for its close");
    // One bounded wait from the close: the writer's own 450 ms close-write
    // deadline fires first when the bound works; otherwise this expires
    // instead.
    let exit = tokio::time::timeout(Duration::from_secs(1), join)
        .await
        .expect("the close-write bound must end a stalled writer with the send hold disabled")
        .unwrap();
    assert!(
        matches!(exit, Err(writer::WriterExit::CloseWriteExpired)),
        "the stalled close write must expire as a local close: {exit:?}"
    );
    assert_eq!(metrics.peer_outbound_queue_depth(&label), 0);
}

/// Receiving a NOTIFICATION from a peer that keeps its TCP socket open and
/// stops draining writes must still end the stalled writer within the close
/// write budget, even when send hold is much longer (e.g. 90 s).
#[tokio::test(start_paused = true)]
async fn received_notification_ends_stalled_writer_within_close_budget() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.config.peer.send_hold_time = 90;
    let polled = install_stalled_writer(&mut session).await;
    let (metrics, label) = (session.metrics.clone(), session.peer_label.clone());

    let frame = Bytes::from(vec![0u8; 4096]);
    for _ in 0..66 {
        session.enqueue_bulk_encoded(frame.clone(), false).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(1), polled)
        .await
        .expect("the writer must take its first stalled write")
        .unwrap();
    assert_eq!(metrics.peer_outbound_queue_depth(&label), 2);

    // Peer sends a NOTIFICATION and leaves the TCP connection open without
    // reading any further bytes from us.
    let notif_bytes =
        rustbgpd_wire::encode_message(&Message::Notification(NotificationMessage::new(
            NotificationCode::Cease,
            cease_subcode::ADMINISTRATIVE_SHUTDOWN,
            Bytes::new(),
        )))
        .unwrap();
    peer.write_all(&notif_bytes).await.unwrap();

    let closed_at = tokio::time::Instant::now();
    // Drive the real inbound read + process_read_buffer path.
    let mut tmp = vec![0u8; 64];
    let n = session
        .read_half
        .as_mut()
        .unwrap()
        .read(&mut tmp)
        .await
        .unwrap();
    session.read_buf.buf.extend_from_slice(&tmp[..n]);
    session.process_read_buffer().await;

    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert!(
        session.writer_bulk_tx.is_none(),
        "received NOTIFICATION must close_tcp and drop writer senders"
    );
    let join = session
        .writer_join
        .take()
        .expect("the session retains writer_join for its close");
    let exit = tokio::time::timeout(Duration::from_secs(2), join)
        .await
        .expect("writer must exit within the close budget after received NOTIFICATION")
        .unwrap();
    let elapsed = closed_at.elapsed();
    assert!(
        matches!(exit, Err(writer::WriterExit::CloseWriteExpired)),
        "expected CloseWriteExpired after received NOTIFICATION: {exit:?} (elapsed={elapsed:?})"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "writer must exit within the 450 ms close budget, not wait for 90 s send hold: elapsed={elapsed:?}"
    );
    assert_eq!(metrics.peer_outbound_queue_depth(&label), 0);
    // Peer socket is still open throughout.
    drop(peer);
}

/// The old connection's writer can still be finishing when a new dial starts.
/// It must not be mistaken for the new connection's writer.
#[tokio::test]
async fn stale_writer_exits_do_not_disturb_a_dial_in_flight() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let _ = session
        .handle_command(PeerCommand::Stop { reason: None })
        .await;
    let _ = session.handle_command(PeerCommand::Start).await;
    assert!(session.connect_task.is_some(), "a dial is in flight");
    assert_eq!(session.fsm.state(), SessionState::Connect);
    let last_error = session.last_error.clone();

    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::TornDown)))
        .await;
    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::Io(
            std::io::Error::from(std::io::ErrorKind::BrokenPipe),
        ))))
        .await;

    assert_eq!(session.fsm.state(), SessionState::Connect);
    assert_eq!(session.last_error, last_error);
}

/// A writer exit that belongs to the current connection still ends it.
#[tokio::test]
async fn current_writer_io_exit_in_established_ends_the_session() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;

    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::Io(
            std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        ))))
        .await;

    assert_ne!(session.fsm.state(), SessionState::Established);
    assert!(
        session.last_error.contains("TCP writer I/O failure"),
        "{}",
        session.last_error
    );
}

/// An RFC 9687 send-hold expiry still ends the session.
#[tokio::test]
async fn current_writer_send_hold_expiry_ends_the_session() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;

    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::SendHoldExpired {
            limit: Duration::from_secs(2),
        })))
        .await;

    assert_ne!(session.fsm.state(), SessionState::Established);
    assert!(session.last_error.contains("send hold timer expired"));
}

/// Real sockets and the run loop: the peer resets the old connection while
/// the replacement dial is in flight. The session must stay in `Connect`.
#[tokio::test]
async fn old_writer_io_exit_during_new_connect_is_ignored() {
    let (mut session, cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    // Fill the socket until the writer is parked in its write.
    let frame = Bytes::from(vec![0u8; 4096]);
    let mut admitted = 0;
    for _ in 0..200 {
        while admitted < 3_000 && session.enqueue_bulk_encoded(frame.clone(), false).is_ok() {
            admitted += 1;
            if admitted % 64 == 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert!(admitted > 0);
    assert_eq!(session.fsm.state(), SessionState::Established);

    // A dial that stays in flight: a listener whose accept queue is full.
    let hole = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    hole.bind(
        &"127.0.0.1:0"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
    )
    .unwrap();
    hole.listen(0).unwrap();
    let addr = hole.local_addr().unwrap().as_socket().unwrap();
    let _fill = std::net::TcpStream::connect(addr).unwrap();
    session.config.remote_addr = addr;
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::unbounded_channel();
    session.writer_exit_observed = Some(observed_tx);

    cmd_tx
        .send(PeerCommand::Stop { reason: None })
        .await
        .unwrap();
    cmd_tx.send(PeerCommand::Start).await.unwrap();
    let run = tokio::spawn(async move { session.run().await });
    let state = |tx: mpsc::Sender<PeerCommand>| async move {
        let (reply, rx) = oneshot::channel();
        tx.send(PeerCommand::QueryState { reply }).await.unwrap();
        let state = rx.await.unwrap();
        (state.fsm_state, state.last_error)
    };
    let before = state(cmd_tx.clone()).await;
    assert_eq!(before.0, SessionState::Connect);
    while observed_rx.try_recv().is_ok() {}

    // The peer resets the old connection while the new dial is in flight.
    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);
    let was_io = tokio::time::timeout(Duration::from_secs(2), observed_rx.recv())
        .await
        .expect("the old writer exit is observed")
        .expect("observation channel stays open");
    assert!(was_io, "the old writer must end with an I/O error");

    let after = state(cmd_tx.clone()).await;
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    run.await.unwrap().unwrap();
    assert_eq!(
        after.0,
        SessionState::Connect,
        "old writer exit aborted the new dial"
    );
    assert_eq!(after.1, before.1, "old writer exit overwrote last_error");
}

/// A discarded exit must not keep a previous Cease/8 teardown reason alive:
/// the next connection failure has to record its own cause.
#[tokio::test]
async fn a_discarded_writer_exit_clears_the_saved_teardown_cause() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let _ = session
        .handle_command(PeerCommand::Stop { reason: None })
        .await;
    session.pending_outbound_teardown_cause =
        Some(crate::handle::SessionFailureCause::OutboundSaturation);
    let _ = session.handle_command(PeerCommand::Start).await;
    assert!(session.connect_task.is_some());
    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::Io(
            std::io::Error::from(std::io::ErrorKind::BrokenPipe),
        ))))
        .await;
    assert_eq!(session.pending_outbound_teardown_cause, None);

    // The new dial fails by itself: its direct failure must reach last_error.
    session.connect_task = None;
    session
        .handle_connect_error(&std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        .await;
    assert!(
        session.last_error.contains("connection reset"),
        "{}",
        session.last_error
    );
}

/// The same when the new dial finishes first and installing its writer drops
/// the old join before it is ever observed.
#[tokio::test]
async fn a_replaced_writer_clears_the_saved_teardown_cause() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let _ = session
        .handle_command(PeerCommand::Stop { reason: None })
        .await;
    session.pending_outbound_teardown_cause =
        Some(crate::handle::SessionFailureCause::OutboundSaturation);
    let _ = session.handle_command(PeerCommand::Start).await;
    assert!(session.connect_task.is_some());

    let (replacement, _peer) = connected_stream_pair().await;
    session.connect_task = None;
    session.handle_connect_success(replacement, None).await;
    assert_eq!(session.pending_outbound_teardown_cause, None);

    session
        .handle_tcp_read_result(Err(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )))
        .await;
    assert!(
        session.last_error.contains("TCP reader I/O failure"),
        "{}",
        session.last_error
    );
}

/// Stall the current real-socket writer in its write.
async fn wedge_writer(session: &mut PeerSession) {
    let frame = Bytes::from(vec![0u8; 4096]);
    let mut admitted = 0;
    for _ in 0..100 {
        while admitted < 3_000 && session.enqueue_bulk_encoded(frame.clone(), false).is_ok() {
            admitted += 1;
            if admitted % 64 == 0 {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// An address nothing listens on, so a dial is refused at once.
fn refused_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// Stop, Start, a refused dial, then the peer resets the old connection.
/// Returns (state, `last_error`, failure count, retry deadline) before and after
/// the old writer's I/O error is handled.
async fn refused_dial_then_old_writer_io_error(
    cease8: bool,
) -> (
    (SessionState, String, u32, Option<tokio::time::Instant>),
    (SessionState, String, u32, Option<tokio::time::Instant>),
) {
    let (mut session, cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    wedge_writer(&mut session).await;
    session.config.remote_addr = refused_addr();
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::unbounded_channel();
    session.writer_exit_observed = Some(observed_tx);
    if cease8 {
        session.trigger_outbound_saturation_teardown();
        assert!(session.pending_outbound_teardown_cause.is_some());
    }
    cmd_tx
        .send(PeerCommand::Stop { reason: None })
        .await
        .unwrap();
    cmd_tx.send(PeerCommand::Start).await.unwrap();
    // Run until the refused dial has moved the session to Active.
    tokio::select! {
        _ = session.run() => panic!("run ended"),
        () = async {
            loop {
                let (reply, rx) = oneshot::channel();
                cmd_tx.send(PeerCommand::QueryState { reply }).await.unwrap();
                if rx.await.unwrap().fsm_state == SessionState::Active {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        } => {}
    }
    assert!(
        observed_rx.try_recv().is_err(),
        "old writer is still pending"
    );
    assert!(session.writer_join.is_some());
    let snapshot = |s: &PeerSession| {
        (
            s.fsm.state(),
            s.last_error.clone(),
            s.fsm.connect_retry_counter(),
            s.timers.connect_retry.as_ref().map(|t| t.deadline()),
        )
    };
    let before = snapshot(&session);
    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);
    let was_io = tokio::select! {
        _ = session.run() => panic!("run ended"),
        r = tokio::time::timeout(Duration::from_secs(3), observed_rx.recv()) => r.unwrap().unwrap(),
    };
    assert!(was_io, "the old writer must end with an I/O error");
    (before, snapshot(&session))
}

/// The new dial failed; the old connection's writer error must not be
/// charged to it a second time.
#[tokio::test]
async fn old_writer_io_exit_after_a_refused_dial_is_ignored() {
    let (before, after) = refused_dial_then_old_writer_io_error(false).await;
    assert_eq!(before, after);
}

/// The same when the old connection was torn down with Cease/8 and its writer
/// had not ended: the refused dial's error must stay in `last_error`.
#[tokio::test]
async fn old_writer_io_exit_after_cease8_and_a_refused_dial_is_ignored() {
    let (before, after) = refused_dial_then_old_writer_io_error(true).await;
    assert_eq!(before, after);
}

/// A peer that accepts and resets at once: the reader ends the connection, the
/// same connection's writer then fails, and the pair must count as one failure
/// and keep a reason. Multi-thread runtime so reader and writer race for real.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_reset_in_open_sent_counts_one_failure() {
    for _ in 0..10 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                socket2::SockRef::from(&stream)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(stream);
            }
        });
        let (mut session, cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        session.config.remote_addr = addr;
        let (observed_tx, mut observed_rx) = tokio::sync::mpsc::unbounded_channel();
        session.writer_exit_observed = Some(observed_tx);
        cmd_tx.send(PeerCommand::Start).await.unwrap();
        // Run until the reset moved the session to `Active`, then give the
        // same connection's writer a bounded window to report its exit. The
        // fast retry is one second away, so the window ends before it.
        let exit = tokio::select! {
            _ = session.run() => panic!("run ended"),
            observed = async {
                loop {
                    let (reply, rx) = oneshot::channel();
                    cmd_tx.send(PeerCommand::QueryState { reply }).await.unwrap();
                    if rx.await.unwrap().fsm_state == SessionState::Active {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                tokio::time::timeout(Duration::from_millis(400), observed_rx.recv()).await
            } => observed.ok().flatten(),
        };
        accept.abort();
        assert_eq!(
            session.fsm.connect_retry_counter(),
            1,
            "{}",
            session.last_error
        );
        // A writer that saw the reset reports an I/O error whose reason must
        // have been kept. If the dial itself was reset there is no writer, so no
        // exit is seen.
        if exit == Some(true) {
            assert!(!session.last_error.is_empty(), "no reason recorded");
        }
    }
}

/// A static candidate can be claimed before its OPEN. From the claim until
/// activation it may be the only remaining owner of the configured retry.
#[tokio::test]
async fn pre_open_retry_belongs_only_to_the_claimed_static_candidate() {
    for claimed in [false, true] {
        let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        let (client, _peer) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.collision_hold = super::super::fsm::CollisionHold::Armed;
        session.drive_fsm(Event::ManualStart).await;
        assert_eq!(session.fsm.state(), SessionState::OpenSent);
        if claimed {
            assert!(session.claim_collision_promotion());
        }
        session.handle_tcp_read_result(Ok(0)).await;
        assert_eq!(session.timers.connect_retry.is_some(), claimed);
        assert!(session.reconnect_timer.is_none());
        assert_eq!(session.claim_collision_promotion(), claimed);
    }
}

/// The reader sees a plain end of stream in `OpenSent` and records no reason;
/// the same connection's writer error is then the only one. It is counted once
/// and named in `last_error`.
#[tokio::test]
async fn writer_error_after_reader_end_of_stream_keeps_its_reason_without_a_second_failure() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    assert_eq!(session.fsm.state(), SessionState::OpenSent);
    session.handle_tcp_read_result(Ok(0)).await;
    assert_eq!(session.fsm.state(), SessionState::Active);
    assert_eq!(session.fsm.connect_retry_counter(), 1);
    let deadline = session.timers.connect_retry.as_ref().map(|t| t.deadline());

    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::Io(
            std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        ))))
        .await;

    assert_eq!(session.fsm.state(), SessionState::Active);
    assert_eq!(session.fsm.connect_retry_counter(), 1);
    assert_eq!(
        session.timers.connect_retry.as_ref().map(|t| t.deadline()),
        deadline
    );
    assert!(
        session.last_error.contains("TCP writer I/O failure"),
        "{}",
        session.last_error
    );
}

/// A second connection in the same session resets in `OpenSent` after an
/// earlier dial: installing its writer must re-arm the writer's error, so the
/// reason of that connection is kept.
#[tokio::test]
async fn a_new_connection_rearms_the_writer_error_after_an_earlier_dial() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    // A dial has started since an earlier connection ended.
    session.writer_superseded = true;
    session.writer_join = None;
    session.drive_fsm(Event::ManualStart).await;
    session.connect_task = None;

    let (second, _peer) = connected_stream_pair().await;
    session.handle_connect_success(second, None).await;
    assert_eq!(session.fsm.state(), SessionState::OpenSent);
    session.handle_tcp_read_result(Ok(0)).await;
    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::Io(
            std::io::Error::from(std::io::ErrorKind::ConnectionReset),
        ))))
        .await;

    assert_eq!(session.fsm.connect_retry_counter(), 1);
    assert!(
        session.last_error.contains("TCP writer I/O failure"),
        "{}",
        session.last_error
    );
}

/// A send-hold expiry of an ended connection still counts in the metric, and
/// nothing else about it reaches the session.
#[tokio::test]
async fn ignored_send_hold_exit_counts_the_expiration_only() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let _ = session
        .handle_command(PeerCommand::Stop { reason: None })
        .await;
    let _ = session.handle_command(PeerCommand::Start).await;
    assert!(session.connect_task.is_some());
    let last_error = session.last_error.clone();
    assert!(session.last_down_reason.is_none());

    session
        .handle_writer_exit(Ok(Err(super::super::writer::WriterExit::SendHoldExpired {
            limit: Duration::from_secs(2),
        })))
        .await;

    let expirations = counter_value(
        &session.metrics.clone(),
        "bgp_send_hold_expirations_total",
        &session.peer_label,
    );
    assert!(
        (expirations - 1.0).abs() < f64::EPSILON,
        "got {expirations}"
    );
    assert_eq!(session.last_error, last_error);
    assert!(session.last_down_reason.is_none());
    assert_eq!(session.fsm.state(), SessionState::Connect);
}

/// A peer that stops reading wedges the real writer, sends Cease/4, and then
/// resets the connection. The late writer error must not replace the received
/// NOTIFICATION reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_peer_reset_after_notification_keeps_the_reason() {
    let (mut session, cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, mut peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    wedge_writer(&mut session).await;
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::unbounded_channel();
    session.writer_exit_observed = Some(observed_tx);
    let run = tokio::spawn(async move { session.run().await });

    let notif = rustbgpd_wire::encode_message(&Message::Notification(NotificationMessage::new(
        NotificationCode::Cease,
        cease_subcode::ADMINISTRATIVE_RESET,
        Bytes::new(),
    )))
    .unwrap();
    peer.write_all(&notif).await.unwrap();

    let state = |expected: SessionState| {
        let tx = cmd_tx.clone();
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                let (reply, rx) = oneshot::channel();
                tx.send(PeerCommand::QueryState { reply }).await.unwrap();
                let state = rx.await.unwrap();
                if state.fsm_state == expected {
                    return state;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "session never reached {expected:?}"
                );
                tokio::task::yield_now().await;
            }
        }
    };
    let idle = state(SessionState::Idle).await;
    assert_eq!(
        idle.last_error,
        "received NOTIFICATION 6/4 (Administrative Reset)"
    );

    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);
    let was_io = tokio::time::timeout(Duration::from_secs(2), observed_rx.recv())
        .await
        .expect("the wedged writer exit is observed")
        .expect("observation channel stays open");
    assert!(was_io, "the wedged writer must end with an I/O error");

    let after = state(SessionState::Idle).await;
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    run.await.unwrap().unwrap();
    assert_eq!(
        after.last_error, "received NOTIFICATION 6/4 (Administrative Reset)",
        "reset after the notification replaced the reason"
    );
}
