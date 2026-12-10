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
    session.writer_join = Some(handle.join);
    polled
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
