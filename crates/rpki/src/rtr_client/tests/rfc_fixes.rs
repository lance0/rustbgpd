use super::*;
use crate::rtr_codec::RTR_VERSION;

#[tokio::test(start_paused = true)]
async fn rfc_fix_unexpected_identity_conflicts_report_close_and_flush() {
    for (during_fetch, offending) in [
        (false, RtrPdu::CacheResponse { session_id: 8 }),
        (
            false,
            RtrPdu::EndOfData {
                session_id: 8,
                serial: 101,
                refresh: 60,
                retry: 5,
                expire: 3600,
            },
        ),
        (true, RtrPdu::CacheResponse { session_id: 8 }),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let task = tokio::spawn(zero_retry_client(server, tx).run());
        let mut stream = establish_v1_epoch(&listener, &mut updates, 3600).await;
        if during_fetch {
            write_pdu_version(
                &mut stream,
                RtrPdu::SerialNotify {
                    session_id: 7,
                    serial: 101,
                },
                RTR_VERSION,
            )
            .await;
            assert_eq!(
                read_pdu(&mut stream).await,
                RtrPdu::SerialQuery {
                    session_id: 7,
                    serial: 100,
                }
            );
            write_pdus_version(
                &mut stream,
                &[RtrPdu::CacheResponse { session_id: 7 }, offending.clone()],
                RTR_VERSION,
            )
            .await;
        } else {
            write_pdu_version(&mut stream, offending.clone(), RTR_VERSION).await;
        }
        let mut pdu = Vec::new();
        offending
            .encode_with_version(&mut pdu, RTR_VERSION)
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream).await,
            (
                RTR_VERSION,
                RtrPdu::ErrorReport {
                    code: 0,
                    pdu,
                    text: "session ID mismatch".to_owned(),
                }
            )
        );
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        let (mut retry, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut retry).await, RtrPdu::ResetQuery);
        assert_eq!(
            updates.try_recv().unwrap(),
            VrpUpdate::ServerDown { server }
        );
        task.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_fix_no_data_retries_reset_until_new_epoch() {
    for session_id in [8, 7] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let task = tokio::spawn(zero_retry_client(server, tx).run());
        let mut stream = establish_v1_epoch(&listener, &mut updates, 3600).await;
        write_pdu_version(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id,
                serial: 101,
            },
            RTR_VERSION,
        )
        .await;
        let first = if session_id == 7 {
            RtrPdu::SerialQuery {
                session_id,
                serial: 100,
            }
        } else {
            RtrPdu::ResetQuery
        };
        assert_eq!(read_pdu(&mut stream).await, first);
        for _ in 0..2 {
            write_pdu_version(
                &mut stream,
                RtrPdu::ErrorReport {
                    code: 2,
                    pdu: vec![],
                    text: String::new(),
                },
                RTR_VERSION,
            )
            .await;
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            advance(Duration::from_secs(5)).await;
            (stream, _) = listener.accept().await.unwrap();
            assert_eq!(
                read_pdu_with_version(&mut stream).await,
                (RTR_VERSION, RtrPdu::ResetQuery)
            );
            assert!(updates.try_recv().is_err());
        }
        write_pdus_version(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 9 },
                RtrPdu::EndOfData {
                    session_id: 9,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 3600,
                },
                RtrPdu::SerialNotify {
                    session_id: 9,
                    serial: 2,
                },
            ],
            RTR_VERSION,
        )
        .await;
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::FullTable { .. })
        ));
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 9,
                serial: 1,
            }
        );
        task.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_fix_serial_epoch_expires_during_connected_admission() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(1);
    let permit = tx.0.clone().reserve_owned().await.unwrap();
    let (ready, connected) = tokio::sync::oneshot::channel();
    let ready = std::sync::Mutex::new(Some(ready));
    let mut client = zero_retry_client(server, tx).with_dialer(move |addr| {
        let ready = ready.lock().unwrap().take().unwrap();
        async move {
            let stream = TcpStream::connect(addr).await?;
            ready.send(()).unwrap();
            Ok(stream)
        }
    });
    client.select_v1_until_reprobe();
    client.commit_end_of_data((60, 5, 600), 0, 7, 100);
    let task = tokio::spawn(async move { client.connect_and_run().await });
    let (mut stream, _) = listener.accept().await.unwrap();
    connected.await.unwrap();
    advance(Duration::from_secs(600)).await;
    drop(permit);
    assert!(matches!(
        updates.rx.recv().await,
        Some(EnhancedVrpUpdate::Connected { .. })
    ));
    assert_eq!(
        read_pdu_with_version(&mut stream).await,
        (RTR_VERSION, RtrPdu::ResetQuery)
    );
    assert_eq!(updates.recv().await, Some(VrpUpdate::ServerDown { server }));
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn retained_data_expiry_shortens_the_retry_sleep() {
    let (tx, _updates) = updates(8);
    let mut client = zero_retry_client("127.0.0.1:323".parse().unwrap(), tx);
    client.commit_end_of_data((60, 100, 600), 0, 7, 100);
    advance(Duration::from_secs(595)).await;
    let start = tokio::time::Instant::now();
    client.handle_disconnected_session(false).await;
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn rfc_fix_retry_waking_at_expiry_cannot_resume_serial() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(8);
    let mut client = zero_retry_client(server, tx);
    client.commit_end_of_data((60, 5, 600), 0, 7, 100);
    let (connected, accepted) = tokio::join!(TcpStream::connect(server), listener.accept());
    let mut stream = connected.unwrap();
    let (mut cache, _) = accepted.unwrap();
    advance(Duration::from_secs(595)).await;
    client.handle_disconnected_session(false).await;
    client.prepare_fresh_connection_attempt();
    let task = tokio::spawn(async move { client.run_session(&mut stream).await });
    assert_eq!(read_pdu(&mut cache).await, RtrPdu::ResetQuery);
    assert_eq!(updates.recv().await, Some(VrpUpdate::ServerDown { server }));
    task.abort();
}

#[tokio::test]
async fn rfc_fix_keepalive_on_plain_and_custom_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    for custom in [false, true] {
        let (tx, _updates) = updates(1);
        let mut client = zero_retry_client(server, tx);
        if custom {
            client = client.with_dialer(|addr| async move {
                let stream = TcpStream::connect(addr).await?;
                socket2::SockRef::from(&stream).set_keepalive(false)?;
                Ok(stream)
            });
        }
        let stream = client.dial().await.unwrap();
        let _peer = listener.accept().await.unwrap();
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
    }
}

/// A cache that conflicts on every connection costs one attempt per retry
/// interval, never a tight reconnect loop.
#[tokio::test(start_paused = true)]
async fn rfc_fix_repeated_conflicts_are_paced_by_the_retry_interval() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(64);
    let task = tokio::spawn(RtrClient::new(test_config(server, 60, 5, 3600), tx).run());
    let start = TokioInstant::now();
    let mut flushes = 0;
    for _ in 0..5 {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (version, query) = read_pdu_with_version(&mut stream).await;
        assert_eq!(query, RtrPdu::ResetQuery);
        write_pdus_version(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 3600,
                },
                RtrPdu::CacheResponse { session_id: 8 },
            ],
            version,
        )
        .await;
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::FullTable { .. })
        ));
        assert_eq!(updates.recv().await, Some(VrpUpdate::ServerDown { server }));
        flushes += 1;
    }
    assert_eq!(flushes, 5);
    assert!(
        start.elapsed() >= Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
    task.abort();
}

/// A Cache Reset voids the session ID for what follows in the same read, so
/// a new one behind it is no conflict and must not flush the held data.
#[tokio::test(start_paused = true)]
async fn rfc_fix_cache_reset_ends_the_old_identity_within_one_read() {
    for next in [
        RtrPdu::CacheResponse { session_id: 8 },
        RtrPdu::EndOfData {
            session_id: 8,
            serial: 1,
            refresh: 60,
            retry: 5,
            expire: 3600,
        },
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let task = tokio::spawn(zero_retry_client(server, tx).run());
        let mut stream = establish_v1_epoch(&listener, &mut updates, 3600).await;
        write_pdus_version(&mut stream, &[RtrPdu::CacheReset, next], RTR_VERSION).await;
        assert_eq!(
            read_pdu_with_version(&mut stream).await,
            (RTR_VERSION, RtrPdu::ResetQuery)
        );
        assert!(updates.try_recv().is_err(), "the held data must stay");
        task.abort();
    }
}
