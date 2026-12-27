use super::*;
use crate::rtr_codec::{RTR_VERSION, RTR_VERSION_2};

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

/// Encode `body` between a Cache Response and an End of Data at v2.
fn response(body: &[RtrPdu], serial: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    let end = RtrPdu::EndOfData {
        session_id: 7,
        serial,
        refresh: 60,
        retry: 5,
        expire: 3600,
    };
    for pdu in [&[RtrPdu::CacheResponse { session_id: 7 }], body, &[end]].concat() {
        pdu.encode_with_version(&mut buf, RTR_VERSION_2).unwrap();
    }
    buf
}

/// The client reports a PDU of `bad` with `code`, if any, and closes.
async fn expect_refusal(stream: &mut TcpStream, bad: &[u8], code: Option<u16>) {
    if let Some(code) = code {
        let RtrPdu::ErrorReport { code: got, pdu, .. } = read_pdu(stream).await else {
            panic!("no Error Report");
        };
        assert_eq!(got, code);
        assert!(bad.windows(pdu.len()).any(|part| part == pdu));
    }
    let end = stream.read(&mut [0]).await;
    assert!(!matches!(end, Ok(1..)), "{end:?}");
}

/// A cache answers the same Serial Query with the same bad update, so the
/// client asks for a full copy after it refused one (8210bis §8.1: a router
/// that "fears that it has otherwise lost its way" sends a Reset Query). The
/// held data stays in use, a bad full copy costs one attempt per retry
/// interval, and a lost connection in between is no reason to leave v2.
#[tokio::test(start_paused = true)]
async fn refused_incremental_update_is_followed_by_a_full_copy() {
    // §5.12: a withdrawal has no provider list.
    let withdrawal = RtrPdu::Aspa {
        flags: 0,
        customer_asn: 65001,
        provider_asns: vec![65002],
    };
    let malformed = response(std::slice::from_ref(&withdrawal), 101);
    let mut wrong_version = response(&[], 101);
    wrong_version[8] = RTR_VERSION;
    let mut unknown_type = response(&[RtrPdu::CacheReset], 101);
    unknown_type[9] = 99;
    let mut bad_length = malformed.clone();
    bad_length[15] = 14;
    let two_responses = response(&[RtrPdu::CacheResponse { session_id: 7 }], 101);
    let no_response = response(&[host_prefix(1, 2)], 101).split_off(8);
    let too_many = response(&[1, 2, 3].map(|last| host_prefix(1, last)), 101);
    // The code for the update, then for the same PDUs as a full copy, where
    // a withdrawal is wrong before its provider list is (§5.5).
    for (bad, codes) in [
        (malformed, [Some(9), Some(0)]),
        (wrong_version, [Some(8); 2]),
        (unknown_type, [Some(5); 2]),
        (bad_length, [Some(0); 2]),
        (two_responses, [None; 2]),
        (no_response, [None; 2]),
        (too_many, [None; 2]),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let mut client = RtrClient::new(test_config(server, 60, 5, 3600), tx);
        client.max_transaction_records = 2;
        let task = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let good = response(&[host_prefix(1, 1)], 100);
        stream.write_all(&good).await.unwrap();
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::FullTable { .. })
        ));
        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        stream.write_all(&bad).await.unwrap();
        expect_refusal(&mut stream, &bad, codes[0]).await;

        // The full copy is bad as well, then a connection is lost before
        // the cache answers.
        let mut refused_at = TokioInstant::now();
        for answer in [Some(&bad), None] {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(refused_at.elapsed() >= Duration::from_secs(5));
            refused_at = TokioInstant::now();
            assert_eq!(
                read_pdu_with_version(&mut stream).await,
                (RTR_VERSION_2, RtrPdu::ResetQuery)
            );
            if let Some(bad) = answer {
                stream.write_all(bad).await.unwrap();
                expect_refusal(&mut stream, bad, codes[1]).await;
            }
        }
        assert!(updates.try_recv().is_err(), "the held data must stay");

        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(refused_at.elapsed() >= Duration::from_secs(5));
        assert_eq!(
            read_pdu_with_version(&mut stream).await,
            (RTR_VERSION_2, RtrPdu::ResetQuery)
        );
        let good = response(&[host_prefix(1, 1), host_prefix(1, 2)], 101);
        stream.write_all(&good).await.unwrap();
        assert_eq!(
            updates.recv().await,
            Some(VrpUpdate::FullTable {
                server,
                entries: vec![host_entry(1), host_entry(2)],
                aspa_records: vec![],
            })
        );

        // Updates are incremental again, also after a reconnect.
        notify_and_expect_serial_query(&mut stream, 102, 101).await;
        let good = response(&[host_prefix(0, 2)], 102);
        stream.write_all(&good).await.unwrap();
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::IncrementalUpdate { .. })
        ));
        drop(stream);
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 102,
            }
        );
        task.abort();
    }
}

/// While every answer is bad, the held data still goes at its expire time.
#[tokio::test(start_paused = true)]
async fn refused_full_copies_do_not_extend_the_held_data() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(8);
    let task = tokio::spawn(RtrClient::new(test_config(server, 60, 5, 3600), tx).run());
    let (mut stream, _) = listener.accept().await.unwrap();
    establish_epoch_with_timers(&mut stream, &mut updates, 5, 60).await;
    let start = TokioInstant::now();
    notify_and_expect_serial_query(&mut stream, 101, 100).await;
    let duplicate = RtrPdu::CacheResponse { session_id: 7 };
    let bad = response(&[duplicate], 101);
    stream.write_all(&bad).await.unwrap();
    let mut attempts = 0;
    let removed = loop {
        tokio::select! {
            update = updates.recv() => break update,
            accepted = listener.accept() => {
                let mut stream = accepted.unwrap().0;
                if start.elapsed().as_secs() >= 60 {
                    continue; // The data is on its way out.
                }
                assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
                stream.write_all(&bad).await.unwrap();
                attempts += 1;
            }
        }
    };
    assert_eq!(removed, Some(VrpUpdate::ServerDown { server }));
    assert_eq!(start.elapsed().as_secs(), 60);
    assert_eq!(attempts, 11, "one attempt per retry interval");
    task.abort();
}

/// 8210bis-32 §5.5: a withdrawal in the answer to a Reset Query is corrupt
/// data (code 0), and nothing of that answer is used. RFC 8210 names no error
/// for it, so a version 1 session still skips the PDU.
#[tokio::test(start_paused = true)]
async fn withdrawal_in_a_full_table_is_refused_at_v2() {
    let router_key = RtrPdu::RouterKey {
        flags: 0,
        ski: [0xab; 20],
        asn: 65001,
        spki: vec![0x30, 0x03, 0x02, 0x01, 0x00],
    };
    let aspa = RtrPdu::Aspa {
        flags: 0,
        customer_asn: 65001,
        provider_asns: vec![],
    };
    // Only the lowest flag bit counts (§5.1).
    for withdrawal in [host_prefix(0xfe, 1), v6_prefix(0, 1), router_key, aspa] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut updates) = updates(8);
        let task = tokio::spawn(
            RtrClient::new(test_config(listener.local_addr().unwrap(), 60, 5, 3600), tx).run(),
        );
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let bad = response(&[host_prefix(1, 1), withdrawal.clone()], 100);
        stream.write_all(&bad).await.unwrap();
        let mut pdu = Vec::new();
        withdrawal
            .encode_with_version(&mut pdu, RTR_VERSION_2)
            .unwrap();
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::ErrorReport {
                code: 0,
                pdu,
                text: WITHDRAWAL_IN_FULL_TABLE.to_owned(),
            }
        );
        let refused_at = TokioInstant::now();
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(refused_at.elapsed() >= Duration::from_secs(5));
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        assert!(updates.try_recv().is_err());
        task.abort();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(8);
    let mut client = zero_retry_client(server, tx);
    client.negotiated_version = RTR_VERSION;
    let task = tokio::spawn(client.run());
    let (mut stream, _) = listener.accept().await.unwrap();
    assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
    write_pdus_version(
        &mut stream,
        &[
            RtrPdu::CacheResponse { session_id: 7 },
            host_prefix(1, 1),
            host_prefix(0, 2),
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 5,
                expire: 3600,
            },
        ],
        RTR_VERSION,
    )
    .await;
    let update = timeout(Duration::from_secs(5), updates.recv()).await;
    assert_eq!(
        update.expect("version 1 skips a withdrawal"),
        Some(VrpUpdate::FullTable {
            server,
            entries: vec![host_entry(1)],
            aspa_records: vec![],
        })
    );
    task.abort();
}

/// While v2 data is held, only an Unsupported Version report lowers the
/// version. That stays so when a full table is due: a cache that restarts and
/// then closes one more connection must not cost its ASPA records.
#[tokio::test(start_paused = true)]
async fn closed_connection_keeps_v2_while_a_full_table_is_due() {
    let encode = |pdu: RtrPdu| {
        let mut buf = Vec::new();
        pdu.encode_with_version(&mut buf, RTR_VERSION_2).unwrap();
        buf
    };
    let changed_session = encode(RtrPdu::CacheResponse { session_id: 8 });
    let no_data = encode(RtrPdu::ErrorReport {
        code: 2,
        pdu: vec![],
        text: String::new(),
    });
    let older_serial = response(&[], 99);
    for answer in [
        encode(RtrPdu::CacheReset),
        changed_session,
        no_data,
        older_serial,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let task = tokio::spawn(RtrClient::new(test_config(server, 60, 5, 3600), tx).run());
        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut updates, 5, 3600).await;
        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        stream.write_all(&answer).await.unwrap();
        drop(stream);
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(
                read_pdu_with_version(&mut stream).await,
                (RTR_VERSION_2, RtrPdu::ResetQuery)
            );
        }
        assert!(updates.try_recv().is_err(), "the held data must stay");
        task.abort();
    }
}

/// A connection that is lost in the middle of an update says nothing about
/// the update, so the next connection asks for it again.
#[tokio::test(start_paused = true)]
async fn connection_lost_during_an_update_resumes_with_a_serial_query() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(8);
    let task = tokio::spawn(RtrClient::new(test_config(server, 60, 5, 3600), tx).run());
    let (mut stream, _) = listener.accept().await.unwrap();
    establish_epoch_with_timers(&mut stream, &mut updates, 5, 3600).await;
    notify_and_expect_serial_query(&mut stream, 101, 100).await;
    let part = [RtrPdu::CacheResponse { session_id: 7 }, host_prefix(1, 1)];
    write_pdus(&mut stream, &part).await;
    drop(stream);
    let (mut stream, _) = listener.accept().await.unwrap();
    assert_eq!(
        read_pdu_with_version(&mut stream).await,
        (
            RTR_VERSION_2,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        )
    );
    assert!(updates.try_recv().is_err(), "nothing of the part is used");
    task.abort();
}

/// The warning about a refused update is for updates only. After a Cache
/// Reset or an older serial, the refused answer is the full table that the
/// client asked for on the same connection.
#[tokio::test(start_paused = true)]
async fn refused_full_table_is_not_logged_as_a_refused_update() {
    let bad = response(&[RtrPdu::CacheResponse { session_id: 7 }], 101);
    let mut reset = Vec::new();
    RtrPdu::CacheReset
        .encode_with_version(&mut reset, RTR_VERSION_2)
        .unwrap();
    for (first, warnings) in [(None, 1), (Some(reset), 0), (Some(response(&[], 99)), 0)] {
        let captured = Arc::default();
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let task = tokio::spawn(RtrClient::new(test_config(server, 60, 5, 3600), tx).run());
        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut updates, 5, 3600).await;
        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        if let Some(first) = first {
            stream.write_all(&first).await.unwrap();
            assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        }
        stream.write_all(&bad).await.unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let logged = log_fields(&captured.lock().unwrap(), "message")
            .iter()
            .filter(|message| message.contains("incremental update refused"))
            .count();
        assert_eq!(logged, warnings);
        task.abort();
    }
}

/// A Cache Response of another version is no answer that §7 allows, and no
/// refusal of the held version either. When it answers the first query of a
/// new connection, the cache would repeat it for the same Serial Query, so
/// the client asks for a full table at the held version.
#[tokio::test(start_paused = true)]
async fn wrong_version_answer_after_a_reconnect_is_followed_by_a_full_table() {
    for (held, other) in [(RTR_VERSION_2, RTR_VERSION), (RTR_VERSION, RTR_VERSION_2)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let mut client = RtrClient::new(test_config(server, 60, 5, 3600), tx);
        client.negotiated_version = held;
        let task = tokio::spawn(client.run());
        let table = [
            RtrPdu::CacheResponse { session_id: 7 },
            host_prefix(1, 1),
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 5,
                expire: 3600,
            },
        ];
        let serial_query = RtrPdu::SerialQuery {
            session_id: 7,
            serial: 100,
        };
        // The first load, the wrong answer and the full table that recovers.
        for (query, version) in [
            (RtrPdu::ResetQuery, held),
            (serial_query.clone(), other),
            (RtrPdu::ResetQuery, held),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(read_pdu_with_version(&mut stream).await, (held, query));
            assert!(updates.try_recv().is_err(), "the held data must stay");
            write_pdus_version(&mut stream, &table, version).await;
            if version == held {
                assert!(matches!(
                    updates.recv().await,
                    Some(VrpUpdate::FullTable { .. })
                ));
            }
        }
        // The full table makes updates incremental again.
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream).await,
            (held, serial_query)
        );
        task.abort();
    }
}
