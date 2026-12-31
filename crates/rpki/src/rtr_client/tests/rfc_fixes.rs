use super::*;
use crate::rtr_codec::{RTR_VERSION, RTR_VERSION_2};

/// 8210bis §7: once a version is negotiated, a PDU with any other version
/// draws code 8, on either protocol version. Only an Error Report gets no
/// reply.
#[tokio::test]
async fn rfc_rule_other_version_after_negotiation_is_unexpected() {
    for (negotiated, got) in [
        (RTR_VERSION_2, 3),
        (RTR_VERSION_2, 255),
        (RTR_VERSION_2, 0),
        (RTR_VERSION, 2),
        (RTR_VERSION, 3),
    ] {
        for pdu_type in [
            crate::rtr_codec::PDU_SERIAL_NOTIFY,
            crate::rtr_codec::PDU_ERROR_REPORT,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (tx, mut rx) = updates(8);
            let task = tokio::spawn(zero_retry_client(listener.local_addr().unwrap(), tx).run());
            let mut stream = if negotiated == RTR_VERSION {
                establish_v1_epoch(&listener, &mut rx, 3600).await
            } else {
                let (mut stream, _) = listener.accept().await.unwrap();
                establish_epoch_with_timers(&mut stream, &mut rx, 5, 3600).await;
                stream
            };

            let mut frame = vec![got, pdu_type, 0, 7, 0, 0, 0, 12, 0, 0, 0, 101];
            if pdu_type == crate::rtr_codec::PDU_ERROR_REPORT {
                frame = vec![got, pdu_type, 0, 8, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0];
            }
            stream.write_all(&frame).await.unwrap();
            let mut reply = Vec::new();
            timeout(Duration::from_secs(10), stream.read_to_end(&mut reply))
                .await
                .unwrap()
                .unwrap();
            let mut expected = Vec::new();
            if pdu_type == crate::rtr_codec::PDU_SERIAL_NOTIFY {
                RtrPdu::ErrorReport {
                    code: 8,
                    pdu: frame,
                    text: "unexpected protocol version".to_owned(),
                }
                .encode_with_version(&mut expected, negotiated)
                .unwrap();
            }
            assert_eq!(reply, expected, "v{negotiated} session, v{got} PDU");
            assert!(rx.try_recv().is_err(), "the held data must stay");
            task.abort();
        }
    }
}

/// Deliberate difference from RFC 8210 and 8210bis §5.1, which require code
/// 0 and a flush: a Serial Notify with a new session ID on an idle session
/// brings a Reset Query on the same connection. The held data stays until
/// the full table of the new session replaces it.
#[tokio::test]
async fn changed_session_notify_resynchronizes_without_a_flush() {
    for version in [RTR_VERSION, RTR_VERSION_2] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, mut rx) = updates(8);
        let task = tokio::spawn(zero_retry_client(listener.local_addr().unwrap(), tx).run());
        let mut stream = if version == RTR_VERSION {
            establish_v1_epoch(&listener, &mut rx, 3600).await
        } else {
            let (mut stream, _) = listener.accept().await.unwrap();
            establish_epoch_with_timers(&mut stream, &mut rx, 5, 3600).await;
            stream
        };

        let notify = RtrPdu::SerialNotify {
            session_id: 8,
            serial: 1,
        };
        write_pdu_version(&mut stream, notify, version).await;
        let reply = timeout(Duration::from_secs(10), read_pdu_with_version(&mut stream)).await;
        assert_eq!(reply.unwrap(), (version, RtrPdu::ResetQuery));
        assert!(rx.try_recv().is_err(), "the held data must stay");

        write_pdus_version(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 8 },
                RtrPdu::EndOfData {
                    session_id: 8,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 3600,
                },
            ],
            version,
        )
        .await;
        assert!(matches!(
            timeout(Duration::from_secs(10), rx.recv()).await.unwrap(),
            Some(VrpUpdate::FullTable { .. })
        ));
        task.abort();
    }
}

/// Deliberate difference from 8210bis §9.2 (SHOULD retry at the default
/// interval): after a Cache Shutdown the data is flushed at once, and the
/// retry interval that the cache last supplied stays in use.
#[tokio::test(start_paused = true)]
async fn cache_shutdown_flushes_and_keeps_the_supplied_retry_interval() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut rx) = updates(8);
    let client = RtrClient::new(test_config(server, 60, 600, 3600), tx);
    let task = tokio::spawn(client.run());
    let (mut stream, _) = listener.accept().await.unwrap();
    establish_epoch_with_timers(&mut stream, &mut rx, 5, 3600).await;
    write_pdu(
        &mut stream,
        RtrPdu::ErrorReport {
            code: 13,
            pdu: vec![],
            text: String::new(),
        },
    )
    .await;
    assert_eq!(rx.recv().await, Some(VrpUpdate::ServerDown { server }));
    let flushed = TokioInstant::now();
    let (mut retry, _) = listener.accept().await.unwrap();
    assert_eq!(read_pdu(&mut retry).await, RtrPdu::ResetQuery);
    task.abort();
    let waited = flushed.elapsed();
    assert!(
        (Duration::from_secs(5)..Duration::from_secs(10)).contains(&waited),
        "retried after {waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn changed_notify_identity_still_requires_reset_after_disconnect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tx, mut updates) = updates(8);
    let client = zero_retry_client(listener.local_addr().unwrap(), tx);
    let task = tokio::spawn(client.run());
    let mut stream = establish_v1_epoch(&listener, &mut updates, 3600).await;
    write_pdu_version(
        &mut stream,
        RtrPdu::SerialNotify {
            session_id: 8,
            serial: 1,
        },
        RTR_VERSION,
    )
    .await;
    assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
    drop(stream);
    let (mut retry, _) = listener.accept().await.unwrap();
    assert_eq!(
        read_pdu_with_version(&mut retry).await,
        (RTR_VERSION, RtrPdu::ResetQuery)
    );
    assert!(updates.try_recv().is_err());
    task.abort();
}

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

/// An Error Report answering a Serial Query means the incremental path
/// is dead: the next connection asks for a full table instead of
/// resuming the held serial, including for non-fatal codes 10 and 12.
#[tokio::test(start_paused = true)]
async fn error_report_answering_serial_query_forces_a_reset() {
    for code in [10, 12] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(8);
        let task = tokio::spawn(zero_retry_client(server, tx).run());
        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut updates, 0, 3600).await;
        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
        )
        .await;
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        write_pdu(
            &mut stream,
            RtrPdu::ErrorReport {
                code,
                pdu: vec![],
                text: format!("error code {code}"),
            },
        )
        .await;
        drop(stream);
        let (mut retry, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap_or_else(|_| panic!("code {code}: no reconnect"))
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut retry).await,
            (RTR_VERSION_2, RtrPdu::ResetQuery),
            "code {code}: the refused serial was resumed"
        );
        assert!(
            updates.try_recv().is_err(),
            "code {code}: held data was flushed"
        );
        task.abort();
    }
}

/// 8210bis §8.4: "No Data Available" answering a Reset Query keeps the
/// retry on Reset. A held v1 epoch whose v2 re-probe receives code 2
/// must not resume its old serial after falling back to v1.
#[tokio::test(start_paused = true)]
async fn no_data_answering_v2_reprobe_reset_retries_reset() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(8);
    let task = tokio::spawn(zero_retry_client(server, tx).run());
    let v1 = establish_v1_epoch(&listener, &mut updates, 7200).await;

    advance(V2_REPROBE_INTERVAL).await;
    let (mut probe, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("no v2 re-probe connection")
        .unwrap();
    assert_eq!(
        read_pdu_with_version(&mut probe).await,
        (RTR_VERSION_2, RtrPdu::ResetQuery)
    );
    write_pdu(
        &mut probe,
        RtrPdu::ErrorReport {
            code: 2,
            pdu: vec![],
            text: "no data".to_string(),
        },
    )
    .await;
    drop(probe);
    drop(v1);
    let (mut resumed, _) = timeout(Duration::from_secs(30), listener.accept())
        .await
        .expect("no v1 reconnect after No Data")
        .unwrap();
    assert_eq!(
        read_pdu_with_version(&mut resumed).await,
        (RTR_VERSION, RtrPdu::ResetQuery),
        "No Data must retry Reset"
    );
    assert!(updates.try_recv().is_err(), "held data was flushed");
    task.abort();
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
    client.commit_end_of_data((60, 5, 600), 7, 100);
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
    assert!(
        matches!(
            updates.rx.recv().await,
            Some(EnhancedVrpUpdate::Expired { server: expired }) if expired == server
        ),
        "admission expiry must remove the stale table without a flush disconnect"
    );
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn retry_at_expiry_reaches_the_recovered_cache() {
    retry_across_expiry(590, 1).await;
}

#[tokio::test(start_paused = true)]
async fn expiry_before_retry_does_not_move_the_next_attempt() {
    retry_across_expiry(595, 1).await;
}

#[tokio::test(start_paused = true)]
async fn failed_retries_keep_their_spacing_across_expiry() {
    retry_across_expiry(565, 4).await;
}

// Start with a held v1 epoch. Each dial must actually wait for the test
// to answer: an immediately ready connect could beat an elapsed timeout.
async fn retry_across_expiry(first_failure: u64, failures: u64) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (connected, accepted) = tokio::join!(TcpStream::connect(server), listener.accept());
    let (mut cache, _) = accepted.unwrap();
    let (tx, mut updates) = updates(8);
    let (dial, mut attempts) = mpsc::unbounded_channel();
    let mut client = RtrClient::new(test_config(server, 60, 10, 600), tx).with_dialer(move |_| {
        let (reply, result) = tokio::sync::oneshot::channel();
        dial.send((TokioInstant::now(), reply)).unwrap();
        async move { result.await.unwrap() }
    });
    client.select_v1_until_reprobe();
    let (_, expiry) = client.commit_end_of_data((60, 10, 600), 7, 100);
    advance(Duration::from_secs(first_failure)).await;
    let mut due = TokioInstant::now();
    let task = tokio::spawn(client.run());
    for _ in 0..failures {
        let (at, reply) = attempts.recv().await.unwrap();
        assert_eq!(at, due);
        assert!(updates.try_recv().is_err());
        reply
            .send(Err(std::io::ErrorKind::ConnectionRefused.into()))
            .unwrap();
        due += Duration::from_secs(10);
    }

    let removed = timeout(Duration::from_secs(11), updates.recv())
        .await
        .unwrap();
    assert_eq!(removed, Some(VrpUpdate::ServerDown { server }));
    assert_eq!(TokioInstant::now(), expiry);
    let (at, reply) = attempts.recv().await.unwrap();
    assert_eq!(at, due, "expiry must not start a new retry interval");
    reply.send(connected).expect("retry was already cancelled");
    assert_eq!(
        read_pdu_with_version(&mut cache).await,
        (RTR_VERSION_2, RtrPdu::ResetQuery)
    );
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

#[tokio::test(start_paused = true)]
async fn manager_resync_does_not_void_the_idle_cache_identity() {
    let server = "127.0.0.1:323".parse().unwrap();
    let (tx, updates) = updates(8);
    let mut client = zero_retry_client(server, tx);
    client.select_v1_until_reprobe();
    client.commit_end_of_data((60, 5, 600), 7, 100);
    updates.resync.send_modify(|requests| {
        requests.insert(server, 1);
    });
    assert!(client.take_resync_request());
    let mut buf = Vec::new();
    RtrPdu::CacheResponse { session_id: 8 }
        .encode_with_version(&mut buf, RTR_VERSION)
        .unwrap();
    let error = client.handle_idle_pdus(&mut buf).unwrap_err();
    assert!(matches!(
        error,
        RtrError::ProtocolViolation(CONFLICTING_RESPONSE)
    ));
    assert_eq!(error.disposition(), SessionEndDisposition::FlushAndDrop);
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

/// Only bit zero selects announcement or withdrawal (8210bis §5.1, §5.12).
#[tokio::test]
async fn aspa_ignores_reserved_flags_in_full_and_incremental_answers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let (tx, mut updates) = updates(8);
    let task = tokio::spawn(zero_retry_client(server, tx).run());
    let (mut stream, _) = listener.accept().await.unwrap();
    let aspa = |flags, provider_asns| RtrPdu::Aspa {
        flags,
        customer_asn: 65001,
        provider_asns,
    };
    timeout(Duration::from_secs(2), async {
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let full = response(&[aspa(0xff, vec![65002])], 100);
        stream.write_all(&full).await.unwrap();
        assert_eq!(
            updates.recv().await,
            Some(VrpUpdate::FullTable {
                server,
                entries: vec![],
                aspa_records: vec![AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![65002],
                }],
            })
        );
        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        let delta = response(&[aspa(0xfe, vec![])], 101);
        stream.write_all(&delta).await.unwrap();
        assert_eq!(
            updates.recv().await,
            Some(VrpUpdate::IncrementalUpdate {
                server,
                announced: vec![],
                withdrawn: vec![],
                aspa_announced: vec![],
                aspa_withdrawn: vec![AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![],
                }],
            })
        );
    })
    .await
    .expect("ASPA update did not reach the manager");
    task.abort();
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
