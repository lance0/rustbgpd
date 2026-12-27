//! RFC 8210 v1 wire behavior after the client has selected the fallback version.

use super::*;
use crate::rtr_codec::RTR_VERSION;

async fn v1_cache() -> (TcpListener, TcpStream, Updates, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tx, rx) = updates(16);
    let mut client = zero_retry_client(listener.local_addr().unwrap(), tx);
    client.select_v1_until_reprobe();
    let task = tokio::spawn(client.run());
    let (mut stream, _) = listener.accept().await.unwrap();
    assert_eq!(
        read_pdu_with_version(&mut stream).await,
        (RTR_VERSION, RtrPdu::ResetQuery)
    );
    (listener, stream, rx, task)
}

fn report(version: u8) -> Vec<u8> {
    let mut frame = Vec::new();
    RtrPdu::ErrorReport {
        code: 2,
        pdu: vec![],
        text: "pas de données".into(),
    }
    .encode_with_version(&mut frame, version)
    .unwrap();
    frame
}

#[test]
fn rfc_rule_rtr_error_text_must_be_utf8() {
    let mut frame = report(RTR_VERSION);
    let (RtrPdu::ErrorReport { text, .. }, consumed) = RtrPdu::decode(&frame).unwrap() else {
        panic!("expected error report");
    };
    assert_eq!(consumed, frame.len());
    assert_eq!(text, "pas de données");
    *frame.last_mut().unwrap() = 0xff;
    assert_eq!(RtrPdu::decode(&frame), Err(RtrDecodeError::Utf8Error));
}

async fn expect_drop(frame: &[u8], reply: Option<u16>) {
    let (listener, mut stream, mut rx, task) = v1_cache().await;
    stream.write_all(frame).await.unwrap();
    timeout(Duration::from_secs(2), async {
        if let Some(expected) = reply {
            let (version, RtrPdu::ErrorReport { code, .. }) =
                read_pdu_with_version(&mut stream).await
            else {
                panic!("expected Error Report {expected}");
            };
            assert_eq!((version, code), (RTR_VERSION, expected));
        }
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0, "expected EOF");
        let (mut retry, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut retry).await,
            (RTR_VERSION, RtrPdu::ResetQuery)
        );
        assert!(
            rx.try_recv().is_err(),
            "no data from the rejected transaction"
        );
    })
    .await
    .expect("cache session did not close and reconnect");
    task.abort();
}

#[tokio::test]
async fn rfc_rule_rtr_end_of_data_matches_cache_response_version() {
    let mut frame = Vec::new();
    RtrPdu::CacheResponse { session_id: 7 }
        .encode(&mut frame)
        .unwrap();
    host_prefix(1, 100).encode(&mut frame).unwrap();
    end_of_data(1).encode_with_version(&mut frame, 2).unwrap();
    expect_drop(&frame, Some(8)).await;
}

#[tokio::test]
async fn rfc_rule_rtr_malformed_report_gets_silent_close() {
    let mut frame = report(RTR_VERSION);
    *frame.last_mut().unwrap() = 0xff;
    expect_drop(&frame, None).await;
}

#[tokio::test]
async fn rfc_rule_rtr_v1_startup_version_responses() {
    for (version, code) in [(0, None), (3, Some(4))] {
        let mut frame = Vec::new();
        RtrPdu::CacheResponse { session_id: 7 }
            .encode_with_version(&mut frame, version)
            .unwrap();
        expect_drop(&frame, code).await;
    }
    expect_drop(&report(3), None).await;
}

fn end_of_data(serial: u32) -> RtrPdu {
    RtrPdu::EndOfData {
        session_id: 7,
        serial,
        refresh: 120,
        retry: 60,
        expire: 7200,
    }
}

fn v6_entry(last: u16) -> VrpEntry {
    VrpEntry {
        prefix: std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last).into(),
        prefix_len: 128,
        max_len: 128,
        origin_asn: 65_002,
    }
}

#[tokio::test]
async fn rfc_rule_rtr_reserved_octets_and_prefix_flags() {
    let (listener, mut stream, mut rx, task) = v1_cache().await;
    let server = listener.local_addr().unwrap();
    timeout(Duration::from_secs(2), async {
        let mut frame = Vec::new();
        RtrPdu::CacheResponse { session_id: 7 }
            .encode(&mut frame)
            .unwrap();
        for prefix in [host_prefix(1, 100), v6_prefix(1, 1)] {
            let start = frame.len();
            prefix.encode(&mut frame).unwrap();
            frame[start + 2..start + 4].copy_from_slice(&[0xab, 0xcd]);
            frame[start + 11] = 0xee;
        }
        let start = frame.len();
        RtrPdu::RouterKey {
            flags: 1,
            ski: [0xab; 20],
            asn: 65_003,
            spki: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        }
        .encode(&mut frame)
        .unwrap();
        frame[start + 3] = 0xff;
        end_of_data(1).encode(&mut frame).unwrap();
        stream.write_all(&frame).await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            VrpUpdate::FullTable {
                server,
                entries: vec![host_entry(100), v6_entry(1)],
                aspa_records: vec![],
            }
        );
        write_pdu_version(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 2,
            },
            RTR_VERSION,
        )
        .await;
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 1
            }
        );
        write_pdus_version(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(0x80, 100),
                v6_prefix(0x80, 1),
                host_prefix(0x81, 101),
                v6_prefix(0x81, 2),
                end_of_data(2),
            ],
            RTR_VERSION,
        )
        .await;
        assert_eq!(
            rx.recv().await.unwrap(),
            VrpUpdate::IncrementalUpdate {
                server,
                announced: vec![host_entry(101), v6_entry(2)],
                withdrawn: vec![host_entry(100), v6_entry(1)],
                aspa_announced: vec![],
                aspa_withdrawn: vec![],
            }
        );
        stream
            .write_all(&[1, 8, 0xab, 0xcd, 0, 0, 0, 8])
            .await
            .unwrap();
        let mut reset = [0; 8];
        stream.read_exact(&mut reset).await.unwrap();
        assert_eq!(reset, [1, 2, 0, 0, 0, 0, 0, 8]);
    })
    .await
    .unwrap();
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_rtr_refresh_waits_for_advertised_interval() {
    let (_listener, mut stream, mut rx, task) = v1_cache().await;
    write_pdus_version(
        &mut stream,
        &[RtrPdu::CacheResponse { session_id: 7 }, end_of_data(1)],
        RTR_VERSION,
    )
    .await;
    assert!(matches!(rx.recv().await, Some(VrpUpdate::FullTable { .. })));
    assert!(
        timeout(Duration::from_secs(119), stream.read(&mut [0]))
            .await
            .is_err()
    );
    advance(Duration::from_secs(1)).await;
    let query = timeout(Duration::from_secs(1), read_pdu(&mut stream))
        .await
        .unwrap();
    assert_eq!(
        query,
        RtrPdu::SerialQuery {
            session_id: 7,
            serial: 1
        }
    );
    task.abort();
}

#[tokio::test]
async fn rfc_rule_rtr_no_data_does_not_block_other_cache() {
    use crate::VrpManager;
    use rustbgpd_wire::{Ipv4Prefix, Prefix, RpkiValidation};

    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    let (attachment, tx, _queries) = CacheInventoryAttachment::new([a, b]);
    let (rib, mut rx) = mpsc::channel(8);
    let manager = tokio::spawn(VrpManager::new(attachment, rib).run());
    let clients = [a, b].map(|addr| {
        let mut client = zero_retry_client(addr, tx.clone());
        client.select_v1_until_reprobe();
        tokio::spawn(client.run())
    });
    timeout(Duration::from_secs(2), async {
        let (mut unavailable, _) = first.accept().await.unwrap();
        let (mut available, _) = second.accept().await.unwrap();
        assert_eq!(read_pdu(&mut unavailable).await, RtrPdu::ResetQuery);
        assert_eq!(read_pdu(&mut available).await, RtrPdu::ResetQuery);
        unavailable.write_all(&report(RTR_VERSION)).await.unwrap();
        assert_eq!(unavailable.read(&mut [0]).await.unwrap(), 0);
        // Leave the first cache unanswered while the second feeds the combined table.
        write_pdus_version(
            &mut available,
            &host_prefixes_and_end_of_data(1, &[1]),
            RTR_VERSION,
        )
        .await;
        let table = rx.recv().await.unwrap().vrps.unwrap().table;
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32));
        assert_eq!(table.validate(&prefix, 65001), RpkiValidation::Valid);
        let (mut retry, _) = first.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut retry).await,
            (RTR_VERSION, RtrPdu::ResetQuery)
        );
    })
    .await
    .unwrap();
    for client in clients {
        client.abort();
    }
    manager.abort();
}
