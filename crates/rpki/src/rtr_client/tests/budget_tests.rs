use super::*;
use crate::rtr_codec::{RTR_VERSION, RTR_VERSION_2};
use crate::vrp_manager::VrpManager;

#[tokio::test]
async fn three_cache_churn_then_reset_fits_record_budget() {
    for version in [RTR_VERSION, RTR_VERSION_2] {
        timeout(Duration::from_secs(10), scenario(version))
            .await
            .unwrap();
    }
}

async fn scenario(version: u8) {
    let mut listeners = Vec::new();
    for _ in 0..3 {
        listeners.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let servers = listeners.iter().map(|l| l.local_addr().unwrap());
    let (attachment, updates, _queries) = CacheInventoryAttachment::new(servers);
    let (rib_tx, mut snapshots) = mpsc::channel(1);
    let (tx, mut applied) = mpsc::unbounded_channel();
    let accepted = tx.clone();
    let manager =
        VrpManager::new(attachment, rib_tx).with_end_of_data_observer(move |server, at| {
            if at.is_some() {
                accepted.send(Ok(server)).unwrap();
            }
        });
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    let budget = RecordBudget::new(19);
    let mut streams = Vec::new();
    for listener in listeners {
        let refusal = tx.clone();
        let config = RtrClientConfig::new(listener.local_addr().unwrap());
        let mut client = RtrClient::new(config, updates.clone())
            .with_record_limits(8, Arc::clone(&budget))
            .with_record_limit_observer(move |kind| refusal.send(Err(kind)).unwrap());
        if version == RTR_VERSION {
            client.select_v1_until_reprobe();
        }
        tasks.spawn(client.run());
        streams.push(listener.accept().await.unwrap().0);
    }

    // Three records per cache. After three swaps the old accounting held
    // 18/19, too little room for even one three-record Reset Query reply.
    for round in 1_u8..=40 {
        let reset = matches!(round, 1 | 5 | 40);
        let serial = u32::from(round);
        for stream in &mut streams {
            if round > 1 {
                let notify = RtrPdu::SerialNotify {
                    session_id: 7,
                    serial,
                };
                write_pdu_version(stream, notify, version).await;
                assert_eq!(
                    read_pdu(stream).await,
                    RtrPdu::SerialQuery {
                        session_id: 7,
                        serial: serial - 1
                    }
                );
                if reset {
                    write_pdu_version(stream, RtrPdu::CacheReset, version).await;
                }
            }
            if reset {
                assert_eq!(
                    read_pdu_with_version(stream).await,
                    (version, RtrPdu::ResetQuery)
                );
            }
            let mut response = vec![
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, round),
            ];
            if !reset {
                response.push(host_prefix(0, round - 1));
            }
            if version == RTR_VERSION_2 && (reset || round > 5) {
                response.push(RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: 65000,
                    provider_asns: vec![64500, 64600 + serial],
                });
            } else if reset {
                response.extend([host_prefix(1, 100), host_prefix(1, 101)]);
            }
            response.push(RtrPdu::EndOfData {
                session_id: 7,
                serial,
                refresh: 600,
                retry: 5,
                expire: 3600,
            });
            write_pdus_version(stream, &response, version).await;
            assert_eq!(
                applied.recv().await.unwrap(),
                Ok(stream.local_addr().unwrap())
            );
            let _ = snapshots.try_recv();
        }
        if round >= 5 {
            assert_eq!(budget.used(), 9, "v{version} round {round}");
        }
    }
    tasks.shutdown().await;
    assert_eq!(budget.used(), 0);
}
