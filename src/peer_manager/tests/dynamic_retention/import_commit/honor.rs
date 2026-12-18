//! A partial honor fan-out advances the knob. Snapshot adoption must not
//! consume its retry, even when the next speaker uses the same RIB identity.
use super::*;
use crate::config::AcceptedConfigSnapshot;
use crate::peer_manager::tests::collision::{read_bgp_message, send_bgp_message};
use crate::reload::{self, HonorRedrive, SighupCompletion, SighupReloadOutcome, SighupReloadPlan};
use bytes::BytesMut;

#[tokio::test]
async fn sequential_honor_reload_ends_the_down_members_retention() {
    for graceful in [true, false] {
        Box::pin(honor_reload(graceful, false, false)).await;
    }
}

#[tokio::test]
async fn lost_withdrawal_names_the_peer_and_retries_on_unchanged_sighup() {
    for graceful in [true, false] {
        for reconnect in [false, true] {
            Box::pin(honor_reload(graceful, true, reconnect)).await;
        }
    }
}

async fn reconnect(tx: &mpsc::Sender<PeerManagerCommand>) -> TcpStream {
    let (stream, mut client) = localhost_inbound_stream().await;
    tx.send(PeerManagerCommand::AcceptInbound {
        stream,
        peer_addr: sock(MEMBER),
        tcp_ao_info: None,
        tcp_ao_generation: None,
    })
    .await
    .unwrap();
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut client, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut client, &Message::Open(restarting_open(MEMBER_ASN))).await;
    assert!(matches!(
        read_bgp_message(&mut client, &mut buf).await,
        Message::Keepalive
    ));
    send_bgp_message(&mut client, &Message::Keepalive).await;
    announce_burst(&mut client, 2, 1).await;
    client
}

async fn honor_reload(graceful: bool, lose_reply: bool, redial: bool) {
    let (mut mgr, peer, rib) = fixture().await;
    let through = mgr.retained_dynamic[&key(MEMBER)].last_session.unwrap();
    let real = mgr.rib_tx.clone();
    let (relay, mut ends) = relay_ends(&mut mgr, lose_reply);
    let mut runtime = mgr.current_config.clone();
    let mut desired = runtime.clone();
    let bucket = if graceful {
        desired.global.honor_graceful_shutdown = !runtime.global.honor_graceful_shutdown;
        "honor_graceful_shutdown.apply"
    } else {
        desired.global.honor_blackhole = !runtime.global.honor_blackhole;
        "honor_blackhole.apply"
    };
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let mut redrive = HonorRedrive::default();
    let mut client = None;
    for round in 0..=usize::from(lose_reply) {
        let trace = Arc::new(std::sync::Mutex::new(reload::SighupReloadTrace::default()));
        let outcome = reload::reload_config_with_tcp_ao_recorded(
            SighupReloadPlan {
                baseline_runtime: runtime.clone(),
                desired: AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
                honor_redrive: redrive,
                running_cluster_id: None,
            },
            runtime.global.telemetry.grpc_tcp.as_ref(),
            runtime.global.telemetry.grpc_uds.as_ref(),
            &tx,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        )
        .await;
        let SighupReloadOutcome::Acknowledged(result) = outcome else {
            panic!("honor change not acknowledged: {outcome:?}")
        };
        assert_eq!(ends.try_recv(), Ok((peer, through)));
        runtime = result.runtime;
        let (ack, adopted) = oneshot::channel();
        internal
            .send(InternalCommand::ReplaceConfigSnapshot {
                config: Box::new(runtime.clone()),
                deletions: result.deletions,
                ack: Some(ack),
            })
            .await
            .unwrap();
        adopted.await.unwrap().unwrap();
        assert!(ends.is_empty(), "snapshot retried the honor claim");
        redrive = redrive.after(&result.completion, &trace.lock().unwrap());
        if lose_reply && round == 0 {
            let SighupCompletion::KnownPartial { failures } = result.completion else {
                panic!("unconfirmed withdrawal was reported complete");
            };
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].bucket, bucket);
            assert_eq!(failures[0].target, key(MEMBER).to_string());
            assert!(
                failures[0]
                    .error
                    .to_string()
                    .contains("dropped retained-route end reply")
            );
            assert_eq!(retention(&real, peer).await.stale_routes, 1);
            if redial {
                client = Some(reconnect(&tx).await);
                until_retention(&real, peer, |n, r| n == 2 && r.stale_routes == 1).await;
            }
        } else {
            assert!(matches!(result.completion, SighupCompletion::Complete));
            assert_eq!(redrive, HonorRedrive::default());
        }
    }
    assert_eq!(retention(&real, peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&real).await, usize::from(client.is_some()));
    actor.abort();
    relay.abort();
    rib.abort();
}
