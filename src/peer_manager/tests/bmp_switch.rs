//! Monitoring can lag the committed document without holding the command lane.
use super::*;
use crate::config::{BmpCollector, BmpConfig, BmpIdentityConflict, BmpMonitorView};
use futures::FutureExt;
use tokio::sync::oneshot;

fn fixture() -> (PeerManager, mpsc::Receiver<RibUpdate>) {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = test_peer_manager().with_live_bmp(tx.clone());
    manager.rib_tx = tx;
    (manager, rx)
}

fn target(port: u16, view: BmpMonitorView) -> BmpConfig {
    BmpConfig {
        sys_name: String::new(),
        sys_descr: String::new(),
        collectors: vec![BmpCollector {
            address: format!("127.0.0.1:{port}"),
            reconnect_interval: 1,
            monitor: vec![view],
            version: 3,
            on_identity_conflict: BmpIdentityConflict::Refuse,
        }],
    }
}

fn accept(manager: &mut PeerManager, config: Option<BmpConfig>) {
    manager.current_config.bmp = config;
    manager.publish_bmp();
    assert!(manager.metrics.bmp_switch_pending());
}

async fn advance(manager: &mut PeerManager) {
    let step = tokio::time::timeout(
        Duration::from_secs(2),
        bmp::progress(&mut manager.bmp_runtime),
    )
    .await
    .expect("BMP switch did not advance");
    manager.advance_bmp(step);
}

pub(super) async fn settle(manager: &mut PeerManager) {
    while manager.metrics.bmp_switch_pending() {
        advance(manager).await;
    }
}

fn blocked(manager: &mut PeerManager) {
    assert!(
        bmp::progress(&mut manager.bmp_runtime)
            .now_or_never()
            .is_none()
    );
    assert!(manager.metrics.bmp_switch_pending());
}

async fn rib_answer(
    manager: &mut PeerManager,
    rx: &mut mpsc::Receiver<RibUpdate>,
    enabled: bool,
) -> oneshot::Sender<()> {
    let update = tokio::select! {
        update = rx.recv() => update.unwrap(),
        _ = bmp::progress(&mut manager.bmp_runtime) => panic!("RIB acknowledgement was skipped"),
        () = tokio::time::sleep(Duration::from_secs(2)) => panic!("no RIB update"),
    };
    let RibUpdate::SetBmpSources { loc_rib, reply, .. } = update else {
        panic!("expected source switch")
    };
    assert_eq!(loc_rib.is_some(), enabled);
    reply
}

#[tokio::test(start_paused = true)]
async fn late_rib_is_asked_again_only_after_a_lost_reply_and_undo_overrides_it() {
    let (mut manager, mut rx) = fixture();
    accept(&mut manager, Some(target(5000, BmpMonitorView::LocRib)));
    let lost = rib_answer(&mut manager, &mut rx, true).await;
    drop(lost);
    blocked(&mut manager);
    assert!(rx.try_recv().is_err(), "no pause before the next request");
    let late = rib_answer(&mut manager, &mut rx, true).await;
    tokio::time::advance(Duration::from_mins(2)).await;
    blocked(&mut manager);
    assert!(!late.is_closed());
    assert!(
        rx.try_recv().is_err(),
        "a late answer needs no second request"
    );
    accept(&mut manager, None);
    assert!(late.send(()).is_err());
    rib_answer(&mut manager, &mut rx, false)
        .await
        .send(())
        .unwrap();
    settle(&mut manager).await;
    assert!(manager.bmp_tx.is_none());
    manager.shutdown_bmp().await;
}

/// Under load every answer of the RIB can take longer than the warning limit.
#[tokio::test(start_paused = true)]
async fn a_rib_that_always_answers_late_still_finishes_the_switch() {
    let (mut manager, mut rx) = fixture();
    accept(&mut manager, Some(target(5000, BmpMonitorView::LocRib)));
    let rib = tokio::spawn(async move {
        let mut requests = 0;
        while let Some(update) = rx.recv().await {
            if let RibUpdate::SetBmpSources { reply, .. } = update {
                requests += 1;
                tokio::time::sleep(Duration::from_secs(7)).await;
                let _ = reply.send(());
            }
        }
        requests
    });
    while manager.metrics.bmp_switch_pending() {
        let step = tokio::time::timeout(
            Duration::from_mins(10),
            bmp::progress(&mut manager.bmp_runtime),
        )
        .await
        .expect("the switch never ends");
        manager.advance_bmp(step);
    }
    manager.shutdown_bmp().await;
    drop(manager);
    assert_eq!(rib.await.unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn late_session_can_end_or_ack_after_an_undo_without_blocking_new_settings() {
    for ends in [false, true] {
        let (mut manager, mut rx) = fixture();
        let (tx, mut commands) = mpsc::channel(4);
        let handle = PeerHandle::from_parts(tx, tokio::spawn(async { Ok(()) }));
        insert_test_managed_peer(&mut manager, "192.0.2.2".parse().unwrap(), handle, false);
        accept(&mut manager, Some(target(5000, BmpMonitorView::RibInPre)));
        advance(&mut manager).await;
        blocked(&mut manager);
        let PeerCommand::SetBmpViews {
            tx: Some(_), reply, ..
        } = commands.try_recv().unwrap()
        else {
            panic!("missing enable")
        };
        if ends {
            commands.close();
            settle(&mut manager).await;
        }
        accept(&mut manager, None);
        assert!(reply.send(Ok(())).is_err());
        if !ends {
            rib_answer(&mut manager, &mut rx, false)
                .await
                .send(())
                .unwrap();
            advance(&mut manager).await;
            blocked(&mut manager);
            let PeerCommand::SetBmpViews {
                tx: None, reply, ..
            } = commands.try_recv().unwrap()
            else {
                panic!("missing disable")
            };
            reply.send(Ok(())).unwrap();
        }
        settle(&mut manager).await;
        assert!(manager.bmp_tx.is_none());
        manager.shutdown_bmp().await;
    }
}

/// BMP messages name no VRF, so a collector added at run time hears nothing of
/// the neighbors there, even at an address the global table has too.
#[tokio::test(start_paused = true)]
async fn a_switch_leaves_the_neighbors_of_a_vrf_out() {
    let (mut manager, _rx) = fixture();
    let address: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
    manager.current_config.bmp = Some(target(5000, BmpMonitorView::RibInPre));
    let mut sessions = [Some("blue".into()), None].map(|vrf| {
        assert_eq!(manager.bmp_identity_holder(address), None);
        let (tx, commands) = mpsc::channel(4);
        let handle = PeerHandle::from_parts(tx, tokio::spawn(async { Ok(()) }));
        let peer = PeerKey::new(address.into(), None, vrf);
        insert_test_managed_peer_for_key(&mut manager, &peer, 65002, handle, false);
        commands
    });
    // A second neighbor at that address is in the way of a collector only in
    // the global table.
    for (vrf, allowed) in [(Some("blue".into()), true), (None, false)] {
        let (tx, _commands) = mpsc::channel(1);
        let handle = PeerHandle::from_parts(tx, tokio::spawn(async { Ok(()) }));
        let second = PeerKey::new(address.into(), Some("eth1".into()), vrf);
        insert_test_managed_peer_for_key(&mut manager, &second, 65002, handle, false);
        let checked = manager.validate_live_shared_addresses(&manager.current_config);
        assert_eq!(checked.is_ok(), allowed, "{checked:?}");
        manager.peers.remove(&second);
    }
    accept(&mut manager, Some(target(5000, BmpMonitorView::RibInPre)));
    advance(&mut manager).await;
    blocked(&mut manager);
    assert!(sessions[0].try_recv().is_err());
    let PeerCommand::SetBmpViews {
        tx: Some(_), reply, ..
    } = sessions[1].try_recv().unwrap()
    else {
        panic!("the global neighbor is monitored")
    };
    reply.send(Ok(())).unwrap();
    settle(&mut manager).await;
    assert!(manager.bmp_excluded.is_empty());
    manager.shutdown_bmp().await;
}

#[tokio::test(start_paused = true)]
async fn late_collector_ack_cannot_complete_a_new_target_or_hold_shutdown() {
    let (mut manager, mut rx) = fixture();
    accept(&mut manager, Some(target(5000, BmpMonitorView::RibInPre)));
    let (updates, mut requests) = mpsc::channel(2);
    let _original = std::mem::replace(&mut manager.bmp_runtime.as_mut().unwrap().updates, updates);
    advance(&mut manager).await;
    blocked(&mut manager);
    let first = requests.try_recv().unwrap();
    assert!(!first.retire_only);
    accept(&mut manager, Some(target(5001, BmpMonitorView::RibInPre)));
    assert!(first.reply.send(()).is_err());
    blocked(&mut manager);
    let retire = requests.try_recv().unwrap();
    assert!(retire.retire_only);
    retire.reply.send(()).unwrap();
    rib_answer(&mut manager, &mut rx, false)
        .await
        .send(())
        .unwrap();
    advance(&mut manager).await;
    blocked(&mut manager);
    let second = requests.try_recv().unwrap();
    assert_eq!(second.target[0].address, "127.0.0.1:5001");
    manager.shutdown_bmp().await;
    assert!(second.reply.send(()).is_err());
    assert!(!manager.metrics.bmp_switch_pending());
}

/// A slow RIB can hold the switch for minutes. The accepted collectors are
/// listed from the start.
#[tokio::test(start_paused = true)]
async fn collectors_are_listed_while_the_rib_holds_the_switch() {
    let (mut manager, mut rx) = fixture();
    accept(&mut manager, Some(target(5000, BmpMonitorView::LocRib)));
    let held = rib_answer(&mut manager, &mut rx, true).await;
    let rows: Vec<_> = (manager.bmp_status.snapshot().into_iter())
        .map(|row| (row.address, row.connected, row.last_error))
        .collect();
    assert_eq!(rows, [("127.0.0.1:5000".to_owned(), false, None)]);
    held.send(()).unwrap();
    settle(&mut manager).await;
    manager.shutdown_bmp().await;
}
