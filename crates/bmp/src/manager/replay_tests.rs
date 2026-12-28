use std::time::Duration;

use super::tests::{collector_addr, sample_peer_info};
use super::*;
use crate::{BmpPeerInfo, BmpReplay};

fn outbound_filter() -> BmpMonitorFilter {
    BmpMonitorFilter {
        rib_in_pre: false,
        rib_out_post: true,
        loc_rib: false,
    }
}

fn manager(filters: &[(BmpMonitorFilter, BmpVersion)]) -> (BmpManager, Vec<mpsc::Receiver<Bytes>>) {
    let (_event_tx, event_rx) = mpsc::channel(8);
    let (_control_tx, control_rx) = mpsc::channel(8);
    let mut receivers = Vec::new();
    let collectors = filters
        .iter()
        .enumerate()
        .map(|(index, &(filter, version))| {
            let (sender, receiver) = mpsc::channel(16);
            receivers.push(receiver);
            (
                collector_addr(u16::try_from(index).unwrap()),
                sender,
                filter,
                version,
            )
        })
        .collect();
    (
        BmpManager::new_connected_for_test(event_rx, control_rx, collectors, BgpMetrics::new()),
        receivers,
    )
}

fn peer_up() -> BmpEvent {
    super::tests::peer_up_event(sample_peer_info())
}

fn outbound_info() -> BmpPeerInfo {
    let mut info = sample_peer_info();
    info.is_rib_out = true;
    info.is_post_policy = true;
    info
}

fn eor() -> Bytes {
    let mut bytes = vec![0xff; 16];
    bytes.extend_from_slice(&[0, 23, 2, 0, 0, 0, 0]);
    bytes.into()
}

async fn begin(manager: &mut BmpManager, replay: &Arc<BmpReplay>) {
    manager
        .handle_event(&BmpEvent::OutboundReplayBegin {
            peer_info: outbound_info(),
            replay: Arc::clone(replay),
        })
        .await;
}

async fn reset(manager: &mut BmpManager, replay: &Arc<BmpReplay>) -> bool {
    let (ack, mut answer) = mpsc::channel(1);
    manager
        .handle_event(&BmpEvent::OutboundReplayReset {
            peer_info: outbound_info(),
            replay: Arc::clone(replay),
            reply: ack,
        })
        .await;
    answer.try_recv().unwrap()
}

#[tokio::test]
async fn abandoned_session_queued_up_is_not_published() {
    assert_abandoned_session(true).await;
}

#[tokio::test]
async fn abandoned_session_sends_peer_down_without_a_reconnect() {
    assert_abandoned_session(false).await;
}

#[tokio::test]
async fn abandoned_session_sends_peer_down_before_a_successor_up_beats_the_wake() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    let up = peer_up();
    let BmpEvent::PeerUp { epoch, .. } = &up else {
        unreachable!()
    };
    manager.handle_event(&up).await;
    epoch.abandon();
    manager.handle_event(&peer_up()).await;
    manager.evict_abandoned().await;
    let kinds: Vec<_> = std::iter::from_fn(|| receivers[0].try_recv().ok())
        .map(|msg| msg[5])
        .collect();
    assert_eq!(kinds, [3, 2, 3]);
}

/// A reconnect replays Peer Up but no Adj-RIB routes, so one lost Peer Down
/// must not cost any collector the views of the other peers.
#[tokio::test]
async fn a_lost_peer_down_keeps_the_collectors_views_of_other_peers() {
    let (mut manager, mut receivers) = manager(&[
        (BmpMonitorFilter::default(), BmpVersion::V3),
        (BmpMonitorFilter::default(), BmpVersion::V4),
    ]);
    let mut other = sample_peer_info();
    other.neighbor += 1;
    other.peer_addr = "192.0.2.77".parse().unwrap();
    let lost = peer_up();
    let BmpEvent::PeerUp { epoch, .. } = &lost else {
        unreachable!()
    };
    manager.handle_event(&lost).await;
    manager
        .handle_event(&super::tests::peer_up_event(other.clone()))
        .await;
    for rx in &mut receivers {
        while rx.try_recv().is_ok() {}
    }
    epoch.abandon();
    manager.evict_abandoned().await;
    manager
        .handle_event(&BmpEvent::RouteMonitoring {
            peer_info: other,
            update_pdu: eor(),
        })
        .await;
    for (rx, version) in receivers.iter_mut().zip([BmpVersion::V3, BmpVersion::V4]) {
        let down = rx.try_recv().expect("the lost Peer Down is sent");
        let expected = crate::codec::encode_peer_down(
            &sample_peer_info(),
            &crate::PeerDownReason::LocalNoNotification(0),
            version,
        );
        // Everything but the timestamp, the last 8 bytes of the 42-byte
        // per-peer header.
        assert_eq!(down[..40], expected[..40]);
        assert_eq!(down[48..], expected[48..]);
        assert_eq!(
            rx.try_recv().unwrap()[5],
            0,
            "the other peer's view lives on"
        );
        assert!(!rx.is_closed());
    }
}

#[tokio::test]
async fn a_reserved_down_cannot_follow_the_successor_up() {
    for cancel_first in [false, true] {
        let (tx, mut rx) = mpsc::channel(2);
        let BmpEvent::PeerUp {
            epoch, peer_info, ..
        } = peer_up()
        else {
            unreachable!()
        };
        let down = BmpEvent::PeerDown {
            peer_info,
            reason: crate::PeerDownReason::RemoteNoNotification,
        };
        let permit = tx.try_reserve().unwrap();
        if cancel_first {
            assert!(epoch.abandon());
            tx.try_send(peer_up()).unwrap();
            epoch.send_down(permit, down);
        } else {
            epoch.send_down(permit, down);
            assert!(!epoch.abandon());
            tx.try_send(peer_up()).unwrap();
            assert!(matches!(rx.try_recv().unwrap(), BmpEvent::PeerDown { .. }));
        }
        assert!(matches!(rx.try_recv().unwrap(), BmpEvent::PeerUp { .. }));
        assert!(rx.try_recv().is_err(), "late Down after successor Up");
    }
}

#[tokio::test]
async fn source_reset_discards_stale_loc_rib_without_losing_an_ordinary_down() {
    let (mut manager, mut outputs) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    manager.handle_event(&peer_up()).await;
    assert_eq!(outputs[0].try_recv().unwrap()[5], 3);
    let (tx, rx) = mpsc::channel(3);
    manager.event_rx = rx;
    let old = || BmpEvent::LocRibRouteMonitoring {
        update_pdu: eor(),
        timestamp: std::time::SystemTime::now(),
        path_status: None,
    };
    tx.try_send(old()).unwrap();
    tx.try_send(BmpEvent::PeerDown {
        peer_info: sample_peer_info(),
        reason: crate::PeerDownReason::RemoteNoNotification,
    })
    .unwrap();
    tx.try_send(old()).unwrap();
    manager.reset_loc_rib_collectors().await;
    assert_eq!(outputs[0].try_recv().unwrap()[5], 2);
    assert!(manager.peer_up_cache.is_empty());
    assert!(
        manager.event_rx.is_empty(),
        "old live rows survived for the next bootstrap"
    );
}

async fn assert_abandoned_session(queued_up: bool) {
    let (mut manager, mut receivers) = manager(&[
        (outbound_filter(), BmpVersion::V3),
        (outbound_filter(), BmpVersion::V4),
    ]);
    let up = peer_up();
    let BmpEvent::PeerUp { epoch, .. } = &up else {
        unreachable!()
    };
    let route = BmpEvent::RouteMonitoring {
        peer_info: outbound_info(),
        update_pdu: Bytes::from_static(&[0xAA; 23]),
    };
    if !queued_up {
        manager.handle_event(&up).await;
        manager.handle_event(&route).await;
        for rx in &mut receivers {
            assert_eq!(rx.try_recv().unwrap()[5], 3);
            assert_eq!(rx.try_recv().unwrap()[5], 0);
        }
    }
    epoch.abandon();
    // The second collector reconnects before the manager dequeues
    // the session's remaining events. The first stays connected.
    let (sender, rx) = mpsc::channel(16);
    let (tx, bootstrap) = tokio::sync::oneshot::channel();
    manager
        .handle_collector_connected(1, collector_addr(1), sender, tx)
        .await;
    let bootstrap = bootstrap.await.unwrap();
    assert_eq!(bootstrap.messages.len(), 0);
    manager.handle_bootstrap_complete(1, bootstrap.generation);
    receivers[1] = rx;
    if queued_up {
        manager.handle_event(&up).await;
    } else {
        assert_eq!(receivers[0].try_recv().unwrap()[5], 2);
    }
    assert!(!receivers[0].is_closed());
    let stats = BmpEvent::StatsReport {
        peer_info: sample_peer_info(),
        adj_rib_in_routes: Some(7),
        rfc9972_adj_rib_in_pre: None,
        rfc9972_adj_rib_in_post_total: None,
        rfc9972_adj_rib_in_post: None,
        rfc9972_policy_rejects: None,
        rfc9972_rpki_adj_rib_in_post: None,
        adj_rib_out_post: None,
    };
    manager.handle_event(&route).await;
    manager.handle_event(&stats).await;
    let drain = |rx: &mut mpsc::Receiver<Bytes>| {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|msg| msg[5])
            .collect::<Vec<_>>()
    };
    for rx in &mut receivers {
        assert_eq!(drain(rx), Vec::<u8>::new(), "queued_up={queued_up}");
    }

    manager.handle_event(&peer_up()).await;
    manager.handle_event(&route).await;
    manager.handle_event(&stats).await;
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    assert!(reset(&mut manager, &replay).await);
    complete(&mut manager, &replay).await;
    for rx in &mut receivers {
        assert_eq!(drain(rx), [3, 0, 1, 2, 3, 0]);
    }
}

#[tokio::test]
async fn abandoned_session_cannot_complete_replay_before_eviction() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    let up = peer_up();
    let BmpEvent::PeerUp { epoch, .. } = &up else {
        unreachable!()
    };
    manager.handle_event(&up).await;
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    assert!(reset(&mut manager, &replay).await);
    for kind in [3, 2, 3] {
        assert_eq!(receivers[0].try_recv().unwrap()[5], kind);
    }

    // The completion beats the eviction wake, just like the queued route.
    epoch.abandon();
    manager
        .handle_event(&BmpEvent::RouteMonitoring {
            peer_info: outbound_info(),
            update_pdu: Bytes::from_static(&[0xAA; 23]),
        })
        .await;
    assert!(replay.is_valid());
    complete(&mut manager, &replay).await;
    assert_eq!(
        receivers[0].try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
}

#[tokio::test]
async fn explicit_replay_cannot_reset_a_replaced_or_ended_session() {
    for replacement in [false, true] {
        let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
        manager.handle_event(&peer_up()).await;
        receivers[0].try_recv().unwrap();
        let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
        begin(&mut manager, &replay).await;
        assert!(enrolled.await.unwrap());
        complete(&mut manager, &replay).await;
        assert!(
            receivers[0].try_recv().is_err(),
            "enrollment alone cannot certify a view"
        );
        let event = if replacement {
            peer_up()
        } else {
            BmpEvent::PeerDown {
                peer_info: sample_peer_info(),
                reason: crate::PeerDownReason::RemoteNoNotification,
            }
        };
        manager.handle_event(&event).await;
        assert_eq!(
            receivers[0].try_recv().unwrap()[5],
            if replacement { 3 } else { 2 }
        );
        assert!(!reset(&mut manager, &replay).await);
        complete(&mut manager, &replay).await;
        assert!(receivers[0].try_recv().is_err());
    }
}

async fn complete(manager: &mut BmpManager, replay: &Arc<BmpReplay>) {
    manager
        .handle_event(&BmpEvent::OutboundReplayComplete {
            peer_info: outbound_info(),
            replay: Arc::clone(replay),
            end_of_rib: vec![eor()],
        })
        .await;
}

#[tokio::test]
async fn explicit_replay_resets_only_outbound_collectors_and_preserves_v3_v4_framing() {
    let mixed = BmpMonitorFilter {
        rib_in_pre: true,
        ..outbound_filter()
    };
    let (mut manager, mut receivers) = manager(&[
        (outbound_filter(), BmpVersion::V3),
        (mixed, BmpVersion::V3),
        (outbound_filter(), BmpVersion::V4),
    ]);
    manager.handle_event(&peer_up()).await;
    let cached: Vec<_> = receivers
        .iter_mut()
        .map(|rx| rx.try_recv().unwrap())
        .collect();
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    assert!(reset(&mut manager, &replay).await);
    for index in [0, 2] {
        let reset = receivers[index].try_recv().unwrap();
        assert_eq!(reset[0], if index == 0 { 3 } else { 4 });
        assert_eq!(reset[5], 2, "Peer Down precedes cached Peer Up");
        assert_eq!(
            reset[48], 5,
            "Monitoring Stopped reason resets the baseline"
        );
        assert_eq!(
            reset[7] & 0x50,
            0,
            "synthetic session reset has no O/L flags"
        );
        assert_eq!(receivers[index].try_recv().unwrap(), cached[index]);
        assert!(
            receivers[index].try_recv().is_err(),
            "begin cannot claim completion"
        );
    }
    assert!(
        receivers[1].try_recv().is_err(),
        "mixed input/output baseline must not reset"
    );
    complete(&mut manager, &replay).await;
    let v3 = receivers[0].try_recv().unwrap();
    let v4 = receivers[2].try_recv().unwrap();
    assert_eq!((v3[0], v3[5], v3[7] & 0x50), (3, 0, 0x50));
    assert_eq!(&v3[48..], eor().as_ref());
    assert_eq!((v4[0], v4[5], v4[7] & 0x50), (4, 0, 0x50));
    assert_eq!(&v4[48..54], &[0, 4, 0, 23, 0, 0], "v4 BGP Message TLV");
    assert_eq!(&v4[54..], eor().as_ref());
    assert!(
        receivers[1].try_recv().is_err(),
        "mixed collector was never enrolled"
    );
}

#[tokio::test]
async fn explicit_replay_mixed_only_or_expired_request_has_no_reset_or_terminal() {
    for expired in [false, true] {
        let filter = if expired {
            outbound_filter()
        } else {
            BmpMonitorFilter {
                rib_in_pre: true,
                ..outbound_filter()
            }
        };
        let (mut manager, mut receivers) = manager(&[(filter, BmpVersion::V3)]);
        manager.handle_event(&peer_up()).await;
        receivers[0].try_recv().unwrap();
        let (replay, enrolled) = BmpReplay::new(if expired {
            Duration::ZERO
        } else {
            Duration::from_secs(5)
        });
        begin(&mut manager, &replay).await;
        assert!(!enrolled.await.unwrap());
        assert!(!replay.is_valid());
        complete(&mut manager, &replay).await;
        assert!(receivers[0].try_recv().is_err());
        assert!(
            !replay.cancel_and_check_view_reset(),
            "a refusal that resets nothing"
        );
    }
}

#[tokio::test]
async fn explicit_replay_cancel_or_replaced_peer_up_suppresses_completion() {
    for replace_peer in [false, true] {
        let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
        manager.handle_event(&peer_up()).await;
        receivers[0].try_recv().unwrap();
        let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
        begin(&mut manager, &replay).await;
        assert!(enrolled.await.unwrap());
        assert!(reset(&mut manager, &replay).await);
        receivers[0].try_recv().unwrap();
        receivers[0].try_recv().unwrap();
        if replace_peer {
            manager.handle_event(&peer_up()).await;
            assert_eq!(receivers[0].try_recv().unwrap()[5], 3);
        } else {
            replay.cancel();
        }
        assert!(!replay.is_valid());
        complete(&mut manager, &replay).await;
        assert!(receivers[0].try_recv().is_err());
    }
}

#[tokio::test]
async fn explicit_replay_reconnect_suppresses_only_replaced_collector_generation() {
    let (mut manager, mut receivers) = manager(&[
        (outbound_filter(), BmpVersion::V3),
        (outbound_filter(), BmpVersion::V4),
    ]);
    manager.handle_event(&peer_up()).await;
    for receiver in &mut receivers {
        receiver.try_recv().unwrap();
    }
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    assert!(reset(&mut manager, &replay).await);
    for receiver in &mut receivers {
        receiver.try_recv().unwrap();
        receiver.try_recv().unwrap();
    }
    let (replacement_tx, mut replacement_rx) = mpsc::channel(16);
    let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
    manager
        .handle_collector_connected(0, collector_addr(0), replacement_tx, bootstrap_tx)
        .await;
    let bootstrap = bootstrap_rx.await.unwrap();
    assert_eq!(bootstrap.messages.len(), 1);
    assert_eq!(
        bootstrap.messages[0][5], 3,
        "replacement gets current Peer Up only"
    );
    manager.handle_bootstrap_complete(0, bootstrap.generation);
    assert!(replay.is_valid(), "healthy sibling retains its enrollment");
    complete(&mut manager, &replay).await;
    assert!(
        replacement_rx.try_recv().is_err(),
        "new generation joined after replay began"
    );
    assert!(receivers[0].try_recv().is_err());
    let healthy = receivers[1].try_recv().unwrap();
    assert_eq!((healthy[0], healthy[5]), (4, 0));
    assert_eq!(&healthy[54..], eor().as_ref());
    assert!(receivers[1].try_recv().is_err());
}

#[tokio::test]
async fn explicit_replay_does_not_reset_a_collector_that_reconnected_after_enrollment() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    manager.handle_event(&peer_up()).await;
    receivers[0].try_recv().unwrap();
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    let (replacement_tx, mut replacement_rx) = mpsc::channel(16);
    let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
    manager
        .handle_collector_connected(0, collector_addr(0), replacement_tx, bootstrap_tx)
        .await;
    let bootstrap = bootstrap_rx.await.unwrap();
    manager.handle_bootstrap_complete(0, bootstrap.generation);

    assert!(!reset(&mut manager, &replay).await);
    complete(&mut manager, &replay).await;
    assert!(
        replacement_rx.try_recv().is_err(),
        "the new connection was never enrolled"
    );
    assert!(
        !replay.cancel_and_check_view_reset(),
        "no view was cleared, so none is reported"
    );
}

#[tokio::test]
async fn explicit_replay_expiry_after_enrollment_suppresses_terminal() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    manager.handle_event(&peer_up()).await;
    receivers[0].try_recv().unwrap();
    let (replay, enrolled) = BmpReplay::new(Duration::from_millis(100));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    assert!(reset(&mut manager, &replay).await);
    receivers[0].try_recv().unwrap();
    receivers[0].try_recv().unwrap();
    // BmpReplay deliberately uses a wall-clock deadline, independently of Tokio time.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!replay.is_valid());
    complete(&mut manager, &replay).await;
    assert!(receivers[0].try_recv().is_err());
}

#[tokio::test]
async fn explicit_replay_reset_failure_rejects_without_survivors_and_keeps_healthy_collector() {
    for healthy in [false, true] {
        let filters = vec![(outbound_filter(), BmpVersion::V3); if healthy { 2 } else { 1 }];
        let (mut manager, mut receivers) = manager(&filters);
        manager.handle_event(&peer_up()).await;
        for receiver in &mut receivers {
            receiver.try_recv().unwrap();
        }
        // Down fits, but the matching Up does not: this generation is incomplete.
        let (sender, mut failed) = mpsc::channel(1);
        manager.collectors[0].phase = CollectorPhase::Active {
            generation: 1,
            sender,
            loc_rib_peer_up: false,
        };
        let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
        begin(&mut manager, &replay).await;
        assert!(enrolled.await.unwrap());
        assert_eq!(reset(&mut manager, &replay).await, healthy);
        assert!(failed.try_recv().is_ok());
        assert!(failed.try_recv().is_err());
        complete(&mut manager, &replay).await;
        if healthy {
            let survivor = &mut receivers[1];
            assert_eq!(survivor.try_recv().unwrap()[5], 2);
            assert_eq!(survivor.try_recv().unwrap()[5], 3);
            assert_eq!(survivor.try_recv().unwrap()[5], 0);
            assert!(survivor.try_recv().is_err());
        } else {
            assert!(!replay.is_valid());
        }
        assert!(
            replay.cancel_and_check_view_reset(),
            "Peer Down was sent before the refusal"
        );
    }
}

/// Acceptance: two neighbors on one link-local address keep their own
/// manager state. The second neighbor's Peer Up neither replaces the
/// first's cached Peer Up, nor does its Peer Down cancel the first's
/// replay or clear its cache; a reconnecting collector replays the
/// surviving neighbor's own Peer Up. Keyed by address, every check fails.
#[tokio::test]
async fn same_address_neighbors_keep_their_own_peer_up_and_replay() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    let first_up = peer_up();
    let mut second_info = sample_peer_info();
    second_info.neighbor = 2;
    second_info.peer_asn = 65009;
    let BmpEvent::PeerUp {
        local_open,
        remote_open,
        local_addr,
        local_port,
        remote_port,
        ..
    } = peer_up()
    else {
        unreachable!()
    };
    let second_up = BmpEvent::PeerUp {
        epoch: Arc::default(),
        peer_info: second_info.clone(),
        local_open,
        remote_open,
        local_addr,
        local_port,
        remote_port,
    };
    let first_cached = BmpManager::encode_event(&first_up, BmpVersion::V3);
    manager.handle_event(&first_up).await;
    manager.handle_event(&second_up).await;
    while receivers[0].try_recv().is_ok() {}

    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    assert!(reset(&mut manager, &replay).await);
    let _reset = receivers[0].try_recv().unwrap();
    assert_eq!(receivers[0].try_recv().unwrap(), first_cached);

    manager
        .handle_event(&BmpEvent::PeerDown {
            peer_info: second_info,
            reason: crate::PeerDownReason::RemoteNoNotification,
        })
        .await;
    while receivers[0].try_recv().is_ok() {}
    assert!(
        replay.is_valid(),
        "another neighbor's Peer Down canceled it"
    );
    complete(&mut manager, &replay).await;
    let terminal = receivers[0].try_recv().unwrap();
    assert_eq!(&terminal[48..], eor().as_ref());

    let (sender, _live) = mpsc::channel(16);
    let (bootstrap, bootstrap_rx) = tokio::sync::oneshot::channel();
    assert!(
        !manager
            .handle_control(BmpControlEvent::CollectorConnected {
                collector_id: 0,
                collector_addr: collector_addr(0),
                sender,
                bootstrap,
            })
            .await
    );
    assert_eq!(bootstrap_rx.await.unwrap().messages, [first_cached]);
}

#[tokio::test]
async fn reset_rejects_a_different_valid_replay() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    manager.handle_event(&peer_up()).await;
    receivers[0].try_recv().unwrap();
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());

    let (other, _other_enrolled) = BmpReplay::new(Duration::from_secs(5));
    assert!(!reset(&mut manager, &other).await);
    assert!(receivers[0].try_recv().is_err());
}

#[tokio::test]
async fn reset_rejects_a_canceled_replay() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    manager.handle_event(&peer_up()).await;
    receivers[0].try_recv().unwrap();
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());

    replay.cancel();
    assert!(!reset(&mut manager, &replay).await);
    assert!(receivers[0].try_recv().is_err());
}

#[tokio::test]
async fn evicting_abandoned_peer_cancels_its_outbound_replay() {
    let (mut manager, mut receivers) = manager(&[(outbound_filter(), BmpVersion::V3)]);
    let up = peer_up();
    let BmpEvent::PeerUp { epoch, .. } = &up else {
        unreachable!()
    };
    manager.handle_event(&up).await;
    receivers[0].try_recv().unwrap();
    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());

    epoch.abandon();
    manager.evict_abandoned().await;
    assert!(!replay.is_valid());
    assert_eq!(receivers[0].try_recv().unwrap()[5], 2);
    assert!(manager.outbound_replays.is_empty());
}

#[tokio::test]
async fn cancelled_replay_stops_remaining_end_of_rib_pdus() {
    struct CancelOnDrop(Arc<BmpReplay>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.cancel();
        }
    }

    let (_event_tx, event_rx) = mpsc::channel(8);
    let (_control_tx, control_rx) = mpsc::channel(8);
    let (sender, mut receiver) = mpsc::channel(16);
    let mut manager = BmpManager::new_connected_for_test(
        event_rx,
        control_rx,
        vec![(collector_addr(0), sender, outbound_filter(), BmpVersion::V3)],
        BgpMetrics::new(),
    );
    manager.handle_event(&peer_up()).await;
    while receiver.try_recv().is_ok() {}

    let (replay, enrolled) = BmpReplay::new(Duration::from_secs(5));
    begin(&mut manager, &replay).await;
    assert!(enrolled.await.unwrap());
    assert!(reset(&mut manager, &replay).await);
    while receiver.try_recv().is_ok() {}

    let sender = manager.collectors[0].phase.sender().unwrap().clone();
    for _ in 0..16 {
        sender.try_send(Bytes::from_static(b"fill")).unwrap();
    }
    let guard_replay = Arc::clone(&replay);
    manager.active_dumps.insert(
        0,
        ActiveDump {
            generation: 1,
            task: tokio::spawn(async move {
                let _cancel = CancelOnDrop(guard_replay);
                std::future::pending::<()>().await;
            }),
            buffered: Vec::new(),
        },
    );
    tokio::task::yield_now().await;

    manager
        .handle_event(&BmpEvent::OutboundReplayComplete {
            peer_info: outbound_info(),
            replay: Arc::clone(&replay),
            end_of_rib: vec![eor(), eor()],
        })
        .await;

    assert!(!replay.is_valid());
    assert!(matches!(
        manager.collectors[0].phase,
        CollectorPhase::Disconnected
    ));
    assert!(manager.active_dumps.is_empty());
}
