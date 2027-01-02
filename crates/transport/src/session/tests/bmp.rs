use super::*;
use rustbgpd_rib::AttrSet;

#[tokio::test]
async fn abandoned_peer_down_never_replays_a_phantom_peer_up() {
    use rustbgpd_bmp::{BmpControlEvent, BmpManager, BmpMonitorFilter, BmpVersion};

    let mut phantom = Vec::new();
    for handoff in [false, true] {
        let (mut session, _rib, events) = make_test_session_with_rib_and_bmp(65001, 65002);
        let (control, controls) = mpsc::channel(1);
        let address = "127.0.0.1:11019".parse().unwrap();
        let manager = BmpManager::new(
            events,
            controls,
            vec![(address, BmpMonitorFilter::default(), BmpVersion::V3)],
            BgpMetrics::new(),
        );
        let task = tokio::spawn(manager.run());
        let bootstrap = || async {
            let (sender, _rx) = mpsc::channel(1);
            let (bootstrap, reply) = oneshot::channel();
            control
                .send(BmpControlEvent::CollectorConnected {
                    collector_id: 0,
                    collector_addr: address,
                    sender,
                    bootstrap,
                })
                .await
                .unwrap();
            reply.await.unwrap().messages
        };
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        session
            .execute_actions(vec![Action::SessionEstablished(Box::new(
                negotiated_session(65002, false),
            ))])
            .await;
        // Reserving all capacity proves the manager dequeued Peer Up and
        // keeps the channel full even while it serves the next collector.
        let tx = session.bmp_tx.clone().unwrap();
        let _full = tx.reserve_many(tx.max_capacity()).await.unwrap();
        assert_eq!(bootstrap().await.len(), 1);
        if handoff {
            session.hand_off_peer_down(
                tx.clone(),
                BmpEvent::PeerDown {
                    peer_info: session.build_bmp_peer_info(),
                    reason: PeerDownReason::RemoteNoNotification,
                },
            );
        }
        drop(session);
        if !bootstrap().await.is_empty() {
            phantom.push(handoff);
        }
        control.send(BmpControlEvent::Shutdown).await.unwrap();
        task.await.unwrap();
    }
    assert_eq!(phantom, [false; 0], "replayed retired peer (handoff mode)");
}

#[tokio::test]
async fn lost_peer_down_reaches_the_collector_that_received_up_and_a_route() {
    use rustbgpd_bmp::{BmpClient, BmpClientConfig, BmpManager, BmpMonitorFilter, BmpVersion};

    async fn read_kind(stream: &mut TcpStream) -> u8 {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut header = [0; 6];
            stream.read_exact(&mut header).await.unwrap();
            let len = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
            stream.read_exact(&mut vec![0; len - 6]).await.unwrap();
            header[5]
        })
        .await
        .expect("expected BMP frame")
    }

    for handoff in [true, false] {
        let (mut session, _rib, events) = make_test_session_with_rib_and_bmp(65001, 65002);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (control, controls) = mpsc::channel(8);
        let manager = BmpManager::new(
            events,
            controls,
            vec![(addr, BmpMonitorFilter::default(), BmpVersion::V3)],
            session.metrics.clone(),
        );
        let manager_task = tokio::spawn(manager.run());
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        let tx = session.bmp_tx.clone().unwrap();
        let full = tx.reserve_many(tx.max_capacity()).await.unwrap();
        let collector = BmpClient::new(
            BmpClientConfig {
                collector_id: 0,
                collector_addr: addr,
                reconnect_interval: 1,
                version: BmpVersion::V3,
            },
            "test".into(),
            "test".into(),
            control,
            session.metrics.clone(),
        );
        let client_task = tokio::spawn(collector.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_kind(&mut stream).await, 4);
        assert_eq!(read_kind(&mut stream).await, 3);
        drop(full);
        session.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: sample_update_message().freeze(),
        });
        assert_eq!(read_kind(&mut stream).await, 0);
        // Neither the drop-time try_send nor the pending handoff can win a slot.
        let _full = tx.reserve_many(tx.max_capacity()).await.unwrap();
        if handoff {
            session.end_bmp_stream(PeerDownReason::RemoteNoNotification);
            assert!(session.bmp_peer_down_handoff.is_some());
        }
        drop(session);
        assert_eq!(read_kind(&mut stream).await, 2);
        client_task.abort();
        manager_task.abort();
    }
}

#[derive(Clone, Copy)]
enum WhileFull {
    Stop,
    HoldExpiry,
    Quiet,
}

#[tokio::test(start_paused = true)]
async fn pending_peer_up_does_not_block_stop() {
    run_with_pending_peer_up(WhileFull::Stop).await;
}

#[tokio::test(start_paused = true)]
async fn pending_peer_up_does_not_block_hold_expiry() {
    run_with_pending_peer_up(WhileFull::HoldExpiry).await;
}

#[tokio::test(start_paused = true)]
async fn pending_peer_up_retries_even_without_traffic() {
    run_with_pending_peer_up(WhileFull::Quiet).await;
}

async fn run_with_pending_peer_up(case: WhileFull) {
    use super::pre_established::{plain_open, to_open_confirm};
    use tokio::io::AsyncWriteExt;

    let (mut session, mut rib, mut bmp) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (commands, rx) = mpsc::channel(8);
    session.commands = rx;
    let mut remote = to_open_confirm(&mut session, plain_open()).await;
    let tx = session.bmp_tx.clone().unwrap();
    let full = tx.reserve_many(tx.max_capacity()).await.unwrap();
    let metrics = session.metrics.clone();
    let task = tokio::spawn(async move { session.run().await });
    remote
        .write_all(&rustbgpd_wire::encode_message(&Message::Keepalive).unwrap())
        .await
        .unwrap();
    // The FSM publishes Established *before* trying to send Peer Up.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !counter_samples(&metrics, "bgp_session_state_transitions_total")
            .iter()
            .any(|(labels, n)| labels.get("to").is_some_and(|s| s == "established") && *n > 0.0)
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("KEEPALIVE must establish the session");
    let state = || async {
        let (reply, answer) = oneshot::channel();
        commands
            .send(PeerCommand::QueryState { reply })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), answer)
            .await
            .unwrap()
            .unwrap()
    };
    match case {
        WhileFull::Stop => {
            commands.send(PeerCommand::disable(None)).await.unwrap();
            assert_eq!(state().await.fsm_state, SessionState::Idle);
            drop(full);
        }
        WhileFull::HoldExpiry => {
            tokio::time::advance(Duration::from_secs(91)).await;
            let expired = async {
                loop {
                    if let Message::Notification(note) = read_single_bgp_message(&mut remote).await
                    {
                        break note;
                    }
                }
            };
            let note = tokio::time::timeout(Duration::from_secs(2), expired)
                .await
                .unwrap();
            assert_eq!(note.code, NotificationCode::HoldTimerExpired);
            drop(full);
        }
        WhileFull::Quiet => {
            let registration = tokio::time::timeout(
                Duration::from_secs(2),
                recv_peer_up_after_export_context(&mut rib),
            )
            .await
            .expect("BMP held up RIB registration");
            assert!(matches!(registration, RibUpdate::PeerUp { .. }));
            tokio::time::advance(BMP_STREAM_REPAIR_RETRY * 2).await;
            let waiting = state().await;
            assert_eq!(waiting.fsm_state, SessionState::Established);
            assert!(waiting.negotiated_session.unwrap().bmp_peer_up_pending);
            drop(full);
            assert!(matches!(
                tokio::time::timeout(BMP_STREAM_REPAIR_RETRY * 2, bmp.recv()).await,
                Ok(Some(BmpEvent::PeerUp { .. }))
            ));
            commands.send(PeerCommand::disable(None)).await.unwrap();
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(2), bmp.recv()).await,
                Ok(Some(BmpEvent::PeerDown { .. }))
            ));
        }
    }
    commands.send(PeerCommand::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        bmp.try_recv().is_err(),
        "unpaired or duplicate lifecycle event"
    );
}

#[tokio::test(start_paused = true)]
async fn pending_peer_up_holds_mirrors_and_refuses_replay_until_admitted() {
    let (mut session, _rib, mut bmp) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _remote) = connected_stream_pair().await;
    session.test_install_stream(client);
    let tx = session.bmp_tx.clone().unwrap();
    let full = tx.reserve_many(tx.max_capacity()).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(1),
        establish_test_session(&mut session, 65002),
    )
    .await
    .expect("Peer Up blocked establishment");
    let mirror = |session: &mut PeerSession, byte| {
        session.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: Bytes::from(vec![byte]),
        });
    };
    mirror(&mut session, 1);
    assert_eq!(session.metrics.bmp_stream_diverged(&session.peer_label), 1);
    drop(full);
    let (reply, mut answer) = oneshot::channel();
    assert!(
        tokio::time::timeout(
            Duration::from_secs(1),
            session.handle_command(PeerCommand::ReplayOutbound { reply })
        )
        .await
        .expect("must not wait for BMP replay enrollment")
        .is_continue()
    );
    assert!(matches!(
        answer.try_recv(),
        Ok(Err(PeerCommandError::ReplayUnavailable(_)))
    ));
    mirror(&mut session, 2);
    assert!(matches!(bmp.try_recv(), Ok(BmpEvent::PeerUp { .. })));
    assert!(
        matches!(bmp.try_recv(), Ok(BmpEvent::RouteMonitoring { update_pdu, .. }) if update_pdu.as_ref()==[2])
    );
    assert!(bmp.try_recv().is_err());
    assert_eq!(session.metrics.bmp_stream_diverged(&session.peer_label), 0);
    assert!(
        counter_samples(&session.metrics, "bmp_source_drops_total")
            .iter()
            .any(
                |(labels, count)| labels.get("reason").is_some_and(|s| s == "channel_full")
                    && *count >= 1.0
            )
    );
}

#[tokio::test(start_paused = true)]
async fn collision_loser_does_not_clear_the_primary_pending_peer_up() {
    let (mut primary, _rib, _bmp) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _remote) = connected_stream_pair().await;
    primary.test_install_stream(client);
    let tx = primary.bmp_tx.clone().unwrap();
    let _full = tx.reserve_many(tx.max_capacity()).await.unwrap();
    establish_test_session(&mut primary, 65002).await;
    let metrics = primary.metrics.clone();
    let label = primary.peer_label.clone();
    assert_eq!(metrics.bmp_stream_diverged(&label), 1);

    let (mut candidate, _rib2, _bmp2) = make_test_session_with_rib_and_bmp(65001, 65002);
    candidate.metrics = metrics.clone();
    candidate.bmp_tx = Some(tx.clone());
    let _other = super::pre_established::to_open_confirm(
        &mut candidate,
        super::pre_established::plain_open(),
    )
    .await;
    assert_eq!(candidate.peer_label, label);
    assert!(
        candidate
            .handle_command(PeerCommand::CollisionDump)
            .await
            .is_break()
    );
    drop(candidate);
    assert_eq!(metrics.bmp_stream_diverged(&label), 1);
    primary.retry_bmp_stream_repair();
    assert!(primary.bmp_peer_up_pending());
    assert_eq!(metrics.bmp_stream_diverged(&label), 1);

    // Conversely, dumping the session that raised the gauge must clear it.
    assert!(
        primary
            .handle_command(PeerCommand::CollisionDump)
            .await
            .is_break()
    );
    assert_eq!(metrics.bmp_stream_diverged(&label), 0);
}

#[tokio::test(start_paused = true)]
async fn pending_peer_up_can_end_behind_an_older_down() {
    let (mut session, _rib, mut bmp) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _remote) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert!(matches!(bmp.try_recv(), Ok(BmpEvent::PeerUp { .. })));
    let tx = session.bmp_tx.clone().unwrap();
    let full = tx.reserve_many(tx.max_capacity()).await.unwrap();
    session.drive_fsm(Event::TcpConnectionFails).await;
    let _next =
        super::pre_established::to_open_confirm(&mut session, super::pre_established::plain_open())
            .await;
    tokio::time::timeout(
        Duration::from_secs(1),
        session.drive_fsm(Event::KeepaliveReceived),
    )
    .await
    .expect("a successor may not wait for the prior Peer Down");
    assert!(session.bmp_peer_up_pending());
    session.drive_fsm(Event::TcpConnectionFails).await;
    let drops = counter_value(
        &session.metrics,
        "bmp_source_drops_total",
        &session.peer_label,
    );
    assert!((drops - 1.0).abs() < f64::EPSILON);
    drop(full);
    session.settle_bmp_peer_down().await;
    session.retry_bmp_stream_repair();
    drop(session);
    assert!(matches!(bmp.try_recv(), Ok(BmpEvent::PeerDown { .. })));
    assert!(
        bmp.try_recv().is_err(),
        "the unseen successor sent no lifecycle messages"
    );
}

#[tokio::test]
async fn session_established_emits_bmp_peer_up() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.local_open_pdu = Some(Bytes::from_static(&[1, 2, 3]));
    session.remote_open_pdu = Some(Bytes::from_static(&[4, 5, 6]));
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65002, false),
        ))])
        .await;
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::PeerUp {
            peer_info,
            local_open,
            remote_open,
            ..
        } => {
            assert_eq!(peer_info.peer_addr, session.peer_ip);
            assert_eq!(peer_info.peer_asn, 65002);
            assert_eq!(local_open.as_ref(), &[1, 2, 3]);
            assert_eq!(remote_open.as_ref(), &[4, 5, 6]);
        }
        other => panic!("expected BMP PeerUp, got {other:?}"),
    }
}

#[tokio::test]
async fn post_policy_bmp_staging_precedes_peer_up_with_session_framing() {
    let (mut session, mut rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_in_post = true;
    let negotiated = negotiated_session(65002, false);
    let expected_four_octet_as = negotiated.four_octet_as;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(negotiated))])
        .await;
    let mut staged = None;
    let mut saw_peer_up = false;
    while let Ok(update) = rib_rx.try_recv() {
        match update {
            RibUpdate::SetPeerBmpRibInPostContext {
                session_id,
                four_octet_as,
                add_path_receive_families,
                negotiated_families,
                ..
            } => {
                assert!(!saw_peer_up, "framing must be staged before PeerUp");
                staged = Some((
                    session_id,
                    four_octet_as,
                    add_path_receive_families,
                    negotiated_families,
                ));
            }
            RibUpdate::PeerUp { session_id, .. } => {
                saw_peer_up = true;
                assert_eq!(staged.as_ref().map(|s| s.0), Some(session_id));
            }
            _ => {}
        }
    }
    let (session_id, four_octet_as, families, negotiated_families) =
        staged.expect("post-policy framing staged");
    assert_eq!(session_id, session.session_identity.id);
    assert_eq!(four_octet_as, expected_four_octet_as);
    assert_eq!(families, session.add_path_receive_families);
    assert_eq!(negotiated_families, session.negotiated_families());
    assert!(saw_peer_up, "PeerUp follows the staged framing");
}

#[tokio::test]
async fn accept_any_session_established_uses_learned_asn_for_bmp_and_rib() {
    let (mut session, mut rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 0);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65099, false),
        ))])
        .await;
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::PeerUp { peer_info, .. } => {
            assert_eq!(peer_info.peer_asn, 65099);
        }
        other => panic!("expected BMP PeerUp, got {other:?}"),
    }
    match recv_peer_up_after_export_context(&mut rib_rx).await {
        RibUpdate::PeerUp { peer_asn, .. } => {
            assert_eq!(peer_asn, 65099);
        }
        _ => panic!("expected RIB PeerUp"),
    }
}

#[tokio::test]
async fn rs_client_with_local_asn_sends_global_asn_in_set_peer_rs_control() {
    let (mut session, mut rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(64500, 64501);
    session.config.peer = session.config.peer.clone().with_local_asn(64499);
    session.config.route_server_client = true;
    session.config.rs_control_communities = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(64501, false),
        ))])
        .await;

    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerExportContext { .. }
    ));
    match rib_rx.recv().await.unwrap() {
        RibUpdate::SetPeerRsControl { rs_control_asn, .. } => {
            assert_eq!(
                rs_control_asn,
                Some(64500),
                "RS control communities must match [global].asn, not session local_asn"
            );
        }
        _ => panic!("expected SetPeerRsControl"),
    }
}

#[tokio::test]
async fn session_down_emits_bmp_peer_down() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.established_at = Some(tokio::time::Instant::now());
    session.bmp_epoch = Some(Arc::default());
    session.last_down_reason = Some(PeerDownReason::RemoteNoNotification);
    session.execute_actions(vec![Action::SessionDown]).await;
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::PeerDown { peer_info, reason } => {
            assert_eq!(peer_info.peer_addr, session.peer_ip);
            assert!(matches!(reason, PeerDownReason::RemoteNoNotification));
        }
        other => panic!("expected BMP PeerDown, got {other:?}"),
    }
}

#[tokio::test]
async fn bfd_down_hard_reset_bmp_reason_carries_the_full_notification_pdu() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    Arc::make_mut(session.negotiated.as_mut().expect("negotiated")).peer_notification_gr = true;
    while bmp_rx.try_recv().is_ok() {}

    assert_eq!(
        session.handle_command(PeerCommand::BfdDown).await,
        ControlFlow::Continue(())
    );

    match bmp_rx.recv().await.expect("BMP Peer Down") {
        BmpEvent::PeerDown {
            reason: PeerDownReason::LocalNotification(pdu),
            ..
        } => {
            assert_eq!(
                &pdu[19..],
                &[
                    NotificationCode::Cease.as_u8(),
                    cease_subcode::HARD_RESET,
                    NotificationCode::Cease.as_u8(),
                    cease_subcode::BFD_DOWN,
                ]
            );
        }
        other => panic!("expected local-notification BMP Peer Down, got {other:?}"),
    }
}

#[tokio::test]
async fn inbound_update_emits_bmp_route_monitoring() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let negotiated = negotiated_session(65002, false);
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    let update = rustbgpd_wire::UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    );
    let encoded = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
    session.read_buf.buf.extend_from_slice(&encoded);
    session.process_read_buffer().await;
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::RouteMonitoring {
            peer_info,
            update_pdu,
        } => {
            assert_eq!(peer_info.peer_addr, session.peer_ip);
            assert_eq!(update_pdu.as_ref(), encoded.as_ref());
        }
        other => panic!("expected BMP RouteMonitoring, got {other:?}"),
    }
}

#[tokio::test]
async fn rib_in_post_only_does_not_mirror_raw_pre_policy_updates() {
    let (mut session, mut rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_in_pre = false;
    let negotiated = negotiated_session(65002, false);
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    let update = rustbgpd_wire::UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    );
    let encoded = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
    session.read_buf.buf.extend_from_slice(&encoded);
    session.process_read_buffer().await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert!(
        bmp_rx.try_recv().is_err(),
        "post-only collectors must not mirror raw UPDATEs"
    );
}

/// Load-bearing RFC 6793 ingress proof: deleting legacy `AS4_PATH`
/// reconstruction hides the high local ASN behind `AS_TRANS` and leaves the
/// seeded route installed. Re-encoding the BMP payload canonicalizes the
/// deliberately extended-length type 17 and breaks byte equality; escalating
/// the loop to a reset breaks the Established-state assertion.
#[tokio::test]
async fn legacy_as4_suffix_reaches_loop_detection_after_raw_bmp_tap() {
    const LOCAL_ASN: u32 = 4_200_000_001;
    let (mut session, mut rib_rx, mut bmp_rx) =
        make_test_session_with_rib_and_bmp(LOCAL_ASN, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    while bmp_rx.try_recv().is_ok() {}

    let mut negotiated = negotiated_session(65002, false);
    negotiated.four_octet_as = false;
    install_test_negotiated_session(&mut session, negotiated);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

    let seed = UpdateMessage::try_build(
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        false,
        false,
        Ipv4UnicastMode::Body,
    )
    .unwrap();
    let seed = rustbgpd_wire::encode_message(&Message::Update(seed)).unwrap();
    session.read_buf.buf.extend_from_slice(&seed);
    session.process_read_buffer().await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx.try_recv().expect("seed route reaches the RIB")
    else {
        panic!("expected seed RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(withdrawn.len(), 0);
    assert!(matches!(
        bmp_rx.try_recv(),
        Ok(BmpEvent::RouteMonitoring { .. })
    ));

    let mut attrs = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 2];
    attrs.extend_from_slice(&65002u16.to_be_bytes());
    attrs.extend_from_slice(&23456u16.to_be_bytes());
    // Valid but deliberately non-canonical: a 10-byte AS4_PATH value uses
    // the two-octet Extended Length field, so decode + re-encode changes it.
    attrs.extend_from_slice(&[0xD0, 17, 0, 10, 2, 2]);
    attrs.extend_from_slice(&65002u32.to_be_bytes());
    attrs.extend_from_slice(&LOCAL_ASN.to_be_bytes());
    attrs.extend_from_slice(&[0x40, 3, 4, 10, 0, 0, 2]);
    let mut nlri = Vec::new();
    rustbgpd_wire::nlri::encode_nlri(&[prefix], &mut nlri);
    let update = UpdateMessage {
        withdrawn_routes: Bytes::new(),
        path_attributes: Bytes::from(attrs),
        nlri: Bytes::from(nlri),
    };
    let encoded = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
    assert!(
        encoded.windows(4).any(|bytes| bytes == [0xD0, 17, 0, 10]),
        "fixture must carry non-canonical extended-length type 17"
    );
    session.read_buf.buf.extend_from_slice(&encoded);
    session.process_read_buffer().await;

    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("loop replacement must withdraw the installed route")
    else {
        panic!("expected loop-withdraw RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(
        withdrawn,
        vec![(Prefix::V4(prefix), 0)],
        "the reconstructed local ASN must withdraw the exact installed route"
    );
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::RouteMonitoring { update_pdu, .. } => {
            assert_eq!(
                update_pdu.as_ref(),
                encoded.as_ref(),
                "pre-policy BMP must retain the untouched legacy wire UPDATE"
            );
            assert!(
                update_pdu
                    .windows(4)
                    .any(|bytes| bytes == [0xD0, 17, 0, 10]),
                "BMP must retain the deliberately non-canonical type-17 header"
            );
        }
        other => panic!("expected BMP RouteMonitoring, got {other:?}"),
    }
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// RFC 4271 §5.1.5 requires a received eBGP `LOCAL_PREF` to be ignored,
/// while RFC 7854 pre-policy BMP reports the unprocessed wire UPDATE. Pin
/// both sides of that boundary together: the RIB route loses the attribute,
/// but BMP retains the byte-exact PDU that carried it.
#[tokio::test]
async fn ebgp_local_pref_is_ignored_after_pre_policy_bmp_tap() {
    let (mut session, mut rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.route_server_client = true;
    session.config.discard_path_attributes = Arc::from([4]);
    let negotiated = negotiated_session(65002, false);
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            PathAttribute::LocalPref(500),
            PathAttribute::Med(77),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    let encoded = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
    session.read_buf.buf.extend_from_slice(&encoded);
    session.process_read_buffer().await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(
        announced[0].local_pref_attr(),
        None,
        "peer-supplied eBGP LOCAL_PREF must not reach the RIB"
    );
    assert_eq!(
        announced[0].med_attr(),
        None,
        "configured MED discard must apply only after the raw BMP tap"
    );
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::RouteMonitoring { update_pdu, .. } => {
            assert_eq!(
                update_pdu.as_ref(),
                encoded.as_ref(),
                "pre-policy BMP must preserve the original wire LOCAL_PREF"
            );
        }
        other => panic!("expected BMP RouteMonitoring, got {other:?}"),
    }
}

/// Inbound EVPN UPDATE → BMP `RouteMonitoring` with byte-equal `update_pdu`.
///
/// The BMP emit site at `crates/transport/src/session/io.rs` has no AFI/SAFI
/// filter — every UPDATE flows to the collector with the raw wire bytes.
/// This regression test locks that behavior in: it negotiates L2VPN/EVPN,
/// pushes a Type 2 (MAC/IP) `MP_REACH_NLRI` UPDATE, and asserts that the
/// `BmpEvent::RouteMonitoring` carries the original encoded bytes
/// unchanged. A future refactor that quietly added a unicast-only family
/// gate would fail this test.
#[tokio::test]
async fn inbound_evpn_update_emits_bmp_route_monitoring() {
    use rustbgpd_wire::attribute::MpReachNlri;
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel,
        RouteDistinguisher,
    };
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::L2Vpn, Safi::Evpn)];
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    let evpn_route = EvpnRoute::MacIp(EvpnMacIp {
        rd: RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        mac: MacAddress([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01]),
        ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        label1: MplsLabel::new(100),
        label2: None,
    });
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![evpn_route],
            bgpls_announced: vec![],
            labeled_announced: vec![],
            vpn_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    ];
    let update = rustbgpd_wire::UpdateMessage::build(
        &[],
        &[],
        &attrs,
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    );
    let encoded = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
    session.read_buf.buf.extend_from_slice(&encoded);
    session.process_read_buffer().await;
    match bmp_rx.recv().await.unwrap() {
        BmpEvent::RouteMonitoring {
            peer_info,
            update_pdu,
        } => {
            assert_eq!(peer_info.peer_addr, session.peer_ip);
            assert_eq!(
                update_pdu.as_ref(),
                encoded.as_ref(),
                "BMP RouteMonitoring update_pdu must be byte-equal to the inbound \
                 EVPN UPDATE — collectors parse the inner MP_REACH_NLRI to \
                 discover AFI=25/SAFI=70"
            );
        }
        other => panic!("expected BMP RouteMonitoring, got {other:?}"),
    }
}

/// `PeerUp` builds the initial Adj-RIB-Out synchronously, so the RIB must
/// already know the peer's group when it evaluates export policy for that
/// first full-table dump. With the context sent afterwards the dump
/// escaped a group-scoped deny that every later update honored — on a
/// route server with group-scoped export filtering, a leak at session
/// establishment.
#[tokio::test]
async fn initial_table_dump_applies_peer_group_export_policy() {
    assert!(
        initial_dump_announcements(Some("rs-members"))
            .await
            .is_empty(),
        "initial dump to an rs-members peer must be filtered by the \
         group-scoped export deny, not just later updates"
    );
    // Control: the dump is not empty for some unrelated reason.
    assert_eq!(
        initial_dump_announcements(Some("transit")).await.len(),
        1,
        "a peer outside the denied group must still receive the initial dump"
    );
}

/// Outbound UPDATE → RFC 8671 rib-out BMP `RouteMonitoring`, byte-exact
/// with what went on the wire, remote peer identity preserved.
#[tokio::test]
async fn outbound_update_emits_rib_out_bmp_route_monitoring() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce = vec![make_route(100)].into();
    update.next_hop_override = vec![None].into();
    session.send_route_update(update);
    let wire = read_single_raw_bgp_message(&mut server).await;
    let pdu = expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    assert_eq!(
        pdu.as_ref(),
        &wire[..],
        "BMP rib-out PDU must be byte-exact with the transmitted UPDATE"
    );
}

/// Withdraws and End-of-RIB markers are UPDATEs through the same byte
/// funnel — both are tapped (`EoR` for free, no special-casing).
#[tokio::test]
async fn outbound_withdraw_and_eor_emit_rib_out_bmp() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.withdraw = vec![(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
        0,
    )];
    update.end_of_rib = vec![(Afi::Ipv4, Safi::Unicast)];
    session.send_route_update(update);
    // Wire order: withdraw UPDATE, then the 23-byte EoR UPDATE.
    let withdraw_wire = read_single_raw_bgp_message(&mut server).await;
    let eor_wire = read_single_raw_bgp_message(&mut server).await;
    assert_eq!(eor_wire.len(), 23, "IPv4 unicast EoR is the empty UPDATE");
    let withdraw_pdu = expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    let eor_pdu = expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    assert_eq!(withdraw_pdu.as_ref(), &withdraw_wire[..]);
    assert_eq!(eor_pdu.as_ref(), &eor_wire[..]);
}

/// The rib-out tap is off by default (`bmp_rib_out = false`), and even
/// when on it never taps non-UPDATE bulk traffic (ROUTE-REFRESH).
#[tokio::test]
async fn rib_out_tap_default_off_and_skips_non_update_messages() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    session.negotiated = Some(Arc::new(negotiated));
    // Default: bmp_rib_out is false — outbound UPDATE not tapped.
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce = vec![make_route(100)].into();
    update.next_hop_override = vec![None].into();
    session.send_route_update(update);
    let _ = read_single_raw_bgp_message(&mut server).await;
    assert!(
        bmp_rx.try_recv().is_err(),
        "rib-out tap must be off unless a collector monitors rib_out_post"
    );
    // Enabled: ROUTE-REFRESH goes through the same bulk channel but is
    // not route monitoring.
    session.config.bmp_rib_out = true;
    let mut refresh = empty_outbound_update();
    refresh.request_refresh_all_negotiated = true;
    session.send_route_update(refresh);
    let _ = read_single_raw_bgp_message(&mut server).await;
    assert!(
        bmp_rx.try_recv().is_err(),
        "non-UPDATE bulk messages must not be tapped"
    );
}

/// Outbound `VPNv4` UPDATE (SAFI 128) → rib-out BMP, byte-exact — the tap
/// sits below the family senders so `RD/label/MP_REACH` encoding is
/// mirrored exactly as transmitted.
#[tokio::test]
async fn outbound_vpn_update_emits_rib_out_bmp_byte_exact() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::MplsVpn)];
    session.negotiated = Some(Arc::new(negotiated));
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.vpn_announce = vec![make_vpn_rib_route(4093)].into();
    session.send_route_update(update);
    let wire = read_single_raw_bgp_message(&mut server).await;
    let pdu = expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    assert_eq!(pdu.as_ref(), &wire[..]);
}

/// Outbound EVPN UPDATE (AFI 25 / SAFI 70) → rib-out BMP, byte-exact.
#[tokio::test]
async fn outbound_evpn_update_emits_rib_out_bmp_byte_exact() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel,
        RouteDistinguisher,
    };
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::L2Vpn, Safi::Evpn)];
    session.negotiated = Some(Arc::new(negotiated));
    let evpn_route = rustbgpd_rib::EvpnRibRoute {
        route: EvpnRoute::MacIp(EvpnMacIp {
            rd: RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac: MacAddress([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01]),
            ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            label1: MplsLabel::new(100),
            label2: None,
        }),
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        link_local_next_hop: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        is_llgr_stale: false,
    };
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.evpn_announce = vec![evpn_route].into();
    session.send_route_update(update);
    let wire = read_single_raw_bgp_message(&mut server).await;
    let pdu = expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    assert_eq!(pdu.as_ref(), &wire[..]);
}

#[tokio::test]
async fn smet_bmp_preserves_inbound_and_post_policy_outbound_bytes() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::L2Vpn, Safi::Evpn)];
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    let key = make_smet_route(0xf2).key();
    for flags in [Some(0xf2), Some(0xfa), None] {
        let inbound = match flags {
            Some(flags) => smet_update(vec![make_smet_route(flags).route]),
            None => {
                session
                    .publish_export_profile()
                    .probe_withdrawal(ExportWithdrawal::Evpn(&key))
                    .unwrap()
                    .message
            }
        };
        let encoded = rustbgpd_wire::encode_message(&Message::Update(inbound)).unwrap();
        session.read_buf.buf.extend_from_slice(&encoded);
        session.process_read_buffer().await;
        let BmpEvent::RouteMonitoring {
            peer_info,
            update_pdu,
        } = bmp_rx.try_recv().unwrap()
        else {
            panic!("inbound BMP")
        };
        assert!(!peer_info.is_post_policy);
        assert_eq!(update_pdu.as_ref(), encoded.as_ref());

        let mut outbound = empty_outbound_update();
        outbound.exact_export_snapshot = Some(session.publish_export_profile());
        if let Some(flags) = flags {
            outbound.evpn_announce = vec![make_smet_route(flags)].into();
        } else {
            outbound.evpn_withdraw = vec![key];
        }
        session.send_route_update(outbound);
        let wire = read_single_raw_bgp_message(&mut server).await;
        let pdu = expect_rib_out_rm(bmp_rx.try_recv().unwrap());
        assert_eq!(pdu.as_ref(), &wire[..]);
        let message =
            rustbgpd_wire::decode_message(&mut Bytes::from(wire), rustbgpd_wire::MAX_MESSAGE_LEN)
                .unwrap();
        let Message::Update(update) = message else {
            panic!("outbound UPDATE")
        };
        let decoded = update.parse_revised(true, false, false, &[]).unwrap();
        assert_eq!(decoded.malformed.len(), 0);
        let route = decoded
            .update
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                PathAttribute::MpReachNlri(mp) => mp.evpn_announced.first(),
                PathAttribute::MpUnreachNlri(mp) => mp.evpn_withdrawn.first(),
                _ => None,
            })
            .unwrap();
        let EvpnRoute::Smet(smet) = route else {
            panic!("SMET")
        };
        assert_eq!(smet.flags, flags.unwrap_or(0));
        assert_eq!(route.key(), key);
    }
}

/// The rib-out tap keeps the non-blocking posture: a full BMP event
/// channel drops the event and bumps `bmp_source_drops_total` — it
/// never blocks or tears down the session. But the drop is no longer
/// silent: the UPDATE did reach the wire, so the session latches the
/// divergence for the forced peer-state reset (see
/// `bmp_channel_full_after_wire_send_forces_peer_state_reset`).
#[tokio::test]
async fn rib_out_tap_full_channel_increments_source_drop_counter() {
    let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    // The helper's BMP channel holds 16 events; never drain it. The
    // 17th tapped UPDATE hits Full and must count a source drop.
    for _ in 0..17 {
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(session.publish_export_profile());
        update.announce = vec![make_route(100)].into();
        update.next_hop_override = vec![None].into();
        session.send_route_update(update);
    }
    let drops: u64 = session
        .metrics
        .registry()
        .gather()
        .iter()
        .filter(|f| f.name() == "bmp_source_drops_total")
        .flat_map(|f| f.get_metric().iter())
        .map(|m| {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "Prometheus counters are monotonic non-negative integers exposed as f64"
            )]
            let v = m.get_counter().get_value() as u64;
            v
        })
        .sum();
    assert_eq!(drops, 1, "17th event over a 16-deep channel drops once");
    assert!(
        session.writer_bulk_tx.is_some(),
        "a BMP-side drop must never tear down the BGP session"
    );
    assert!(
        session.bmp_stream_diverged,
        "a dropped rib-out RouteMonitoring must latch the divergence"
    );
    assert_eq!(session.metrics.bmp_stream_diverged(&session.peer_label), 1);
    assert!(
        session.bmp_repair_timer.is_some(),
        "the bounded-latency repair timer must be armed"
    );
}

/// Outbound-writer saturation ordering: the UPDATE that failed to
/// enqueue is never mirrored to BMP (RFC 8671 mirrors what was actually
/// sent), and the saturation teardown ends in a BMP `PeerDown` ordered
/// after the last mirrored `RouteMonitoring` on the same channel — a
/// collector sees an explicit resync signal (discard peer state; the
/// re-established session re-floods), never a silent gap.
#[tokio::test]
async fn writer_saturation_orders_bmp_peer_down_after_last_mirrored_update() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    match bmp_rx.try_recv().unwrap() {
        BmpEvent::PeerUp { .. } => {}
        other => panic!("expected BMP PeerUp, got {other:?}"),
    }
    // The first UPDATE fills this stand-in writer and is mirrored. The
    // second waits for room, then the admission deadline tears it down.
    let (bulk_tx, _bulk_rx) = mpsc::channel(1);
    session.writer_bulk_tx = Some(bulk_tx);
    for lp in [100, 200] {
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(session.publish_export_profile());
        update.announce = vec![make_route(lp)].into();
        update.next_hop_override = vec![None].into();
        session.handle_outbound_route_update(update).await;
    }
    assert!(session.pending_outbound.is_some());
    assert!(session.writer_bulk_tx.is_some(), "capacity pressure waits");
    session.expire_outbound_admission();
    assert!(
        session.writer_bulk_tx.is_none(),
        "the admission deadline must trigger the saturation teardown"
    );
    // Run-loop follow-through: the writer exit surfaces as a TCP
    // disconnect and drives the FSM out of Established.
    session.drive_fsm(Event::TcpConnectionFails).await;
    assert_ne!(session.fsm.state(), SessionState::Established);
    // BMP stream order: the mirrored UPDATE, then PeerDown. Nothing
    // for the UPDATE that never reached the wire.
    let _mirrored = expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    match bmp_rx.try_recv().unwrap() {
        BmpEvent::PeerDown { reason, .. } => match reason {
            PeerDownReason::LocalNotification(pdu) => {
                // 19-byte header, then code 6 (Cease) / subcode 8
                // (Out of Resources).
                assert_eq!(&pdu[19..21], &[6, 8], "Cease/8 NOTIFICATION PDU");
            }
            other => panic!("expected reason 1 (local NOTIFICATION), got {other:?}"),
        },
        other => panic!("expected BMP PeerDown after the last mirrored RM, got {other:?}"),
    }
    assert!(
        bmp_rx.try_recv().is_err(),
        "no RouteMonitoring may be emitted for the UPDATE that never reached the wire"
    );
}

/// The inverse saturation case — the wire send succeeded but the BMP
/// channel was full: the divergence is repaired by forcing a synthetic
/// PeerDown/PeerUp pair (RFC 7854 peer-state reset) ahead of the next
/// emission, so collectors detect the reset instead of keeping a
/// silently incomplete Adj-RIB-Out view forever.
#[tokio::test]
async fn bmp_channel_full_after_wire_send_forces_peer_state_reset() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_out = true;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    session.local_open_pdu = Some(Bytes::from_static(&[1, 2, 3]));
    session.remote_open_pdu = Some(Bytes::from_static(&[4, 5, 6]));
    session.bmp_epoch = Some(Arc::default());
    // 16 mirrored UPDATEs fill the channel; the 17th reaches the wire
    // but its RouteMonitoring is dropped → divergence latched.
    for _ in 0..17 {
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(session.publish_export_profile());
        update.announce = vec![make_route(100)].into();
        update.next_hop_override = vec![None].into();
        session.send_route_update(update);
    }
    assert!(session.bmp_stream_diverged);
    for _ in 0..16 {
        expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    }
    // Next emission repairs the stream first: PeerDown, PeerUp, then
    // the new RouteMonitoring — in that order, on the same channel.
    let mut update = empty_outbound_update();
    update.exact_export_snapshot = Some(session.publish_export_profile());
    update.announce = vec![make_route(300)].into();
    update.next_hop_override = vec![None].into();
    session.send_route_update(update);
    assert!(!session.bmp_stream_diverged, "repair must clear the latch");
    assert_eq!(session.metrics.bmp_stream_diverged(&session.peer_label), 0);
    assert!(session.bmp_repair_timer.is_none());
    match bmp_rx.try_recv().unwrap() {
        BmpEvent::PeerDown { reason, .. } => assert!(
            matches!(reason, PeerDownReason::LocalNoNotification(0)),
            "synthetic reset uses reason 2 with FSM event code 0, got {reason:?}"
        ),
        other => panic!("expected synthetic BMP PeerDown, got {other:?}"),
    }
    match bmp_rx.try_recv().unwrap() {
        BmpEvent::PeerUp { local_open, .. } => {
            assert_eq!(local_open.as_ref(), &[1, 2, 3], "cached OPEN replayed");
        }
        other => panic!("expected synthetic BMP PeerUp, got {other:?}"),
    }
    expect_rib_out_rm(bmp_rx.try_recv().unwrap());
    assert!(bmp_rx.try_recv().is_err());
}

/// A session that goes quiet right after the drop is repaired from the
/// run loop's `bmp_repair_timer` arm instead of waiting for its next
/// UPDATE: retry re-arms while the channel is saturated and emits the
/// PeerDown/PeerUp reset once it drains.
#[tokio::test]
async fn bmp_repair_timer_retries_until_channel_drains() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.bmp_epoch = Some(Arc::default());
    // Fill the 16-deep channel, then latch divergence with one more RM.
    let tx = session.bmp_tx.clone().unwrap();
    for _ in 0..16 {
        tx.try_send(BmpEvent::StatsReport {
            peer_info: session.build_bmp_peer_info(),
            adj_rib_in_routes: Some(0),
            rfc9972_adj_rib_in_pre: None,
            rfc9972_adj_rib_in_post_total: None,
            rfc9972_adj_rib_in_post: None,
            rfc9972_policy_rejects: None,
            rfc9972_rpki_adj_rib_in_post: None,
            adj_rib_out_post: None,
        })
        .unwrap();
    }
    session.emit_bmp_event(BmpEvent::RouteMonitoring {
        peer_info: session.build_bmp_peer_info(),
        update_pdu: Bytes::from_static(&[0xde, 0xad]),
    });
    assert!(session.bmp_stream_diverged);
    // Channel still full: the retry must keep the latch and re-arm.
    session.bmp_repair_timer = None;
    session.retry_bmp_stream_repair();
    assert!(session.bmp_stream_diverged);
    assert!(session.bmp_repair_timer.is_some(), "retry must re-arm");
    // Drain, then retry succeeds.
    for _ in 0..16 {
        bmp_rx.try_recv().unwrap();
    }
    session.retry_bmp_stream_repair();
    assert!(!session.bmp_stream_diverged);
    assert!(session.bmp_repair_timer.is_none());
    assert!(matches!(
        bmp_rx.try_recv().unwrap(),
        BmpEvent::PeerDown { .. }
    ));
    assert!(matches!(
        bmp_rx.try_recv().unwrap(),
        BmpEvent::PeerUp { .. }
    ));
}

/// `PeerDown` is never lost to a full BMP channel while the session lives:
/// it is delivered once the channel drains, rather than dropping the one
/// signal that tells collectors to discard the peer's state.
#[tokio::test]
async fn bmp_peer_down_survives_full_channel() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.established_at = Some(tokio::time::Instant::now());
    session.bmp_epoch = Some(Arc::default());
    session.last_down_reason = Some(PeerDownReason::RemoteNoNotification);
    let tx = session.bmp_tx.clone().unwrap();
    for _ in 0..16 {
        tx.try_send(BmpEvent::StatsReport {
            peer_info: session.build_bmp_peer_info(),
            adj_rib_in_routes: Some(0),
            rfc9972_adj_rib_in_pre: None,
            rfc9972_adj_rib_in_post_total: None,
            rfc9972_adj_rib_in_post: None,
            rfc9972_policy_rejects: None,
            rfc9972_rpki_adj_rib_in_post: None,
            adj_rib_out_post: None,
        })
        .unwrap();
    }
    // Consumer (the BmpManager stand-in) drains concurrently; the
    // awaited PeerDown send completes once space frees up.
    let drain = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        while let Some(event) = bmp_rx.recv().await {
            if matches!(event, BmpEvent::PeerDown { .. }) {
                return true;
            }
        }
        false
    });
    session.execute_actions(vec![Action::SessionDown]).await;
    session.settle_bmp_peer_down().await;
    drop(session);
    assert!(
        drain.await.unwrap(),
        "PeerDown must be delivered even when the channel was full"
    );
}

/// A close from Established never waits on a full BMP channel: Stop and
/// BFD-down finish while the channel stays full. Once it drains, the
/// collector sees the peer's earlier Route Monitoring, then its Peer Down,
/// then the next Peer Up.
#[tokio::test(start_paused = true)]
async fn established_close_does_not_wait_on_a_full_bmp_channel() {
    for close in [PeerCommand::disable(None), PeerCommand::BfdDown] {
        let label = format!("{close:?}");
        let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        while bmp_rx.try_recv().is_ok() {}
        let tx = session.bmp_tx.clone().unwrap();
        for index in 0..tx.max_capacity() {
            session.emit_bmp_event(BmpEvent::RouteMonitoring {
                peer_info: session.build_bmp_peer_info(),
                update_pdu: Bytes::from(index.to_be_bytes().to_vec()),
            });
        }
        assert_eq!(tx.capacity(), 0, "{label}: the channel is held full");
        assert!(!session.bmp_stream_diverged, "{label}: nothing was dropped");

        let closed = tokio::time::timeout(Duration::from_secs(1), session.handle_command(close))
            .await
            .unwrap_or_else(|_| panic!("{label}: the close waited on the BMP channel"));
        assert_eq!(closed, ControlFlow::Continue(()), "{label}");
        assert_ne!(session.fsm.state(), SessionState::Established, "{label}");

        // The collector drains; the next Peer Up queues behind the Peer Down.
        session.start_bmp_stream();
        let mut events = Vec::new();
        for _ in 0..=tx.max_capacity() {
            events.push(bmp_rx.recv().await.unwrap());
        }
        session.retry_bmp_stream_repair();
        events.push(bmp_rx.try_recv().unwrap());
        for (index, event) in events[..tx.max_capacity()].iter().enumerate() {
            match event {
                BmpEvent::RouteMonitoring { update_pdu, .. } => {
                    assert_eq!(update_pdu.as_ref(), index.to_be_bytes(), "{label}");
                }
                other => panic!("{label}: expected Route Monitoring {index}, got {other:?}"),
            }
        }
        assert!(
            matches!(events[tx.max_capacity()], BmpEvent::PeerDown { .. }),
            "{label}: Peer Down follows the peer's Route Monitoring: {events:?}"
        );
        assert!(
            matches!(events[tx.max_capacity() + 1], BmpEvent::PeerUp { .. }),
            "{label}: the next Peer Up follows the Peer Down: {events:?}"
        );
        assert!(bmp_rx.try_recv().is_err(), "{label}");
    }
}

/// A Peer Up emitted before the task holding a handed-off Peer Down has run
/// still reaches the collector after that Peer Down.
#[tokio::test]
async fn a_peer_up_follows_a_handed_off_peer_down() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let tx = session.bmp_tx.clone().unwrap();
    for _ in 0..tx.max_capacity() {
        session.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(&[0xde, 0xad]),
        });
    }
    // Free one slot without yielding to the hand-off task. Peer Up
    // must not take it before the older Down has even started.
    let peer_down = BmpEvent::PeerDown {
        peer_info: session.build_bmp_peer_info(),
        reason: PeerDownReason::RemoteNoNotification,
    };
    session.hand_off_peer_down(tx.clone(), peer_down);
    assert!(
        session.bmp_peer_down_handoff.is_some(),
        "the channel was full"
    );
    let mut events = Vec::new();
    events.push(bmp_rx.try_recv().unwrap());
    session.start_bmp_stream();
    assert_eq!(tx.capacity(), 1, "the old Down has not run yet");
    for _ in 0..tx.max_capacity() {
        events.push(bmp_rx.recv().await.unwrap());
    }
    session.retry_bmp_stream_repair();
    events.push(bmp_rx.try_recv().unwrap());
    assert!(
        matches!(events[tx.max_capacity()], BmpEvent::PeerDown { .. })
            && matches!(events[tx.max_capacity() + 1], BmpEvent::PeerUp { .. }),
        "Peer Down, then Peer Up: {:?}",
        &events[tx.max_capacity()..]
    );
}

/// A session that hands off its Peer Down on a full BMP channel ends its
/// task only once that Peer Down is in the channel. The BMP manager's
/// shutdown drain, which takes only what is already queued, finds it, and a
/// successor session sharing the sender, started after the join, queues its
/// Peer Up behind it.
#[tokio::test(start_paused = true)]
async fn the_session_task_ends_after_its_handed_off_peer_down() {
    let (mut old, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    old.test_install_stream(client);
    establish_test_session(&mut old, 65002).await;
    while bmp_rx.try_recv().is_ok() {}
    let tx = old.bmp_tx.clone().unwrap();
    for _ in 0..tx.max_capacity() {
        old.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: old.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(&[0xde, 0xad]),
        });
    }
    assert_eq!(
        old.handle_command(PeerCommand::disable(None)).await,
        ControlFlow::Continue(())
    );
    assert!(old.bmp_peer_down_handoff.is_some(), "the channel was full");
    let (commands, receiver) = mpsc::channel(1);
    old.commands = receiver;
    commands.try_send(PeerCommand::Shutdown).unwrap();
    // The collector starts draining only once the old task has nothing else
    // to do (paused time), so the task cannot end on a Peer Down that some
    // other wait happened to let through.
    let mut events = Vec::new();
    {
        let run = old.run();
        tokio::pin!(run);
        let drain_later = tokio::time::sleep(Duration::from_secs(3600));
        tokio::pin!(drain_later);
        let mut draining = false;
        loop {
            tokio::select! {
                biased;
                result = &mut run => {
                    result.unwrap();
                    break;
                }
                () = &mut drain_later, if !draining => draining = true,
                Some(event) = bmp_rx.recv(), if draining => events.push(event),
            }
        }
    }
    drop(old);
    // The manager's shutdown drain: what is queued now, without waiting.
    while let Ok(event) = bmp_rx.try_recv() {
        events.push(event);
    }
    let peer_down = events
        .iter()
        .position(|event| matches!(event, BmpEvent::PeerDown { .. }));
    assert_eq!(
        peer_down,
        Some(tx.max_capacity()),
        "Peer Down is queued, after the Route Monitoring, when the task ends: {events:?}"
    );

    let (mut successor, _successor_rib_rx, _successor_bmp_rx) =
        make_test_session_with_rib_and_bmp(65001, 65002);
    successor.bmp_tx = Some(tx);
    successor.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    successor.start_bmp_stream();
    assert!(
        matches!(bmp_rx.try_recv(), Ok(BmpEvent::PeerUp { .. })),
        "the successor's Peer Up follows"
    );
}

/// A session dropped while its Peer Down still waits for BMP room (an
/// abort, or a spent shutdown budget) abandons it and counts the drop, so a
/// late Peer Down can never follow a successor's Peer Up.
#[tokio::test]
async fn a_dropped_session_abandons_its_waiting_peer_down() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let tx = session.bmp_tx.clone().unwrap();
    for _ in 0..tx.max_capacity() {
        session.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(&[0xde, 0xad]),
        });
    }
    let peer_down = BmpEvent::PeerDown {
        peer_info: session.build_bmp_peer_info(),
        reason: PeerDownReason::RemoteNoNotification,
    };
    session.hand_off_peer_down(tx.clone(), peer_down);
    let metrics = session.metrics.clone();
    drop(session);
    for _ in 0..tx.max_capacity() {
        assert!(matches!(
            bmp_rx.recv().await,
            Some(BmpEvent::RouteMonitoring { .. })
        ));
        // A live hand-off task would take the freed slot here.
        tokio::task::yield_now().await;
    }
    assert!(bmp_rx.try_recv().is_err(), "the Peer Down was abandoned");
    let drops = counter_samples(&metrics, "bmp_source_drops_total");
    assert!(
        drops.iter().any(|(labels, value)| {
            labels.get("reason").map(String::as_str) == Some("channel_full")
                && (*value - 1.0).abs() < f64::EPSILON
        }),
        "{drops:?}"
    );
}

/// A hand-off that already delivered its Peer Down is not abandoned when
/// the session is dropped without settling: nothing is counted, and the
/// collector sees exactly one Peer Down.
#[tokio::test]
async fn a_dropped_session_with_a_delivered_peer_down_abandons_nothing() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let tx = session.bmp_tx.clone().unwrap();
    for _ in 0..tx.max_capacity() {
        session.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: session.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(&[0xde, 0xad]),
        });
    }
    let peer_down = BmpEvent::PeerDown {
        peer_info: session.build_bmp_peer_info(),
        reason: PeerDownReason::RemoteNoNotification,
    };
    session.hand_off_peer_down(tx.clone(), peer_down);
    let mut events = Vec::new();
    while !session
        .bmp_peer_down_handoff
        .as_ref()
        .is_some_and(tokio::task::JoinHandle::is_finished)
    {
        if let Ok(event) = bmp_rx.try_recv() {
            events.push(event);
        }
        tokio::task::yield_now().await;
    }
    let metrics = session.metrics.clone();
    drop(session);
    while let Ok(event) = bmp_rx.try_recv() {
        events.push(event);
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, BmpEvent::PeerDown { .. }))
            .count(),
        1
    );
    let drops = counter_samples(&metrics, "bmp_source_drops_total");
    assert!(
        !drops.iter().any(|(labels, value)| {
            labels.get("reason").map(String::as_str) == Some("channel_full") && *value > 0.0
        }),
        "a delivered Peer Down is not counted as abandoned: {drops:?}"
    );
}

/// A session dropped after a Peer Up the collectors saw, by an abort or by a
/// panic that unwinds through it, emits the BMP Peer Down that
/// `SessionDown` never did, behind the Route Monitoring it already queued:
/// the teardown reason it latched, else reason 2 with FSM event code 0. A
/// session that went down first, or whose Peer Up never reached the
/// channel, emits none.
/// Mutation-red: without the drop-time Peer Down the collector keeps the
/// peer up; closing the epoch on every drop sends a second Peer Down; a
/// fixed reason drops the latched automatic stop; keying on
/// `established_at` sends a Peer Down for a peer the collectors never saw.
#[tokio::test]
async fn a_session_dropped_while_established_emits_bmp_peer_down() {
    async fn established() -> (
        PeerSession,
        mpsc::Receiver<RibUpdate>,
        mpsc::Receiver<BmpEvent>,
        TcpStream,
    ) {
        let (mut session, rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
        let (client, server) = connected_stream_pair().await;
        session.test_install_stream(client);
        session
            .execute_actions(vec![Action::SessionEstablished(Box::new(
                negotiated_session(65002, false),
            ))])
            .await;
        assert!(matches!(bmp_rx.try_recv(), Ok(BmpEvent::PeerUp { .. })));
        (session, rib_rx, bmp_rx, server)
    }
    let events = |bmp_rx: &mut mpsc::Receiver<BmpEvent>| {
        std::iter::from_fn(|| bmp_rx.try_recv().ok())
            .map(|event| match event {
                BmpEvent::RouteMonitoring { .. } => "RouteMonitoring",
                BmpEvent::PeerDown {
                    reason: PeerDownReason::LocalNoNotification(0),
                    ..
                } => "PeerDown(local, no notification)",
                BmpEvent::PeerDown {
                    reason: PeerDownReason::LocalNoNotification(AUTOMATIC_STOP_FSM_EVENT),
                    ..
                } => "PeerDown(local, automatic stop)",
                BmpEvent::PeerDown { .. } => "PeerDown(other)",
                _ => "other",
            })
            .collect::<Vec<_>>()
    };

    let (mut aborted, _rib_rx, mut bmp_rx, _server) = established().await;
    aborted.emit_bmp_event(BmpEvent::RouteMonitoring {
        peer_info: aborted.build_bmp_peer_info(),
        update_pdu: Bytes::from_static(&[0xde, 0xad]),
    });
    drop(aborted);
    assert_eq!(
        events(&mut bmp_rx),
        ["RouteMonitoring", "PeerDown(local, no notification)"]
    );

    let (panicked, _rib_rx, mut bmp_rx, _server) = established().await;
    let task = tokio::spawn(async move {
        let _session = panicked;
        panic!("session task panicked");
    });
    assert!(task.await.unwrap_err().is_panic());
    assert_eq!(events(&mut bmp_rx), ["PeerDown(local, no notification)"]);

    // Latched as `fail_connection_locally` does before it awaits the
    // connection's abort.
    let (mut failing, _rib_rx, mut bmp_rx, _server) = established().await;
    failing.last_down_reason = Some(PeerDownReason::LocalNoNotification(
        AUTOMATIC_STOP_FSM_EVENT,
    ));
    drop(failing);
    assert_eq!(events(&mut bmp_rx), ["PeerDown(local, automatic stop)"]);

    let (mut closed, _rib_rx, mut bmp_rx, _server) = established().await;
    closed.last_down_reason = Some(PeerDownReason::RemoteNoNotification);
    closed.execute_actions(vec![Action::SessionDown]).await;
    drop(closed);
    assert_eq!(events(&mut bmp_rx), ["PeerDown(other)"]);

    // Aborted while its Peer Up waits for BMP room: the collectors never
    // saw the peer come up.
    let (mut unseen, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    unseen.test_install_stream(client);
    let tx = unseen.bmp_tx.clone().unwrap();
    for _ in 0..tx.max_capacity() {
        unseen.emit_bmp_event(BmpEvent::RouteMonitoring {
            peer_info: unseen.build_bmp_peer_info(),
            update_pdu: Bytes::from_static(&[0xde, 0xad]),
        });
    }
    unseen
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65002, false),
        ))])
        .await;
    assert!(unseen.established_at.is_some());
    let metrics = unseen.metrics.clone();
    let label = unseen.peer_label.clone();
    assert_eq!(metrics.bmp_stream_diverged(&label), 1);
    // Room again, so a Peer Down the drop owed would be delivered.
    assert_eq!(
        events(&mut bmp_rx),
        vec!["RouteMonitoring"; tx.max_capacity()]
    );
    drop(unseen);
    assert_eq!(events(&mut bmp_rx), Vec::<&str>::new());
    assert_eq!(metrics.bmp_stream_diverged(&label), 0);
    let dropped = counter_value(&metrics, "bmp_source_drops_total", &label);
    assert!((dropped - 1.0).abs() < f64::EPSILON);
}

/// LAN-200: a TCP disconnect abandons any pending BMP divergence repair.
/// Otherwise the run loop's `bmp_repair_timer` arm could fire after the
/// socket died and emit a synthetic `PeerDown`/`PeerUp` for a dead session
/// — which the reconnect would then stack a real `PeerUp` on top of.
#[tokio::test]
async fn tcp_disconnect_clears_bmp_repair_latch() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    session.tcp_ao_info = Some(crate::TcpAoInfoSnapshot {
        has_current_key: true,
        has_rnext_key: true,
        ao_required: true,
        accept_icmps: false,
        current_key: 7,
        rnext_key: 9,
        pkt_good: 12,
        pkt_bad: 0,
        pkt_key_not_found: 0,
        pkt_ao_required: 0,
        pkt_dropped_icmp: 0,
        keys: Vec::new(),
    });
    // Latch divergence + arm the repair timer via a dropped RM on a full
    // channel.
    let tx = session.bmp_tx.clone().unwrap();
    for _ in 0..16 {
        tx.try_send(BmpEvent::StatsReport {
            peer_info: session.build_bmp_peer_info(),
            adj_rib_in_routes: Some(0),
            rfc9972_adj_rib_in_pre: None,
            rfc9972_adj_rib_in_post_total: None,
            rfc9972_adj_rib_in_post: None,
            rfc9972_policy_rejects: None,
            rfc9972_rpki_adj_rib_in_post: None,
            adj_rib_out_post: None,
        })
        .unwrap();
    }
    session.emit_bmp_event(BmpEvent::RouteMonitoring {
        peer_info: session.build_bmp_peer_info(),
        update_pdu: Bytes::from_static(&[0xde, 0xad]),
    });
    assert!(session.bmp_stream_diverged);
    assert_eq!(session.metrics.bmp_stream_diverged(&session.peer_label), 1);
    assert!(session.bmp_repair_timer.is_some());
    // Drain so a stray repair *could* succeed if it fired.
    for _ in 0..16 {
        bmp_rx.try_recv().unwrap();
    }
    // TCP disconnect must abandon the repair outright.
    session.handle_tcp_disconnect();
    assert!(session.tcp_ao_info.is_none(), "disconnect clears AO health");
    assert!(
        !session.bmp_stream_diverged,
        "disconnect clears the divergence latch"
    );
    assert_eq!(session.metrics.bmp_stream_diverged(&session.peer_label), 0);
    assert!(
        session.bmp_repair_timer.is_none(),
        "disconnect disarms the repair timer"
    );
    // A late repair-timer fire on the dead session must emit nothing.
    session.retry_bmp_stream_repair();
    assert!(
        bmp_rx.try_recv().is_err(),
        "no synthetic PeerDown/PeerUp for a dead session"
    );
}

/// Once the synthetic Down was admitted, a single slot suffices for Up.
#[tokio::test]
async fn partial_repair_retries_only_the_missing_peer_up() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let tx = session.bmp_tx.clone().unwrap();
    session.bmp_epoch = Some(Arc::default());
    // Leave exactly one free slot in the 16-deep channel: PeerDown will
    // enqueue, the following PeerUp hits Full.
    for _ in 0..15 {
        tx.try_send(BmpEvent::StatsReport {
            peer_info: session.build_bmp_peer_info(),
            adj_rib_in_routes: Some(0),
            rfc9972_adj_rib_in_pre: None,
            rfc9972_adj_rib_in_post_total: None,
            rfc9972_adj_rib_in_post: None,
            rfc9972_policy_rejects: None,
            rfc9972_rpki_adj_rib_in_post: None,
            adj_rib_out_post: None,
        })
        .unwrap();
    }
    session.bmp_stream_diverged = true;
    // Partial attempt: PeerDown enqueues, PeerUp returns Full → incomplete.
    assert!(
        !session.repair_bmp_stream(&tx),
        "PeerUp Full leaves the repair incomplete"
    );
    assert!(
        session.bmp_stream_diverged,
        "latch stays set after a partial attempt"
    );
    // Drain the 15 fillers; the 16th queued item is the partial PeerDown.
    for _ in 0..15 {
        assert!(matches!(
            bmp_rx.try_recv().unwrap(),
            BmpEvent::StatsReport { .. }
        ));
    }
    assert!(
        matches!(bmp_rx.try_recv().unwrap(), BmpEvent::PeerDown { .. }),
        "partial attempt enqueued a PeerDown"
    );
    let _held = tx.reserve_many(tx.max_capacity() - 1).await.unwrap();
    assert!(session.repair_bmp_stream(&tx));
    assert!(!session.bmp_stream_diverged);
    assert!(matches!(
        bmp_rx.try_recv().unwrap(),
        BmpEvent::PeerUp { .. }
    ));
    assert!(
        bmp_rx.try_recv().is_err(),
        "the completed reset ends in exactly one PeerUp"
    );
}

/// A copy lost while the RIB may already be sending replay rows ends the
/// replay, and no ordinary End-of-RIB may pass for its end: the collector
/// would take an incomplete view for a complete one.
#[tokio::test]
async fn a_lost_bmp_copy_cancels_the_running_replay() {
    let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (full, _full_rx) = mpsc::channel(1);
    session.bmp_tx = Some(full.clone());
    let (token, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_mins(1));
    let (_admit, admitted) = oneshot::channel();
    let mut replay = super::replay::pending(&session, Arc::clone(&token));
    replay.scheduling = Some(crate::session::replay::Scheduling::Rib(admitted));
    session.pending_replay = Some(replay);
    let mut peer_info = session.build_bmp_peer_info();
    peer_info.is_rib_out = true;
    full.try_send(BmpEvent::PeerDown {
        peer_info: peer_info.clone(),
        reason: PeerDownReason::RemoteNoNotification,
    })
    .unwrap();
    session.emit_bmp_event(BmpEvent::RouteMonitoring {
        peer_info,
        update_pdu: Bytes::from(vec![0_u8; rustbgpd_wire::constants::HEADER_LEN + 4]),
    });
    assert!(session.pending_replay.is_none());
    assert!(!token.is_valid());
    assert!(session.replay_eor_suppressed);
}

/// BMP Peer Up carries the session's `local_asn` in its sent OPEN PDU, not `global_asn`.
#[tokio::test]
async fn bmp_peer_up_sent_open_carries_session_local_asn() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.peer = session.config.peer.clone().with_local_asn(65100);
    let mut fsm = rustbgpd_fsm::Session::new(session.config.peer.clone());
    let _ = fsm.handle_event(rustbgpd_fsm::Event::ManualStart);
    let local_open = fsm
        .handle_event(rustbgpd_fsm::Event::TcpConnectionConfirmed)
        .into_iter()
        .find_map(|a| match a {
            rustbgpd_fsm::Action::SendOpen(o) => Some(o),
            _ => None,
        })
        .unwrap();
    let remote_open = rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: 65002,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            rustbgpd_wire::Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            rustbgpd_wire::Capability::FourOctetAs { asn: 65002 },
        ],
    };
    let mut sent_buf = bytes::BytesMut::new();
    local_open.encode(&mut sent_buf).unwrap();
    let mut recv_buf = bytes::BytesMut::new();
    remote_open.encode(&mut recv_buf).unwrap();
    session.local_open_pdu = Some(sent_buf.freeze());
    session.remote_open_pdu = Some(recv_buf.freeze());
    let negotiated = negotiated_session(65002, false);
    install_test_negotiated_session(&mut session, negotiated);

    let event = session.build_bmp_peer_up_event();
    session.emit_bmp_event(event);
    let BmpEvent::PeerUp { local_open, .. } = bmp_rx.try_recv().unwrap() else {
        panic!("expected BMP PeerUp event");
    };
    let mut body = local_open.slice(rustbgpd_wire::constants::HEADER_LEN..);
    let body_len = body.len();
    let decoded = rustbgpd_wire::OpenMessage::decode(&mut body, body_len).unwrap();
    assert_eq!(decoded.my_as, 65100);
    assert!(
        decoded
            .capabilities
            .contains(&rustbgpd_wire::Capability::FourOctetAs { asn: 65100 }),
        "BMP Peer Up sent OPEN must advertise session local_asn"
    );
}

/// A transport task can redial while the RIB is processing the first
/// connection. Queue its last announcement behind the second Peer Up.
#[tokio::test]
async fn post_policy_redial_rejects_the_previous_connections_last_route() {
    use super::pre_established::{plain_open, to_open_confirm};
    use rustbgpd_bmp::{BmpControlEvent, BmpManager, BmpMonitorFilter, BmpVersion};

    let (mut session, _rib, mut events) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.session_identity = crate::SessionIdentity::primary(17);
    session.config.bmp_rib_in_post = true;
    let _first = to_open_confirm(&mut session, plain_open()).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    let BmpEvent::PeerUp {
        connection_id: old,
        peer_info,
        ..
    } = events.try_recv().unwrap()
    else {
        panic!("expected first Peer Up");
    };
    session.drive_fsm(Event::TcpConnectionFails).await;
    assert!(matches!(events.try_recv(), Ok(BmpEvent::PeerDown { .. })));
    let _second = to_open_confirm(&mut session, plain_open()).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    let tx = session.bmp_tx.clone().unwrap();
    let (control, controls) = mpsc::channel(2);
    let address = "127.0.0.1:11019".parse().unwrap();
    let filter = BmpMonitorFilter {
        rib_in_post: true,
        ..BmpMonitorFilter::default()
    };
    let (dump_tx, mut dumps) = mpsc::channel(1);
    let manager = BmpManager::new(
        events,
        controls,
        vec![(address, filter, BmpVersion::V3)],
        session.metrics.clone(),
    );
    let task = tokio::spawn(manager.with_rib_in_post(dump_tx).run());
    drop(tx.reserve_many(tx.max_capacity()).await.unwrap());
    let (sender, mut rows) = mpsc::channel(8);
    let (bootstrap, reply) = oneshot::channel();
    control
        .send(BmpControlEvent::CollectorConnected {
            collector_id: 0,
            collector_addr: address,
            sender,
            bootstrap,
        })
        .await
        .unwrap();
    let up = reply.await.unwrap();
    assert_eq!(up.messages.len(), 1);
    control
        .send(BmpControlEvent::CollectorBootstrapComplete {
            collector_id: 0,
            generation: up.generation,
        })
        .await
        .unwrap();
    let table = tokio::time::timeout(Duration::from_secs(2), dumps.recv())
        .await
        .unwrap()
        .unwrap();
    tx.send(BmpEvent::RibInPostRouteMonitoring {
        neighbor: peer_info.neighbor,
        connection_id: old,
        update_pdu: sample_update_message().freeze(),
        timestamp: std::time::SystemTime::now(),
    })
    .await
    .unwrap();
    drop(tx.reserve_many(tx.max_capacity()).await.unwrap());
    table
        .reply
        .send(rustbgpd_bmp::BmpPostDumpChunk {
            messages: Vec::new(),
            next: None,
            retry: false,
        })
        .unwrap();
    tx.send(BmpEvent::RibInPostRouteMonitoring {
        neighbor: peer_info.neighbor,
        connection_id: table.connections[0],
        update_pdu: Bytes::from_static(&[0x42; 23]),
        timestamp: std::time::SystemTime::now(),
    })
    .await
    .unwrap();
    let next = tokio::time::timeout(Duration::from_secs(2), rows.recv())
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert_eq!(&next[48..], &[0x42; 23], "old route leaked across redial");
}

#[tokio::test]
async fn inactive_bmp_replay_and_reader_fit_the_original_session_slot() {
    use crate::session::replay::PendingReplay;
    let (session, _) = make_test_session_with_rib(65001, 65002);
    assert!(session.pending_replay.is_none() && session.bmp_pre_commands.is_none());
    eprintln!(
        "BMP session slots: {} bytes before, {} bytes idle",
        size_of::<Option<PendingReplay>>(),
        std::mem::size_of_val(&session.pending_replay)
            + std::mem::size_of_val(&session.bmp_pre_commands)
    );
    assert!(
        std::mem::size_of_val(&session.pending_replay)
            + std::mem::size_of_val(&session.bmp_pre_commands)
            <= size_of::<Option<PendingReplay>>()
    );
}

#[tokio::test]
async fn live_bmp_filter_change_keeps_stream_and_stages_post_context() {
    let (mut session, mut rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert!(matches!(bmp_rx.try_recv(), Ok(BmpEvent::PeerUp { .. })));
    while rib_rx.try_recv().is_ok() {}
    let tx = session.bmp_tx.clone().unwrap();
    let filter = rustbgpd_bmp::BmpMonitorFilter {
        rib_in_pre: false,
        rib_in_post: true,
        rib_out_post: true,
        loc_rib: false,
    };
    let (reply, ack) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::SetBmpViews {
            tx: Some(tx),
            filter,
            reply,
        })
        .await;
    assert!(ack.await.unwrap().is_ok());
    assert!(
        bmp_rx.try_recv().is_err(),
        "same active channel must keep its stream without a second Peer Up"
    );
    assert!(!session.config.bmp_rib_in_pre);
    assert!(session.config.bmp_rib_in_post);
    assert!(session.config.bmp_rib_out);
    let mut saw_context = false;
    while let Ok(update) = rib_rx.try_recv() {
        if let RibUpdate::SetLiveBmpContext {
            session_id,
            connection_id,
            four_octet_as,
            negotiated_families,
            ..
        } = update
        {
            assert_eq!(session_id, session.session_identity.id);
            assert_eq!(connection_id, session.bmp_connection);
            assert!(four_octet_as);
            assert_eq!(negotiated_families, session.negotiated_families());
            saw_context = true;
        }
    }
    assert!(saw_context, "post enable must stage live RIB context");
}

/// A session in its run loop whose RIB mailbox is full before its `PeerUp` is
/// sent, or after it, then with one place only.
async fn run_behind_a_full_rib(
    peer_up_held: bool,
) -> (
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<RibUpdate>,
    TcpStream,
    mpsc::Sender<BmpEvent>,
    tokio::task::JoinHandle<Result<(), TransportError>>,
) {
    use super::pre_established::{plain_open, to_open_confirm};

    let (mut session, _, _) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.bmp_rib_in_pre = false;
    let (commands, rx) = mpsc::channel(8);
    session.commands = rx;
    let (rib_tx, mut rib) = mpsc::channel(16);
    session.rib_tx = rib_tx.clone();
    let remote = to_open_confirm(&mut session, plain_open()).await;
    let fill = |rib_tx: &mpsc::Sender<RibUpdate>| {
        while rib_tx
            .try_send(RibUpdate::PeerDown {
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
                session_id: 99,
            })
            .is_ok()
        {}
    };
    if peer_up_held {
        fill(&rib_tx);
    }
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_eq!(!session.rib_backlog.is_empty(), peer_up_held);
    if !peer_up_held {
        let (rib_tx, one_place) = mpsc::channel(1);
        fill(&rib_tx);
        session.rib_tx = rib_tx;
        rib = one_place;
    }
    let bmp = session.bmp_tx.clone().unwrap();
    let task = tokio::spawn(async move { session.run().await });
    (commands, rib, remote, bmp, task)
}

async fn switch_to_accepted_routes(
    commands: &mpsc::Sender<PeerCommand>,
    bmp: &mpsc::Sender<BmpEvent>,
) -> oneshot::Receiver<Result<(), PeerCommandError>> {
    let (reply, answer) = oneshot::channel();
    commands
        .send(PeerCommand::SetBmpViews {
            tx: Some(bmp.clone()),
            filter: rustbgpd_bmp::BmpMonitorFilter {
                rib_in_pre: false,
                rib_in_post: true,
                rib_out_post: false,
                loc_rib: false,
            },
            reply,
        })
        .await
        .unwrap();
    answer
}

async fn query_state(commands: &mpsc::Sender<PeerCommand>) -> PeerSessionState {
    let (reply, answer) = oneshot::channel();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    answer.await.unwrap()
}

/// A full RIB mailbox delays a switch to accepted routes, not the peer's
/// KEEPALIVEs: monitoring does not end a BGP session.
#[tokio::test]
async fn a_bmp_switch_behind_a_full_rib_still_reads_keepalives() {
    use tokio::io::AsyncWriteExt;

    let (commands, mut rib, mut remote, bmp, task) = run_behind_a_full_rib(false).await;
    let mut answer = switch_to_accepted_routes(&commands, &bmp).await;
    let before = query_state(&commands).await.messages_received;
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    for n in 1..=3 {
        remote.write_all(&keepalive).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while query_state(&commands).await.messages_received < before + n {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the switch stopped the peer's input");
    }
    assert!(
        answer.try_recv().is_err(),
        "the RIB cannot frame routes yet"
    );

    // One free place is enough, and the switch is answered after it.
    while !matches!(
        rib.recv().await.unwrap(),
        RibUpdate::SetLiveBmpContext { .. }
    ) {}
    assert_eq!(answer.await.unwrap(), Ok(()));
    commands.send(PeerCommand::Shutdown).await.unwrap();
    while rib.recv().await.is_some() {}
    task.await.unwrap().unwrap();
}

/// The switch follows a `PeerUp` that the session still holds, and a later
/// switch or the end of the session answers it without a place in the mailbox.
#[tokio::test]
async fn a_waiting_bmp_switch_keeps_session_order_and_ends_with_the_session() {
    let (commands, mut rib, _remote, bmp, task) = run_behind_a_full_rib(true).await;
    let replaced = switch_to_accepted_routes(&commands, &bmp).await;
    let answer = switch_to_accepted_routes(&commands, &bmp).await;
    assert_eq!(replaced.await.unwrap(), Ok(()));
    let mut peer_up = false;
    loop {
        match rib.recv().await.unwrap() {
            RibUpdate::PeerUp { .. } => peer_up = true,
            RibUpdate::SetLiveBmpContext { .. } => break,
            _ => {}
        }
        // One place at a time, so the two senders take turns.
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }
    assert!(peer_up, "the context came before its session");
    assert_eq!(answer.await.unwrap(), Ok(()));
    commands.send(PeerCommand::Shutdown).await.unwrap();
    while rib.recv().await.is_some() {}
    task.await.unwrap().unwrap();

    let (commands, mut rib, _remote, bmp, task) = run_behind_a_full_rib(false).await;
    let answer = switch_to_accepted_routes(&commands, &bmp).await;
    commands.send(PeerCommand::disable(None)).await.unwrap();
    assert_eq!(answer.await.unwrap(), Ok(()));
    commands.send(PeerCommand::Shutdown).await.unwrap();
    while let Some(update) = rib.recv().await {
        assert!(!matches!(update, RibUpdate::SetLiveBmpContext { .. }));
    }
    task.await.unwrap().unwrap();
}

/// A switch that still waits at shutdown, or that a later one turns off again,
/// gives up its place: the session end gets the first free one.
#[tokio::test]
async fn a_waiting_bmp_switch_leaves_the_free_place_to_the_session_end() {
    for turned_off in [false, true] {
        let (commands, mut rib, _remote, bmp, task) = run_behind_a_full_rib(false).await;
        let mut answer = switch_to_accepted_routes(&commands, &bmp).await;
        // The second answer proves that the run loop waited in between.
        query_state(&commands).await;
        query_state(&commands).await;
        assert!(answer.try_recv().is_err());
        if turned_off {
            let (reply, off) = oneshot::channel();
            commands
                .send(PeerCommand::SetBmpViews {
                    tx: None,
                    filter: rustbgpd_bmp::BmpMonitorFilter::default(),
                    reply,
                })
                .await
                .unwrap();
            assert_eq!(off.await.unwrap(), Ok(()));
            assert_eq!(answer.try_recv(), Ok(Ok(())));
        }
        commands.send(PeerCommand::Shutdown).await.unwrap();
        while commands.capacity() < commands.max_capacity() {
            tokio::task::yield_now().await;
        }
        let filler = rib.recv().await.unwrap();
        assert!(matches!(filler, RibUpdate::PeerDown { session_id: 99, .. }));
        let next = tokio::time::timeout(Duration::from_secs(5), rib.recv())
            .await
            .expect("the switch holds the place that the session end needs")
            .unwrap();
        assert!(
            matches!(next, RibUpdate::PeerDown { session_id, .. } if session_id != 99),
            "another message came before the session end"
        );
        task.await.unwrap().unwrap();
        if !turned_off {
            assert_eq!(answer.await.unwrap(), Ok(()));
        }
    }
}

#[tokio::test]
async fn live_bmp_disable_then_enable_closes_and_reopens_stream() {
    let (mut session, _rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.remote_open_pdu = Some(Bytes::from_static(b"received OPEN"));
    establish_test_session(&mut session, 65002).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let Ok(BmpEvent::PeerUp {
        local_open: initial_local,
        remote_open: initial_remote,
        ..
    }) = bmp_rx.try_recv()
    else {
        panic!("expected initial PeerUp");
    };
    assert!(!initial_local.is_empty() && !initial_remote.is_empty());
    let (reply, ack) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::SetBmpViews {
            tx: None,
            filter: rustbgpd_bmp::BmpMonitorFilter::default(),
            reply,
        })
        .await;
    assert!(ack.await.unwrap().is_ok());
    assert!(matches!(
        bmp_rx.try_recv(),
        Ok(BmpEvent::PeerDown {
            reason: rustbgpd_bmp::PeerDownReason::MonitoringStopped,
            ..
        })
    ));
    assert!(session.bmp_tx.is_none());
    let (new_tx, mut new_rx) = mpsc::channel(4);
    let (reply, ack) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::SetBmpViews {
            tx: Some(new_tx),
            filter: rustbgpd_bmp::BmpMonitorFilter::default(),
            reply,
        })
        .await;
    assert!(ack.await.unwrap().is_ok());
    match new_rx.try_recv() {
        Ok(BmpEvent::PeerUp {
            local_open,
            remote_open,
            ..
        }) => {
            assert_eq!(local_open, initial_local, "exact sent OPEN replayed");
            assert_eq!(remote_open, initial_remote, "exact received OPEN replayed");
        }
        other => panic!("expected fresh PeerUp after re-enable, got {other:?}"),
    }
    assert!(session.config.bmp_rib_in_pre);
}
