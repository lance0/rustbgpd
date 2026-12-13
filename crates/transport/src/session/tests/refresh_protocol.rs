use super::*;

fn raw_refresh(body_len: usize, subtype: u8) -> Bytes {
    let length = 19 + body_len;
    let mut raw = vec![0xff; 16];
    raw.extend_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
    raw.push(5);
    raw.resize(length, 0);
    if body_len >= 2 {
        raw[20] = 1;
    }
    if body_len >= 3 {
        raw[21] = subtype;
    }
    if body_len >= 4 {
        raw[22] = 1;
    }
    Bytes::from(raw)
}

async fn refresh_session(
    enhanced: bool,
    peer_extended: bool,
) -> (
    PeerSession,
    TcpStream,
    mpsc::Receiver<RibUpdate>,
    mpsc::Receiver<BmpEvent>,
) {
    let (mut session, mut rib_rx, mut bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    // Complete the establishment writes before testing a subsequent frame.
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Open(_)
    ));
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Keepalive
    ));
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = enhanced;
    negotiated.peer_extended_message = peer_extended;
    install_test_negotiated_session(&mut session, negotiated);
    while rib_rx.try_recv().is_ok() {}
    while bmp_rx.try_recv().is_ok() {}
    (session, server, rib_rx, bmp_rx)
}

async fn assert_bad_refresh(
    body_len: usize,
    subtype: u8,
    local_extended: bool,
    peer_extended: bool,
) {
    let (mut session, mut server, _rib_rx, mut bmp_rx) = refresh_session(true, peer_extended).await;
    session
        .read_buf
        .set_max_message_len(if local_extended { 65535 } else { 4096 });
    let raw = raw_refresh(body_len, subtype);
    session.read_buf.buf.extend_from_slice(&raw);
    session.process_read_buffer().await;
    let sent = tokio::time::timeout(
        Duration::from_secs(2),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    .expect("malformed ERR must send NOTIFICATION before closing");
    assert_eq!(&sent[19..21], &[7, 1]);
    let limit = if peer_extended { 65535 } else { 4096 };
    assert!(sent.len() <= limit);
    if raw.len() <= limit - 21 {
        assert_eq!(
            &sent[21..],
            raw.as_ref(),
            "include the complete offending PDU"
        );
    } else {
        assert_eq!(sent.len(), 21, "unrepresentable PDU must have empty Data");
    }
    assert_ne!(session.fsm.state(), SessionState::Established);
    let BmpEvent::PeerDown {
        reason: PeerDownReason::LocalNotification(pdu),
        ..
    } = bmp_rx.try_recv().unwrap()
    else {
        panic!("expected BMP local notification cause");
    };
    assert_eq!(pdu.as_ref(), sent, "BMP must carry the bytes sent on TCP");
}

#[tokio::test]
async fn malformed_err_marker_uses_route_refresh_error_and_original_pdu() {
    for (body, subtype) in [(3, 1), (5, 1), (8, 1), (5, 2)] {
        assert_bad_refresh(body, subtype, false, false).await;
    }
}

#[tokio::test]
async fn route_refresh_error_data_obeys_peer_receive_limit_and_asymmetry() {
    for (length, local_extended, peer_extended) in [
        (4075, false, false),
        (4076, false, false),
        (4075, true, false),
        (4076, true, false),
        (4076, false, true),
        (65514, true, true),
        (65515, true, true),
        (65514, true, false),
    ] {
        assert_bad_refresh(length - 19, 1, local_extended, peer_extended).await;
    }
}

#[tokio::test]
async fn peer_extended_advertisement_does_not_raise_our_receive_limit() {
    let (mut session, mut server, _rib_rx, _bmp_rx) = refresh_session(true, true).await;
    session.read_buf.set_max_message_len(4096);
    session
        .read_buf
        .buf
        .extend_from_slice(&raw_refresh(4097 - 19, 1));
    session.process_read_buffer().await;
    let sent = tokio::time::timeout(
        Duration::from_secs(2),
        read_single_raw_bgp_message(&mut server),
    )
    .await
    .unwrap();
    assert_eq!(
        &sent[19..21],
        &[1, 2],
        "reject frame exceeding our advertised receive limit before ERR parsing"
    );
}

#[tokio::test(start_paused = true)]
async fn identifiable_unknown_err_subtypes_ignore_before_orf_decode() {
    for body in [3, 4, 7] {
        let (mut session, _server, mut rib_rx, _bmp_rx) = refresh_session(true, false).await;
        let deadline = session.timers.hold.as_ref().unwrap().deadline();
        tokio::time::advance(Duration::from_secs(1)).await;
        session
            .read_buf
            .buf
            .extend_from_slice(&raw_refresh(body, 3));
        session.process_read_buffer().await;
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert!(
            rib_rx.try_recv().is_err(),
            "unknown subtype must not reach RIB"
        );
        assert!(session.read_buf.buf.is_empty());
        let after = session.timers.hold.as_ref().unwrap().deadline();
        if body >= 4 {
            assert!(
                after > deadline,
                "complete negotiated header preserves hold rearm"
            );
        } else {
            assert_eq!(
                after, deadline,
                "missing SAFI cannot identify a negotiated family"
            );
        }
        let samples = counter_samples(&session.metrics, "bgp_messages_received_total");
        assert!(samples.iter().any(|(labels, value)| {
            labels
                .get("type")
                .is_some_and(|kind| kind == "route_refresh")
                && (*value - 1.0).abs() < f64::EPSILON
        }));
    }
}

#[tokio::test]
async fn refresh_brackets_updates_on_tcp_and_only_non_err_sends_eor() {
    for enhanced in [false, true] {
        let (mut session, mut server, _rib_rx, _bmp_rx) = refresh_session(enhanced, false).await;
        let family = (Afi::Ipv4, Safi::Unicast);
        let mut update = empty_outbound_update();
        update.exact_export_snapshot = Some(session.publish_export_profile());
        update.announce = vec![make_sourced_route(
            Ipv4Addr::new(10, 0, 0, 3),
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            65003,
        )]
        .into();
        update.withdraw = vec![(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            0,
        )];
        update.end_of_rib = vec![family];
        update.refresh_markers = vec![
            (family.0, family.1, RouteRefreshSubtype::BoRR),
            (family.0, family.1, RouteRefreshSubtype::EoRR),
        ];
        session.send_route_update(update);
        // A final KEEPALIVE is a FIFO sentinel after the complete batch.
        // Seeing it proves no unexpected EoR or refresh marker remained queued.
        session.enqueue_bulk(&Message::Keepalive).unwrap();
        let mut frames = Vec::new();
        loop {
            let frame = tokio::time::timeout(
                Duration::from_secs(2),
                read_single_raw_bgp_message(&mut server),
            )
            .await
            .unwrap();
            if frame[18] == 4 {
                break;
            }
            frames.push(frame);
        }
        if enhanced {
            assert_eq!(frames.first().unwrap()[18], 5);
            assert_eq!(frames.first().unwrap()[21], 1);
            assert_eq!(frames.last().unwrap()[18], 5);
            assert_eq!(frames.last().unwrap()[21], 2);
            assert!(
                frames[1..frames.len() - 1]
                    .iter()
                    .all(|frame| frame[18] == 2 && frame.len() > 23)
            );
            assert_eq!(frames.len(), 4, "BoRR, withdrawal, announcement, EoRR");
        } else {
            assert_eq!(frames.len(), 3, "withdrawal, announcement, EoR");
            assert!(frames.iter().all(|frame| frame[18] == 2));
            assert_eq!(&frames.last().unwrap()[19..], &[0, 0, 0, 0]);
        }
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "real RIB lifecycle and TCP assertions stay together to make initial EoR ordering explicit"
)]
async fn gr_orf_first_refresh_sends_initial_eor_before_any_borr_on_tcp() {
    let (mut session, mut server, _session_rib_rx, _bmp_rx) = refresh_session(true, false).await;
    let family = (Afi::Ipv4, Safi::Unicast);
    let peer = PeerId::from_addr(session.peer_ip);
    let (tx, rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let manager = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let route = make_sourced_route(
        Ipv4Addr::new(10, 0, 0, 3),
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        65003,
    );
    register_test_source(&tx, route.peer, 0).await;
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: route.peer,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let peer_up = |outbound_tx| RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![family],
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        add_path_send_max: 0,
        negotiated_orf_recv: vec![family],
        negotiated_llgr_families: vec![],
    };
    let (old_tx, mut old_rx) = mpsc::channel(64);
    session.publish_export_profile();
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: session.export_encoder.clone(),
    })
    .await
    .unwrap();
    tx.send(peer_up(old_tx)).await.unwrap();
    assert_eq!(old_rx.recv().await.unwrap().end_of_rib, vec![family]);
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![family],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: session.export_encoder.clone(),
    })
    .await
    .unwrap();
    tx.send(peer_up(out_tx)).await.unwrap();
    // Primary-lane round trip proves PeerUp ran, without a timing assumption.
    let (reply, done) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(
        done.await.unwrap(),
        1,
        "fixture route must reach the Loc-RIB"
    );
    assert!(
        out_rx.try_recv().is_err(),
        "ORF must defer the restarter's initial EoR"
    );
    for initial in [true, false] {
        tx.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            session_id: 0,
            peer,
            afi: family.0,
            safi: family.1,
        })
        .await
        .unwrap();
        loop {
            let update = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("refresh response timed out; initial={initial}"))
                .unwrap();
            let complete = !initial || update.end_of_rib.contains(&family);
            session.send_route_update(update);
            if complete {
                break;
            }
        }
    }
    session.enqueue_bulk(&Message::Keepalive).unwrap();
    let mut frames = Vec::new();
    loop {
        let frame = tokio::time::timeout(
            Duration::from_secs(2),
            read_single_raw_bgp_message(&mut server),
        )
        .await
        .unwrap();
        if frame[18] == 4 {
            break;
        }
        frames.push(frame);
    }
    assert_eq!(frames.len(), 5, "initial UPDATE/EoR then BoRR/UPDATE/EoRR");
    assert_eq!(frames[0][18], 2);
    assert!(frames[0].len() > 23);
    assert_eq!(&frames[1][18..], &[2, 0, 0, 0, 0]);
    assert_eq!((frames[2][18], frames[2][21]), (5, 1));
    assert_eq!(frames[3][18], 2);
    assert!(frames[3].len() > 23);
    assert_eq!((frames[4][18], frames[4][21]), (5, 2));
    drop(tx);
    manager.await.unwrap();
}

#[tokio::test]
async fn short_and_non_err_refresh_keep_generic_length_error() {
    for (enhanced, body, subtype) in [(true, 0, 1), (true, 2, 1), (false, 3, 1), (true, 3, 0)] {
        let (mut session, mut server, _rib_rx, mut bmp_rx) = refresh_session(enhanced, false).await;
        session
            .read_buf
            .buf
            .extend_from_slice(&raw_refresh(body, subtype));
        session.process_read_buffer().await;
        let sent = tokio::time::timeout(
            Duration::from_secs(2),
            read_single_raw_bgp_message(&mut server),
        )
        .await
        .unwrap();
        assert_eq!(&sent[19..21], &[1, 2]);
        let BmpEvent::PeerDown {
            reason: PeerDownReason::LocalNotification(pdu),
            ..
        } = bmp_rx.try_recv().unwrap()
        else {
            panic!("generic decode error must retain its local notification cause");
        };
        assert_eq!(pdu.as_ref(), sent);
    }
}

#[tokio::test]
async fn valid_err_markers_still_reach_rib() {
    let (mut session, _server, mut rib_rx, _bmp_rx) = refresh_session(true, false).await;
    session.read_buf.buf.extend_from_slice(&raw_refresh(4, 1));
    session.read_buf.buf.extend_from_slice(&raw_refresh(4, 2));
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::BeginRouteRefresh { .. }
    ));
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::EndRouteRefresh { .. }
    ));
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// While the writer is stalled behind a peer that reads nothing, repeated
/// requests for a family queue one ROUTE-REFRESH, so the peer receives
/// exactly one per family once it reads.
#[tokio::test]
async fn queued_route_refresh_requests_coalesce_per_family_while_the_writer_stalls() {
    use tokio::io::AsyncReadExt;

    let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    // A KEEPALIVE backlog larger than both socket buffers, queued ahead of
    // the requests: the writer blocks on it until the peer reads.
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    let backlog = Bytes::from(keepalive.repeat(1 << 20));
    session
        .writer_priority_tx
        .as_ref()
        .unwrap()
        .send(backlog)
        .unwrap();
    for _ in 0..1000 {
        session
            .send_route_refresh(Afi::Ipv4, Safi::Unicast)
            .unwrap();
        session
            .send_route_refresh(Afi::Ipv6, Safi::Unicast)
            .unwrap();
    }
    // Close the queues; the writer sends what is queued, then the FIN.
    session.writer_priority_tx = None;
    session.writer_bulk_tx = None;
    let mut wire = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), server.read_to_end(&mut wire))
        .await
        .expect("the writer drains once the peer reads")
        .unwrap();
    let mut refreshes = Vec::new();
    let mut rest = wire.as_slice();
    while rest.len() >= 19 {
        let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if rest[18] == 5 {
            refreshes.push((u16::from_be_bytes([rest[19], rest[20]]), rest[22]));
        }
        rest = &rest[len..];
    }
    assert!(rest.is_empty(), "whole frames only");
    assert_eq!(refreshes, vec![(1, 1), (2, 1)]);
}

/// Once the writer has taken a family's request, the family's claim is
/// released: each later request is queued and reaches the peer.
#[tokio::test]
async fn refresh_claim_is_released_after_the_writer_takes_the_frame() {
    let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    for round in 0..3 {
        session
            .send_route_refresh(Afi::Ipv4, Safi::Unicast)
            .unwrap();
        let rr = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Message::RouteRefresh(rr) = read_single_bgp_message(&mut server).await {
                    break rr;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("round {round}: the request never reached the peer"));
        assert_eq!((rr.afi_raw, rr.safi_raw, rr.subtype_raw), (1, 1, 0));
    }
}

/// A claim held by a writer that died before taking its frame does not make
/// a later request look queued: the request reports the closed writer.
#[tokio::test]
async fn refresh_request_after_the_writer_died_reports_the_closed_writer() {
    let (mut session, _rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    // Hold the writer behind a backlog so the request stays queued, claimed.
    let keepalive = rustbgpd_wire::encode_message(&Message::Keepalive).unwrap();
    session
        .writer_priority_tx
        .as_ref()
        .unwrap()
        .send(Bytes::from(keepalive.repeat(1 << 20)))
        .unwrap();
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    let join = session.writer_join.take().unwrap();
    join.abort();
    let _ = join.await;
    assert!(
        session
            .send_route_refresh(Afi::Ipv4, Safi::Unicast)
            .is_err(),
        "a claimed family reports the closed writer"
    );
    assert!(
        session
            .send_route_refresh(Afi::Ipv6, Safi::Unicast)
            .is_err()
    );
}

/// Enhanced Route Refresh is valid without a separate legacy Route Refresh
/// capability; the peer's ERR capability is what authorizes BoRR/EoRR.
#[tokio::test(start_paused = true)]
async fn enhanced_only_peer_borr_and_eorr_reach_the_rib() {
    let (mut session, _server, mut rib_rx, _bmp_rx) = refresh_session(true, false).await;
    let mut negotiated = (*session.negotiated.clone().expect("negotiated")).clone();
    negotiated.peer_route_refresh = false;
    session.negotiated = Some(Arc::new(negotiated));
    for (subtype, want_begin) in [
        (RouteRefreshSubtype::BoRR, true),
        (RouteRefreshSubtype::EoRR, false),
    ] {
        session.read_buf.buf.extend_from_slice(
            &rustbgpd_wire::encode_message(&Message::RouteRefresh(
                RouteRefreshMessage::new_with_subtype(Afi::Ipv4, Safi::Unicast, subtype),
            ))
            .unwrap(),
        );
        session.process_read_buffer().await;
        let update = rib_rx.try_recv().expect("enhanced refresh reaches the RIB");
        match (want_begin, update) {
            (true, RibUpdate::BeginRouteRefresh { afi, safi, .. })
            | (false, RibUpdate::EndRouteRefresh { afi, safi, .. }) => {
                assert_eq!((afi, safi), (Afi::Ipv4, Safi::Unicast));
            }
            (_, _) => panic!("unexpected RIB update"),
        }
    }
}

/// Our capability 2 authorizes a plain refresh even when the peer advertises
/// neither basic nor enhanced Route Refresh.
#[tokio::test]
async fn plain_refresh_without_any_peer_refresh_capability_is_answered() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    enter_test_fsm_established(&mut session);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = false;
    negotiated.peer_enhanced_route_refresh = false;
    session.negotiated = Some(Arc::new(negotiated));
    for _ in 0..3 {
        session.read_buf.buf.extend_from_slice(
            &rustbgpd_wire::encode_message(&Message::RouteRefresh(RouteRefreshMessage::new(
                Afi::Ipv4,
                Safi::Unicast,
            )))
            .unwrap(),
        );
    }
    session.process_read_buffer().await;
    let mut requests = 0;
    while let Ok(update) = rib_rx.try_recv() {
        if matches!(update, RibUpdate::RouteRefreshRequest { .. }) {
            requests += 1;
        }
    }
    assert_eq!(requests, 1, "the refresh is coalesced, not dropped");
}

/// An unknown refresh subtype still re-arms the hold timer when the peer
/// advertises Enhanced Route Refresh but not basic Route Refresh.
#[tokio::test(start_paused = true)]
async fn enhanced_only_unknown_subtype_restarts_the_hold_timer() {
    let (mut session, _server, _rib_rx, _bmp_rx) = refresh_session(true, false).await;
    let mut negotiated = (*session.negotiated.clone().expect("negotiated")).clone();
    negotiated.peer_route_refresh = false;
    session.negotiated = Some(Arc::new(negotiated));
    let before = session.timers.hold.as_ref().unwrap().deadline();
    tokio::time::advance(Duration::from_secs(1)).await;
    session.read_buf.buf.extend_from_slice(&raw_refresh(4, 3));
    session.process_read_buffer().await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    let after = session.timers.hold.as_ref().unwrap().deadline();
    assert!(
        after > before,
        "unknown subtype must restart the hold timer"
    );
}

/// Wire regression: real `PeerSession` + real `SessionExportEncoder` +
/// real `RibManager::run()` + decoded wire `UPDATE`s. After an oversized route
/// `R` (>4096B) is swept by wire `BoRR` + `EoRR`, the refusal record is retired
/// so re-arrival of oversized `R` (from the same or another neighbor) increments
/// `bgp_exact_export_rejections_total` again, while a smaller `R` announces
/// cleanly with no withdrawals.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "wires real 65535B sources, 4096B receiver, and wire BoRR/EoRR sweeps"
)]
async fn eorr_retires_exact_export_rejection_for_wire_rearrival() {
    use rustbgpd_wire::PathAttribute;

    async fn register_wire_peer(
        rib_tx: &mpsc::Sender<RibUpdate>,
        ip: Ipv4Addr,
        asn: u32,
        extended: bool,
        private_orf: bool,
    ) -> (PeerSession, TcpStream, mpsc::Receiver<OutboundRouteUpdate>) {
        let family = (Afi::Ipv4, Safi::Unicast);
        let (mut session, server, _unused_rib, _bmp) = refresh_session(extended, extended).await;
        session.rib_tx = rib_tx.clone();
        session.config.remote_addr = std::net::SocketAddr::from((ip, 179));
        session.peer_ip = std::net::IpAddr::V4(ip);
        session.config.rib_peer = crate::config::RibPeerSlot::default();
        session.config.peer.remote_asn = asn;
        if extended {
            session.read_buf.set_max_message_len(65_535);
        }
        let mut neg = (*session.negotiated.clone().unwrap()).clone();
        neg.peer_asn = asn;
        neg.peer_extended_message = extended;
        neg.peer_enhanced_route_refresh = extended;
        neg.peer_route_refresh = true;
        neg.negotiated_orf_recv = if private_orf { vec![family] } else { vec![] };
        install_test_negotiated_session(&mut session, neg);
        let peer = session.rib_peer();
        let sid = session.session_identity.id;
        let (out_tx, out_rx) = mpsc::channel(64);
        if private_orf {
            session.publish_export_profile();
            rib_tx
                .send(RibUpdate::SetPeerExportEncoder {
                    peer,
                    session_id: sid,
                    encoder: session.export_encoder.clone(),
                })
                .await
                .unwrap();
        }
        rib_tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: sid,
                peer_asn: asn,
                peer_router_id: ip,
                outbound_tx: out_tx,
                export_policy: None,
                sendable_families: vec![family],
                is_ebgp: true,
                route_reflector_client: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                add_path_send_max: 0,
                negotiated_orf_recv: if private_orf { vec![family] } else { vec![] },
                negotiated_llgr_families: vec![],
            })
            .await
            .unwrap();
        if private_orf {
            let (reply, done) = oneshot::channel();
            rib_tx
                .send(RibUpdate::PeerOrfUpdate {
                    peer,
                    session_id: sid,
                    afi: family.0,
                    safi: family.1,
                    when: WhenToRefresh::Immediate,
                    groups: vec![],
                    reply,
                })
                .await
                .unwrap();
            done.await.unwrap().unwrap();
        }
        (session, server, out_rx)
    }

    async fn drain_rx_updates(
        session: &mut PeerSession,
        out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
        server: &mut TcpStream,
    ) -> (Vec<Ipv4Prefix>, Vec<Ipv4Prefix>) {
        while let Ok(u) = out_rx.try_recv() {
            session.send_route_update(u);
        }
        session.enqueue_bulk(&Message::Keepalive).unwrap();
        let mut announced = Vec::new();
        let mut withdrawn = Vec::new();
        loop {
            match read_single_bgp_message(server).await {
                Message::Keepalive => break,
                Message::Update(upd) => {
                    let parsed = upd.parse(true, false, &[]).unwrap();
                    announced.extend(parsed.announced.into_iter().map(|e| e.prefix));
                    withdrawn.extend(parsed.withdrawn.into_iter().map(|e| e.prefix));
                }
                other => panic!("unexpected wire msg: {other:?}"),
            }
        }
        (announced, withdrawn)
    }

    let family = (Afi::Ipv4, Safi::Unicast);
    let p_r = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let manager = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics.clone()).run(),
    );

    let metric_count = |m: &BgpMetrics| -> f64 {
        m.registry()
            .gather()
            .into_iter()
            .find(|f| f.name() == "bgp_exact_export_rejections_total")
            .map_or(0.0, |f| {
                f.get_metric()
                    .iter()
                    .map(|s| s.get_counter().get_value())
                    .sum()
            })
    };
    let sync_rib = |tx: &mpsc::Sender<RibUpdate>| {
        let tx = tx.clone();
        async move {
            let (reply, done) = oneshot::channel();
            tx.send(RibUpdate::QueryLocRibCount { reply })
                .await
                .unwrap();
            done.await.unwrap()
        }
    };
    let feed = |session: &mut PeerSession, msg: &Message| {
        let encoded = rustbgpd_wire::encode_message_with_limit(msg, 65_535).unwrap();
        session.read_buf.buf.extend_from_slice(&encoded);
    };
    let wire_update = |asn: u32, nh: Ipv4Addr, oversized: bool| -> Message {
        let mut attrs = vec![
            PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
            PathAttribute::AsPath(rustbgpd_wire::AsPath {
                segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![asn])],
            }),
            PathAttribute::NextHop(nh),
        ];
        if oversized {
            attrs.push(PathAttribute::Communities(
                (0..1100_u32).map(|i| 0xFDE9_0000 | i).collect(),
            ));
        }
        Message::Update(rustbgpd_wire::UpdateMessage::build(
            &[rustbgpd_wire::Ipv4NlriEntry {
                path_id: 0,
                prefix: p_r,
            }],
            &[],
            &attrs,
            true,
            false,
            rustbgpd_wire::Ipv4UnicastMode::Body,
        ))
    };

    let (mut src_session, _s1, _o1) =
        register_wire_peer(&rib_tx, Ipv4Addr::new(10, 0, 0, 11), 65002, true, false).await;
    let (mut other_session, _s2, _o2) =
        register_wire_peer(&rib_tx, Ipv4Addr::new(10, 0, 0, 44), 65004, true, false).await;
    let (mut rx_session, mut rx_server, mut rx_out_rx) =
        register_wire_peer(&rib_tx, Ipv4Addr::new(10, 0, 0, 22), 65003, false, true).await;

    // Drain receiver's initial EoR.
    assert_eq!(sync_rib(&rib_tx).await, 0);
    let _ = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;

    let sweep_wire = async |session: &mut PeerSession| {
        for sub in [RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR] {
            feed(
                session,
                &Message::RouteRefresh(RouteRefreshMessage::new_with_subtype(
                    family.0, family.1, sub,
                )),
            );
        }
        session.process_read_buffer().await;
    };

    // 1. Source sends oversized R -> rejected by 4096B encoder, counter = 1.0.
    feed(
        &mut src_session,
        &wire_update(65002, Ipv4Addr::new(10, 0, 0, 11), true),
    );
    src_session.process_read_buffer().await;
    assert_eq!(sync_rib(&rib_tx).await, 1);
    let (ann, wdr) = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;
    assert!(ann.is_empty() && wdr.is_empty());
    assert_eq!(metric_count(&metrics), 1.0);

    // 2. Wire BoRR + EoRR sweeps R; re-arrival from same source counts again (= 2.0).
    sweep_wire(&mut src_session).await;
    assert_eq!(sync_rib(&rib_tx).await, 0);
    let (ann, wdr) = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;
    assert!(ann.is_empty() && wdr.is_empty());

    feed(
        &mut src_session,
        &wire_update(65002, Ipv4Addr::new(10, 0, 0, 11), true),
    );
    src_session.process_read_buffer().await;
    assert_eq!(sync_rib(&rib_tx).await, 1);
    let (ann, wdr) = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;
    assert!(ann.is_empty() && wdr.is_empty());
    assert_eq!(metric_count(&metrics), 2.0);

    // 3. Sweep again; another neighbor sends oversized R -> counts again (= 3.0).
    sweep_wire(&mut src_session).await;
    assert_eq!(sync_rib(&rib_tx).await, 0);
    let _ = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;

    feed(
        &mut other_session,
        &wire_update(65004, Ipv4Addr::new(10, 0, 0, 44), true),
    );
    other_session.process_read_buffer().await;
    assert_eq!(sync_rib(&rib_tx).await, 1);
    let (ann, wdr) = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;
    assert!(ann.is_empty() && wdr.is_empty());
    assert_eq!(metric_count(&metrics), 3.0);

    // 4. Sweep again; smaller exportable R announces cleanly with no withdrawals.
    sweep_wire(&mut other_session).await;
    assert_eq!(sync_rib(&rib_tx).await, 0);
    let _ = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;

    feed(
        &mut other_session,
        &wire_update(65004, Ipv4Addr::new(10, 0, 0, 44), false),
    );
    other_session.process_read_buffer().await;
    assert_eq!(sync_rib(&rib_tx).await, 1);
    let (ann, wdr) = drain_rx_updates(&mut rx_session, &mut rx_out_rx, &mut rx_server).await;
    assert_eq!(ann, vec![p_r]);
    assert_eq!(wdr, [] as [Ipv4Prefix; 0]);

    drop((rib_tx, src_session, other_session, rx_session));
    manager.await.unwrap();
}
