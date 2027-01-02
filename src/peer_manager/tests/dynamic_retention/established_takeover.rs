//! RFC 4724 §4.2 reconnect-while-Established tests for `[[dynamic_neighbors]]`
//! members: single-owner retention, counter-block integrity, slot limits,
//! admission checks, reloads/disable/rollback, collisions, late ends, and
//! zero peer Restart Time.

use super::*;
use crate::peer_manager::tests::collision::{read_bgp_message, send_bgp_message};
use rustbgpd_wire::{
    Capability, GracefulRestartFamily, Ipv4UnicastMode, Message, OpenMessage, UpdateMessage,
    decode_message, peek_message_length,
};
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn serves_readiness_during_gr_retirement_behind_shared_export() {
    let (rib, mut updates) = mpsc::channel(256);
    let (ready, rx) = mpsc::channel(1);
    let mut mgr = manager_on(rib).with_readiness_queries(rx);
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let primary = mgr.peers[&key(MEMBER)].handle().commands_sender();
    let mut snapshot = None;
    let out = loop {
        match updates.recv().await.unwrap() {
            RibUpdate::SetPeerExportEncoder { encoder, .. } => snapshot = Some(encoder.snapshot()),
            RibUpdate::PeerUp { outbound_tx, .. } => break outbound_tx,
            _ => {}
        }
    };
    let mut new = accept_at(&mut mgr, MEMBER).await;
    let candidate = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .unwrap()
        .session_id;
    assert!(matches!(
        read_bgp_message(&mut new, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut new, &Message::Open(restarting_open(MEMBER_ASN))).await;
    let notice = mgr.session_notify_rx.recv().await.unwrap();
    assert!(
        matches!(&notice, SessionNotification::OpenReceived { session_id, .. } if *session_id == candidate)
    );

    // A clean policy transition can deliver the whole group inventory
    // in one envelope. Start its elected encoder before handling the OPEN.
    let mut base = route(PeerId::from_addr("192.0.2.1".parse().unwrap()), 1);
    base.next_hop = "192.0.2.1".parse().unwrap();
    let rows = 65_536;
    let announce = (0..rows)
        .map(|i| {
            let mut row = base.clone();
            row.prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                Ipv4Addr::from(0x0a00_0000 + i),
                32,
            ));
            row
        })
        .collect::<Vec<_>>();
    let cell = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    tokio::time::pause();
    out.try_send(OutboundRouteUpdate {
        exact_export_snapshot: snapshot,
        next_hop_override: vec![None; announce.len()].into(),
        announce: announce.into(),
        shared_group_encode: Some(cell.clone()),
        ..Default::default()
    })
    .unwrap();
    for _ in 0..100 {
        if cell.cell.get().is_some() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(cell.cell.get().is_some());
    {
        let handler = mgr.handle_session_notification(notice);
        tokio::pin!(handler);
        // The primary answers QueryState between slices, but holds the
        // conditional retirement behind the rest of the shared export.
        let mut sends = 0;
        for _ in 0..100 {
            let before = primary.capacity();
            tokio::select! {
                biased;
                () = &mut handler => panic!("takeover completed before the retirement probe"),
                () = std::future::ready(()) => {}
            }
            if primary.capacity() < before {
                sends += 1;
                if sends == 2 {
                    break;
                }
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(sends, 2);
        // Poll the owner before yielding back to the encoder. The old
        // primary is still Established until it claims the retirement.
        let (reply, mut active) = oneshot::channel();
        ready
            .try_send(PeerManagerReadinessQuery::ActivePeers { reply })
            .unwrap();
        tokio::select! {
            biased;
            () = &mut handler => panic!("retirement must wait for the encoder"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(active.try_recv(), Ok(1));
        handler.await;
    }
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);
}

fn gauge_value(metrics: &BgpMetrics, family_name: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == family_name)?
        .get_metric()
        .first()
        .map(|metric| metric.get_gauge().get_value())
}

fn plain_open(asn: u32, router_id: Ipv4Addr) -> OpenMessage {
    OpenMessage {
        version: 4,
        my_as: u16::try_from(asn).unwrap(),
        hold_time: 90,
        bgp_identifier: router_id,
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn },
        ],
    }
}

fn gr_open(asn: u32, router_id: Ipv4Addr, hold_time: u16, restart_time: u16) -> OpenMessage {
    OpenMessage {
        version: 4,
        my_as: u16::try_from(asn).unwrap(),
        hold_time,
        bgp_identifier: router_id,
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn },
            Capability::GracefulRestart {
                restart_state: false,
                notification: true,
                restart_time,
                families: vec![GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                }],
            },
        ],
    }
}

pub(super) fn end_of_rib() -> Message {
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &[],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

async fn establish_with(mgr: &mut PeerManager, client: &mut TcpStream, open: OpenMessage) {
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(client, &mut buf))
            .await
            .expect("peer sends OPEN"),
        Message::Open(_)
    ));
    send_bgp_message(client, &Message::Open(open)).await;
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(client, &mut buf))
            .await
            .expect("peer sends KEEPALIVE"),
        Message::Keepalive
    ));
    send_bgp_message(client, &Message::Keepalive).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !mgr.peers[&key(MEMBER)].handle().is_established() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("session establishes");
    while let Ok(notice) = mgr.session_notify_rx.try_recv() {
        mgr.handle_session_notification(notice).await;
    }
}

pub(super) async fn read_to_close(stream: &mut TcpStream) -> Vec<Message> {
    let mut buf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .expect("connection closes");
    let mut messages = Vec::new();
    while let Ok(Some(len)) = peek_message_length(&buf, rustbgpd_wire::MAX_MESSAGE_LEN) {
        let len = usize::from(len);
        if buf.len() < len {
            break;
        }
        let mut frame = buf.split_to(len).freeze();
        messages.push(decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap());
    }
    messages
}

async fn wait_candidate_open(mgr: &mut PeerManager, candidate: u64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notice = mgr.session_notify_rx.recv().await.unwrap();
            let done = matches!(
                notice,
                SessionNotification::OpenReceived { session_id, .. } if session_id == candidate
            );
            mgr.handle_session_notification(notice).await;
            if done {
                return;
            }
        }
    })
    .await
    .expect("candidate reports OPEN");
}

async fn wait_back_to_idle(mgr: &mut PeerManager, target: u64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notice = mgr.session_notify_rx.recv().await.unwrap();
            let done = matches!(
                notice,
                SessionNotification::BackToIdle { session_id, .. } if session_id == target
            );
            mgr.handle_session_notification(notice).await;
            if done {
                return;
            }
        }
    })
    .await
    .expect("session reports BackToIdle");
}

/// Start an Established-takeover reconnect candidate and answer its OPEN.
/// Use `offer_takeover` for an OPEN that the manager must refuse.
/// When the old session answers the state query for that OPEN too late, the
/// manager drops the candidate; connect again then, as a peer does.
pub(super) async fn start_takeover(mgr: &mut PeerManager, open: OpenMessage) -> (TcpStream, u64) {
    let old = mgr.peers[&key(MEMBER)].session_id();
    loop {
        let started = tokio::time::Instant::now();
        let (new, candidate) = offer_takeover(mgr, open.clone()).await;
        let dropped = mgr
            .peers
            .get(&key(MEMBER))
            .is_some_and(|member| member.session_id() == old && member.pending_inbound.is_none());
        if !dropped || started.elapsed() < super::super::super::PEER_QUERY_TIMEOUT {
            return (new, candidate);
        }
    }
}

async fn offer_takeover(mgr: &mut PeerManager, open: OpenMessage) -> (TcpStream, u64) {
    let mut new = accept_at(mgr, MEMBER).await;
    let candidate = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .map(|pending| pending.session_id)
        .expect("restarting dynamic member becomes a collision candidate");
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut new, &mut buf))
            .await
            .expect("candidate sends OPEN"),
        Message::Open(_)
    ));
    send_bgp_message(&mut new, &Message::Open(open)).await;
    wait_candidate_open(mgr, candidate).await;
    (new, candidate)
}

fn assert_member_counts(mgr: &PeerManager, metrics: &BgpMetrics, flaps: u64, updates: u64) {
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(
        gauge_value(metrics, "bgp_dynamic_neighbor_slots_used"),
        Some(1.0)
    );
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), flaps);
    assert_eq!(
        mgr.neighbor_counters[&key(MEMBER)].updates_received(),
        updates
    );
}

fn retention_gauge(metrics: &BgpMetrics) -> Option<f64> {
    member_gauge(
        metrics,
        "bgp_dynamic_neighbor_retained_until_timestamp_seconds",
    )
}

async fn open_and_drop_retained_reconnect(mgr: &mut PeerManager, open: OpenMessage) {
    let mut stream = accept(mgr).await;
    let session_id = mgr.peers[&key(MEMBER)].session_id();
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut stream, &mut buf)
        )
        .await
        .unwrap(),
        Message::Open(_)
    ));
    send_bgp_message(&mut stream, &Message::Open(open)).await;
    wait_candidate_open(mgr, session_id).await;
    drop(stream);
    wait_back_to_idle(mgr, session_id).await;
}

/// Cases 1, 2, 4, and 8: at `dynamic_neighbor_limit = 1`, a member reconnects
/// while Established (needs no second slot), fails before Established, a third
/// connection arrives while retained (needs no second slot) and also fails, and
/// when the original restart deadline lapses the routes are withdrawn and the
/// member, slot, metrics, and counter block clean up to zero. Throughout every
/// transition the counter block is never double-counted.
#[tokio::test]
async fn takeover_failure_third_reconnect_and_expiry_keep_exact_counters_and_slot() {
    let (mut mgr, rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .gr_restart_time = Some(1);

    let mut old = accept(&mut mgr).await;
    let open = gr_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2), 90, 120);
    establish_with(&mut mgr, &mut old, open.clone()).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .expect("resolved RIB handle");
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
    assert_member_counts(&mgr, &metrics, 0, 1);
    assert_eq!(retention_gauge(&metrics), None);

    // Takeover at limit = 1 needs no second slot; dormant retention keeps gauge clear.
    let (second, second_id) = start_takeover(&mut mgr, open.clone()).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), second_id);
    assert_eq!(mgr.retained_dynamic[&key(MEMBER)].check_at, None);
    assert_eq!(retention_gauge(&metrics), None);
    assert_member_counts(&mgr, &metrics, 1, 1);
    let (_, first_ret) = until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 1
    })
    .await;
    let original_deadline = first_ret
        .next_deadline
        .expect("original restart timer armed");

    // Candidate fails before Established -> enters idle retained_dynamic.
    drop(second);
    wait_back_to_idle(&mut mgr, second_id).await;
    assert!(mgr.peers.is_empty());
    assert!(mgr.retained_dynamic[&key(MEMBER)].check_at.is_some());
    assert!(retention_gauge(&metrics).is_some());
    assert_member_counts(&mgr, &metrics, 1, 1);
    assert_eq!(
        retention(&rib_tx, peer).await.next_deadline,
        Some(original_deadline)
    );

    // Third connection arrives while retained at limit = 1 and also fails.
    open_and_drop_retained_reconnect(&mut mgr, open).await;
    assert!(mgr.peers.is_empty());
    assert_member_counts(&mgr, &metrics, 1, 1);

    // The original restart deadline expires in the RIB, then settle cleans up.
    tokio::time::pause();
    tokio::time::advance(original_deadline - tokio::time::Instant::now()).await;
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 0 && ret.stale_routes == 0
    })
    .await;
    let entry = mgr.retained_dynamic.get_mut(&key(MEMBER)).unwrap();
    entry.ours_until = None;
    entry.check_at = Some(tokio::time::Instant::now());
    settle(&mut mgr).await;

    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert_eq!(
        gauge_value(&metrics, "bgp_dynamic_neighbor_slots_used"),
        Some(0.0)
    );
    assert_eq!(retention_gauge(&metrics), None);
    assert!(!mgr.neighbor_counters.contains_key(&key(MEMBER)));
    loc_rib_count(&rib_tx).await;
    assert!(!peer.is_live(), "RIB identity released");
    drop(old);
    rib_task.abort();
}

/// Case 2 (success path): after takeover candidate fails before Established, a
/// third connection arrives while retained, establishes, refreshes the route,
/// and clears the stale mark with exact counters and one slot.
#[tokio::test]
async fn third_connection_after_failed_takeover_completes_restart() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let (second, second_id) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    drop(second);
    wait_back_to_idle(&mut mgr, second_id).await;
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));

    let mut third = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut third).await;
    assert_eq!(
        mgr.peers[&key(MEMBER)].transport_config.rib_peer.get(),
        Some(peer)
    );
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 1);

    announce_burst(&mut third, 1, 1).await;
    send_bgp_message(&mut third, &end_of_rib()).await;
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 0
    })
    .await;
    // The route alone ends the stale state. The End-of-RIB counts as an UPDATE
    // once the session reads it.
    tokio::time::timeout(Duration::from_secs(5), async {
        while mgr.neighbor_counters[&key(MEMBER)].updates_received() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session reads the End-of-RIB");

    // Scenario B: a second takeover while this resumed session is Established
    // supersedes the earlier dormant retention without losing or double-counting
    // counters.
    let (mut fourth, fourth_id) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), fourth_id);
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 2);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 3);
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut fourth, &mut buf)
        )
        .await
        .expect("fourth sends KEEPALIVE"),
        Message::Keepalive
    ));
    drop(fourth);
    wait_back_to_idle(&mut mgr, fourth_id).await;
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 2);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 3);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);

    drop(old);
    drop(third);
    rib_task.abort();
}

/// Case 1 (OPEN refused & hold timer):
/// - An OPEN refused by the candidate (wrong AS, or our own AS on an eBGP-only
///   range) drops the candidate and leaves the Established session untouched.
/// - A promoted candidate whose hold timer expires enters idle retention under
///   the original restart timer without double-counting counters.
#[tokio::test]
async fn takeover_open_refused_keeps_old_and_hold_timer_keeps_stale_routes() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    // Enable route_server_client (eBGP-only mode) on the dynamic peer group.
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .route_server_client = Some(true);

    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    // OPEN from our own AS (65001) on an eBGP-only range is refused by the
    // candidate's FSM (Bad Peer AS); the old session stays Established.
    let mut bad_asn = accept_at(&mut mgr, MEMBER).await;
    let bad_id = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("candidate spawned")
        .session_id;
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut bad_asn, &mut buf)
        )
        .await
        .unwrap(),
        Message::Open(_)
    ));
    send_bgp_message(&mut bad_asn, &Message::Open(restarting_open(65001))).await;
    wait_back_to_idle(&mut mgr, bad_id).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    drop(bad_asn);

    // Valid takeover with 3 s hold timer; peer never sends KEEPALIVE so the
    // candidate's hold timer expires and sends Hold Timer Expired -> BackToIdle.
    let (_stalled, stalled_id) = start_takeover(
        &mut mgr,
        gr_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2), 3, 120),
    )
    .await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), stalled_id);
    wait_back_to_idle(&mut mgr, stalled_id).await;

    assert!(mgr.peers.is_empty());
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 1);
    drop(old);
    rib_task.abort();
}

#[tokio::test]
async fn removing_a_range_refuses_a_new_collision_during_open_sent() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut first = accept(&mut mgr).await;
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut first, &mut buf)
        )
        .await
        .unwrap(),
        Message::Open(_)
    ));
    let session = mgr.peers[&key(MEMBER)].session_id();
    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    let mut second = accept_at(&mut mgr, MEMBER).await;
    let member = &mgr.peers[&key(MEMBER)];
    assert!(member.pending_inbound.is_none());
    assert_eq!(member.session_id(), session);
    assert_eq!(read_to_close(&mut second).await.len(), 0);
    rib_task.abort();
}

/// Case 3 + admission gates: deleting the range before accept or mid-takeover,
/// staging a config snapshot, or a TCP-AO protection mismatch all refuse
/// takeover and keep the Established session untouched.
#[tokio::test]
async fn takeover_respects_range_removal_and_admission_gates() {
    // 3a: range removed before accept -> dropped before OPEN.
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    let mut dropped = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(read_to_close(&mut dropped).await.len(), 0);
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    drop(old);
    rib_task.abort();

    // 3b: range removed mid-takeover (after candidate spawned, before OPEN
    // resolves) -> candidate closed with Cease 6/7, old session kept.
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    let mut mid = accept_at(&mut mgr, MEMBER).await;
    let mid_id = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("candidate spawned while range present")
        .session_id;
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut mid, &mut buf))
            .await
            .unwrap(),
        Message::Open(_)
    ));
    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    send_bgp_message(&mut mid, &Message::Open(restarting_open(MEMBER_ASN))).await;
    wait_candidate_open(&mut mgr, mid_id).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    let sent = read_to_close(&mut mid).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::Keepalive)),
        "refused candidate must not send KEEPALIVE: {sent:?}"
    );
    drop(old);
    rib_task.abort();

    // 3c: staged config snapshot and TCP-AO protection mismatch block accept.
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    mgr.config_snapshot_staged = true;
    let mut staged_conn = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(read_to_close(&mut staged_conn).await.len(), 0);
    mgr.config_snapshot_staged = false;

    mgr.dynamic_ranges[0].tcp_ao = Some(rustbgpd_transport::TcpAoKeyring(Vec::new()));
    let mut mismatch = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(read_to_close(&mut mismatch).await.len(), 0);
    drop(old);
    rib_task.abort();
}

/// Case 3 (disable, post-promotion range removal, and idle release):
/// disabling during takeover stops pending and primary; deleting the range
/// after promotion preserves an enabled member until it goes idle, and idle
/// release of a disabled member cleans up the dormant retention.
#[tokio::test]
async fn takeover_respects_disable_post_promotion_removal_and_idle_release() {
    // Disabling during takeover closes the pending candidate and stops primary.
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    let _pending_stream = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_some());
    mgr.disable_peer(key(MEMBER), None).await.unwrap();
    assert!(!mgr.peers[&key(MEMBER)].enabled);
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    let mut after_disable = accept_at(&mut mgr, MEMBER).await;
    assert_eq!(read_to_close(&mut after_disable).await.len(), 0);
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    drop(old);
    rib_task.abort();

    // Range removed AFTER promotion, then candidate fails -> deleted at next
    // retention check, routes withdrawn, slot returns to 0.
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
    let (second, second_id) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    drop(second);
    wait_back_to_idle(&mut mgr, second_id).await;
    settle(&mut mgr).await;
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 0 && ret.stale_routes == 0
    })
    .await;
    drop(old);
    rib_task.abort();

    // Idle release after range removal preserves the enabled promoted member,
    // and once disabled cleans up both the peer and its dormant retention.
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
    let (_second, _second_id) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    assert_eq!(
        mgr.release_unadmitted_idle_dynamic().await,
        0,
        "enabled promoted member survives range removal"
    );
    assert!(mgr.peers.contains_key(&key(MEMBER)));
    mgr.peers.get_mut(&key(MEMBER)).unwrap().enabled = false;
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    assert!(mgr.peers.is_empty());
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    drop(old);
    rib_task.abort();
}

/// Case 5: OPEN without GR (even with a higher router ID) is closed as a plain
/// collision; OPEN with GR and a different router ID replaces the Established
/// session as for static neighbors; a non-GR Established session drops the
/// reconnect before its OPEN.
#[tokio::test]
async fn takeover_without_gr_and_with_different_router_id_matches_static() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    // OPEN without GR (higher router ID 10.0.0.99) -> dropped, old kept.
    let (mut no_gr, _) = offer_takeover(
        &mut mgr,
        plain_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 99)),
    )
    .await;
    let sent = read_to_close(&mut no_gr).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::Keepalive)),
        "no-GR candidate must not send KEEPALIVE: {sent:?}"
    );
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);

    // OPEN with GR and a different router ID (lower than local 10.0.0.1) ->
    // replaces Established session just like static neighbors.
    let (mut other_stream, other_session_id) = start_takeover(
        &mut mgr,
        gr_open(MEMBER_ASN, Ipv4Addr::new(1, 1, 1, 1), 90, 120),
    )
    .await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), other_session_id);
    assert_ne!(other_session_id, old_session);
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut other_stream, &mut buf)
        )
        .await
        .unwrap(),
        Message::Keepalive
    ));
    drop(old);
    drop(other_stream);
    rib_task.abort();

    // Non-GR Established dynamic session drops reconnect before its OPEN.
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_with(
        &mut mgr,
        &mut old,
        plain_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2)),
    )
    .await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    let mut dropped = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(read_to_close(&mut dropped).await.len(), 0);
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    drop(old);
    rib_task.abort();
}

/// Case 6: a late `BackToIdle` from the retired old session after the new
/// session is Established is ignored as stale and does not disturb the new
/// session or its routes.
#[tokio::test]
async fn late_old_session_back_to_idle_after_new_established_is_ignored() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let (mut new, new_id) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut new, &mut buf))
            .await
            .unwrap(),
        Message::Keepalive
    ));
    send_bgp_message(&mut new, &Message::Keepalive).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !mgr.peers[&key(MEMBER)].handle().is_established() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("new session establishes");

    // Inject a late BackToIdle for the retired old session.
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: old_session,
        role: SessionRole::Primary,
        peer_addr: MEMBER,
    })
    .await;

    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), new_id);
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    drop(old);
    drop(new);
    rib_task.abort();
}

/// Case 7 + Case 8: a takeover candidate without an OPEN gives way to the
/// member's next connection, which leaves the session, its routes and the
/// slot alone; once the takeover candidate is promoted into `OpenConfirm`, the OPEN on a third connection from the member replaces it
/// cleanly, absorbs counters without double-counting, and if it then fails
/// before Established the original session's retention still survives.
#[tokio::test]
async fn collision_during_takeover_and_in_open_confirm_preserves_retention_and_counters() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let old_id = mgr.peers[&key(MEMBER)].session_id();
    let pending_id = |mgr: &PeerManager| {
        let pending = mgr.peers[&key(MEMBER)].pending_inbound.as_ref();
        pending.expect("candidate pending").session_id
    };
    let mut silent = accept_at(&mut mgr, MEMBER).await;
    let silent_id = pending_id(&mgr);
    let mut second = accept_at(&mut mgr, MEMBER).await;
    let second_id = pending_id(&mgr);
    assert_ne!(second_id, silent_id);
    let sent = read_to_close(&mut silent).await;
    assert!(
        matches!(&sent[..], [Message::Open(_), Message::Notification(n)] if n.subcode == 7),
        "{sent:?}"
    );
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_id);
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 0);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);

    // Promote second into OpenConfirm (do NOT send KEEPALIVE yet).
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut second, &mut buf)
        )
        .await
        .unwrap(),
        Message::Open(_)
    ));
    send_bgp_message(&mut second, &Message::Open(restarting_open(MEMBER_ASN))).await;
    wait_candidate_open(&mut mgr, second_id).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), second_id);
    let retained_at = mgr.retained_dynamic[&key(MEMBER)].retained_at;

    // A third connection arrives while second is in OpenConfirm. The member
    // opened both, so third replaces second only with its own OPEN.
    let mut third = accept_at(&mut mgr, MEMBER).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), second_id);
    let third_id = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("third waits for its OPEN")
        .session_id;
    assert_eq!(mgr.dynamic_peer_count, 1);

    let mut third_buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut third, &mut third_buf)
        )
        .await
        .unwrap(),
        Message::Open(_)
    ));
    send_bgp_message(&mut third, &Message::Open(restarting_open(MEMBER_ASN))).await;
    wait_candidate_open(&mut mgr, third_id).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), third_id);
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 1);

    // Third also fails before Established: original session 1 retention stands
    // and the retained RIB slot is restored.
    drop(third);
    wait_back_to_idle(&mut mgr, third_id).await;
    assert!(mgr.peers.is_empty());
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
    assert_eq!(mgr.retained_dynamic[&key(MEMBER)].retained_at, retained_at);
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 1);
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
    drop(old);
    drop(second);
    rib_task.abort();
}

/// The member of an accept-any range establishes, connects again and loses the
/// first connection, all before the manager handles its first OPEN. The new
/// session runs on the handle of the old one, which must stay live.
#[tokio::test]
async fn takeover_before_the_old_open_is_handled_keeps_the_handle() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    send_bgp_message(&mut old, &Message::Open(restarting_open(MEMBER_ASN))).await;
    send_bgp_message(&mut old, &Message::Keepalive).await;
    let until_established = async |mgr: &PeerManager, want: bool| {
        tokio::time::timeout(Duration::from_secs(10), async {
            while mgr.peers[&key(MEMBER)].handle().is_established() != want {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the old session changes state");
    };
    until_established(&mgr, true).await;
    let mut new = accept_at(&mut mgr, MEMBER).await;
    let new_id = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("the reconnect waits for its OPEN")
        .session_id;
    drop(old);
    until_established(&mgr, false).await;
    while let Ok(notice) = mgr.session_notify_rx.try_recv() {
        mgr.handle_session_notification(notice).await;
    }
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), new_id);

    establish_restarting(&mut mgr, &mut new).await;
    announce_burst(&mut new, 1, 1).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
    rib_task.abort();
}

/// The ids of the member's session and of its candidate.
fn member_sessions(mgr: &PeerManager) -> [Option<u64>; 2] {
    let member = mgr.peers.get(&key(MEMBER));
    let pending = member.and_then(|m| m.pending_inbound.as_ref());
    [
        member.map(crate::peer_manager::peer_table::ManagedPeer::session_id),
        pending.map(|pending| pending.session_id),
    ]
}

/// Handle the notices as they come until session `id` is Established
/// (`true`) or gone.
async fn establishes(mgr: &mut PeerManager, id: u64) -> bool {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            while let Ok(notice) = mgr.session_notify_rx.try_recv() {
                mgr.handle_session_notification(notice).await;
            }
            mgr.reconcile_retained_dynamic_candidates();
            mgr.release_orphaned_retained_handles();
            let sessions = member_sessions(mgr);
            if !sessions.contains(&Some(id)) {
                return false;
            }
            if sessions[0] == Some(id) && mgr.peers[&key(MEMBER)].handle().is_established() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the session establishes or ends")
}

/// Connect as `asn` until a session establishes, as a peer does. `client` is
/// a first connection that is already accepted.
async fn establish_as(mgr: &mut PeerManager, mut client: TcpStream, asn: u32) -> TcpStream {
    for _ in 0..3 {
        let sessions = member_sessions(mgr);
        let id = sessions[1].or(sessions[0]).expect("a session");
        read_first_open(&mut client).await;
        send_bgp_message(&mut client, &Message::Open(restarting_open(asn))).await;
        send_bgp_message(&mut client, &Message::Keepalive).await;
        if establishes(mgr, id).await {
            // Notices that came with the last step.
            assert!(establishes(mgr, id).await, "AS {asn} stays Established");
            return client;
        }
        client = accept_at(mgr, MEMBER).await;
    }
    panic!("AS {asn} never establishes");
}

/// The new speaker has nothing of the old one: `peer` is gone with its route,
/// and the new session's own route stays.
async fn assert_new_speaker(
    mgr: &mut PeerManager,
    rib_tx: &mpsc::Sender<RibUpdate>,
    client: &mut TcpStream,
    peer: PeerId,
    asn: u32,
) {
    let own = mgr.rib_peer_of(&key(MEMBER));
    assert_ne!(own, peer, "another AS gets its own identity");
    announce_with_path(client, 2, 1, vec![asn]).await;
    send_bgp_message(client, &end_of_rib()).await;
    settle(mgr).await;
    until_retention(rib_tx, own, |installed, ret| {
        installed == 1 && ret.stale_routes == 0
    })
    .await;
    assert_eq!(retention(rib_tx, peer).await.stale_routes, 0);
    assert!(own.is_live());
    assert!(!peer.is_live(), "the old identity is released");
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.peers[&key(MEMBER)].remote_asn, asn);
    assert_eq!(mgr.dynamic_peer_count, 1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while mgr.neighbor_counters[&key(MEMBER)].updates_received() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the session reads both UPDATEs");
    let counters = &mgr.neighbor_counters[&key(MEMBER)];
    assert_eq!((counters.flaps(), counters.updates_received()), (0, 2));
}

/// The member of an accept-any range has a session from one AS with a route,
/// and the manager has not handled that session's OPEN. `silent` more
/// connections come, then one that gets an OPEN from `asn`: the same speaker
/// continues the old one, and another one starts afresh.
async fn reconnect_before_the_old_open(asn: u32, silent: usize, old_ends_first: bool) {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    send_bgp_message(&mut old, &Message::Open(restarting_open(MEMBER_ASN))).await;
    send_bgp_message(&mut old, &Message::Keepalive).await;
    let old_id = mgr.peers[&key(MEMBER)].session_id();
    let until_established = async |mgr: &PeerManager, want: bool| {
        tokio::time::timeout(Duration::from_secs(10), async {
            while mgr.peers[&key(MEMBER)].handle().is_established() != want {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the old session changes state");
    };
    until_established(&mgr, true).await;
    announce_burst(&mut old, 1, 1).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let mut lost = Vec::new();
    for _ in 0..silent {
        lost.push(accept_at(&mut mgr, MEMBER).await);
    }
    let mut new = accept_at(&mut mgr, MEMBER).await;
    if old_ends_first {
        drop(old);
        until_established(&mgr, false).await;
        if asn != MEMBER_ASN {
            // It shares the old session's identity, so it refuses the OPEN
            // by itself, before the manager looks at it.
            let id = member_sessions(&mgr)[1].expect("the reconnect waits for its OPEN");
            while let Ok(notice) = mgr.session_notify_rx.try_recv() {
                mgr.handle_session_notification(notice).await;
            }
            assert_eq!(member_sessions(&mgr), [Some(id), None]);
            read_first_open(&mut new).await;
            send_bgp_message(&mut new, &Message::Open(restarting_open(asn))).await;
            let end = next_notice(&mut mgr, |_| true).await;
            assert!(
                matches!(end, SessionNotification::BackToIdle { session_id, .. } if session_id == id),
                "{end:?}"
            );
            mgr.handle_session_notification(end).await;
            assert_eq!(mgr.retained_dynamic[&key(MEMBER)].remote_asn, MEMBER_ASN);
            assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
            new = accept(&mut mgr).await;
        }
    } else if asn != MEMBER_ASN {
        // The old session is up: another AS does not end it.
        let mut refused = new;
        let id = member_sessions(&mgr)[1].expect("the reconnect waits for its OPEN");
        read_first_open(&mut refused).await;
        send_bgp_message(&mut refused, &Message::Open(restarting_open(asn))).await;
        assert!(!establishes(&mut mgr, id).await);
        assert_eq!(member_sessions(&mgr), [Some(old_id), None]);
        assert!(mgr.peers[&key(MEMBER)].handle().is_established());
        assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
        assert_eq!(loc_rib_count(&rib_tx).await, 1);
        rib_task.abort();
        return;
    }

    let mut new = establish_as(&mut mgr, new, asn).await;
    if asn == MEMBER_ASN {
        assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
        assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
        assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
        assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 1);
        send_bgp_message(&mut new, &end_of_rib()).await;
        until_retention(&rib_tx, peer, |installed, _| installed == 0).await;
        assert!(peer.is_live());
    } else {
        assert_new_speaker(&mut mgr, &rib_tx, &mut new, peer, asn).await;
    }
    rib_task.abort();
}

#[tokio::test]
async fn reconnect_before_the_old_open_from_the_same_as_continues_the_neighbor() {
    for silent in [0, 1] {
        for old_ends_first in [true, false] {
            reconnect_before_the_old_open(MEMBER_ASN, silent, old_ends_first).await;
        }
    }
}

#[tokio::test]
async fn reconnect_before_the_old_open_from_another_as_is_a_new_speaker() {
    for silent in [0, 1] {
        for old_ends_first in [true, false] {
            reconnect_before_the_old_open(65099, silent, old_ends_first).await;
        }
    }
}

/// The second connection arrives while the first still waits for its OPEN, so
/// neither is bound to an AS. The first then establishes from one AS and ends.
/// The second continues it from the same AS, but not from another: neither when its OPEN is
/// handled before the end of the first (`second_open_first`), nor when the
/// OPEN of the first already finds that session gone. In the latter case the
/// second can establish before its own OPEN is handled, and its route goes
/// with it.
#[tokio::test]
async fn a_second_connection_continues_an_ended_first_only_from_its_as() {
    for (second_open_first, second_asn) in [(true, 65099), (false, 65099), (false, MEMBER_ASN)] {
        let (mut mgr, rib_tx, rib_task) = manager_with_rib();
        let mut first = accept(&mut mgr).await;
        let mut second = accept_at(&mut mgr, MEMBER).await;
        let second_id = member_sessions(&mgr)[1].expect("the second waits for its OPEN");
        read_first_open(&mut first).await;
        send_bgp_message(&mut first, &Message::Open(restarting_open(MEMBER_ASN))).await;
        let is_open = |notice: &SessionNotification| {
            matches!(notice, SessionNotification::OpenReceived { .. })
        };
        let first_open = next_notice(&mut mgr, is_open).await;
        let mut waiting = vec![first_open];
        if second_open_first {
            // Handled in OpenConfirm, the first OPEN decides nothing.
            mgr.handle_session_notification(waiting.remove(0)).await;
        }
        send_bgp_message(&mut first, &Message::Keepalive).await;
        announce_burst(&mut first, 1, 1).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !mgr.peers[&key(MEMBER)].handle().is_established() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the first establishes");
        let peer = mgr.rib_peer_of(&key(MEMBER));
        until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

        if second_open_first {
            read_first_open(&mut second).await;
            send_bgp_message(&mut second, &Message::Open(restarting_open(65099))).await;
            waiting.push(next_notice(&mut mgr, is_open).await);
        }
        drop(first);
        waiting.push(
            next_notice(&mut mgr, |notice| {
                matches!(notice, SessionNotification::BackToIdle { .. })
            })
            .await,
        );
        for notice in waiting {
            mgr.handle_session_notification(notice).await;
        }
        if second_asn == MEMBER_ASN {
            assert_eq!(member_sessions(&mgr), [Some(second_id), None]);
            establish_restarting(&mut mgr, &mut second).await;
            assert_eq!(member_sessions(&mgr), [Some(second_id), None]);
            assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
            assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
            assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
            rib_task.abort();
            continue;
        }
        if !second_open_first {
            assert_eq!(member_sessions(&mgr), [Some(second_id), None]);
            read_first_open(&mut second).await;
            send_bgp_message(&mut second, &Message::Open(restarting_open(65099))).await;
            send_bgp_message(&mut second, &Message::Keepalive).await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !mgr.peers[&key(MEMBER)].handle().is_established() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("the second establishes");
            announce_with_path(&mut second, 3, 1, vec![65099]).await;
            until_retention(&rib_tx, peer, |installed, _| installed == 2).await;
            let open = next_notice(&mut mgr, is_open).await;
            // A policy walk that owns the actor holds the notice.
            assert!(mgr.begin_owned_walk());
            mgr.handle_session_notification(open).await;
            assert_eq!(member_sessions(&mgr), [Some(second_id), None]);
            mgr.end_owned_walk();
        }
        assert!(!establishes(&mut mgr, second_id).await);
        let sent = read_to_close(&mut second).await;
        assert!(
            matches!(sent.last(), Some(Message::Notification(n)) if n.subcode == 7),
            "{sent:?}"
        );
        let kept = usize::from(second_open_first);
        assert_eq!(mgr.retained_dynamic.len(), kept);
        until_retention(&rib_tx, peer, |installed, ret| {
            installed == kept && ret.stale_routes == kept
        })
        .await;
        let reconnect = accept(&mut mgr).await;
        let mut new = establish_as(&mut mgr, reconnect, 65099).await;
        assert_new_speaker(&mut mgr, &rib_tx, &mut new, peer, 65099).await;
        rib_task.abort();
    }
}

/// Answer the OPEN on `client` as `asn`, announce the route `net` and wait
/// until the RIB holds `installed` routes. Returns the session's OPEN notice,
/// unhandled.
async fn establish_unhandled(
    mgr: &mut PeerManager,
    rib_tx: &mpsc::Sender<RibUpdate>,
    client: &mut TcpStream,
    asn: u32,
    net: u8,
    installed: usize,
) -> SessionNotification {
    read_first_open(client).await;
    send_bgp_message(client, &Message::Open(restarting_open(asn))).await;
    send_bgp_message(client, &Message::Keepalive).await;
    announce_with_path(client, net, 1, vec![asn]).await;
    let open = next_notice(mgr, |notice| {
        matches!(notice, SessionNotification::OpenReceived { .. })
    })
    .await;
    until_retention(rib_tx, mgr.rib_peer_of(&key(MEMBER)), |routes, _| {
        routes == installed
    })
    .await;
    open
}

/// The end of the primary session after its connection is lost, unhandled.
async fn end_unhandled(mgr: &mut PeerManager, client: TcpStream) -> SessionNotification {
    drop(client);
    next_notice(mgr, |notice| {
        matches!(notice, SessionNotification::BackToIdle { .. })
    })
    .await
}

/// A connection from another AS establishes on the retained identity and ends
/// as a graceful restart, both before its OPEN is handled, also with its next
/// connection waiting. The routes under that identity are its own by then, so
/// neither speaker may resume it.
#[tokio::test]
async fn another_as_that_established_and_ended_leaves_no_identity_behind() {
    for reconnected in [false, true] {
        let (mut mgr, rib_tx, rib_task) = manager_with_rib();
        let mut first = accept(&mut mgr).await;
        let mut second = accept_at(&mut mgr, MEMBER).await;
        let open = establish_unhandled(&mut mgr, &rib_tx, &mut first, MEMBER_ASN, 1, 1).await;
        let end = end_unhandled(&mut mgr, first).await;
        mgr.handle_session_notification(open).await;
        mgr.handle_session_notification(end).await;
        let peer = mgr.rib_peer_of(&key(MEMBER));
        assert_eq!(mgr.retained_dynamic[&key(MEMBER)].remote_asn, MEMBER_ASN);

        let open = establish_unhandled(&mut mgr, &rib_tx, &mut second, 65099, 3, 2).await;
        assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
        let _third = if reconnected {
            Some(accept_at(&mut mgr, MEMBER).await)
        } else {
            None
        };
        assert_eq!(member_sessions(&mgr)[1].is_some(), reconnected);
        let end = end_unhandled(&mut mgr, second).await;
        mgr.handle_session_notification(open).await;
        mgr.handle_session_notification(end).await;

        assert_eq!(member_sessions(&mgr), [None, None]);
        assert!(mgr.retained_dynamic.is_empty());
        assert_eq!(mgr.dynamic_peer_count, 0);
        assert_eq!(loc_rib_count(&rib_tx).await, 0);
        assert!(!peer.is_live());
        let reconnect = accept(&mut mgr).await;
        let mut new = establish_as(&mut mgr, reconnect, 65099).await;
        assert_new_speaker(&mut mgr, &rib_tx, &mut new, peer, 65099).await;
        rib_task.abort();
    }
}

/// The operator disables the member while the OPEN of another AS on the
/// retained identity is still unhandled: the member stays, disabled.
#[tokio::test]
async fn a_disable_before_another_ass_open_is_handled_stands() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut first = accept(&mut mgr).await;
    let mut second = accept_at(&mut mgr, MEMBER).await;
    let open = establish_unhandled(&mut mgr, &rib_tx, &mut first, MEMBER_ASN, 1, 1).await;
    let end = end_unhandled(&mut mgr, first).await;
    mgr.handle_session_notification(open).await;
    mgr.handle_session_notification(end).await;
    let open = establish_unhandled(&mut mgr, &rib_tx, &mut second, 65099, 3, 2).await;

    mgr.disable_peer(key(MEMBER), None).await.unwrap();
    mgr.handle_session_notification(open).await;
    read_to_close(&mut second).await;
    settle(&mut mgr).await;
    let member = mgr.peers.get(&key(MEMBER)).expect("the member stays");
    assert!(!member.enabled);
    let mut refused = accept_at(&mut mgr, MEMBER).await;
    assert_eq!(read_to_close(&mut refused).await.len(), 0);
    rib_task.abort();
}

/// A retained member's address gets a connection from another AS, and one
/// more beside it that may resume the retained identity. The other AS's OPEN
/// releases that identity, so the second connection is closed.
#[tokio::test]
async fn a_released_identity_closes_the_candidate_that_would_resume_it() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    let open = establish_unhandled(&mut mgr, &rib_tx, &mut old, MEMBER_ASN, 1, 1).await;
    mgr.handle_session_notification(open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let end = end_unhandled(&mut mgr, old).await;
    mgr.handle_session_notification(end).await;

    let mut second = accept(&mut mgr).await;
    let mut third = accept_at(&mut mgr, MEMBER).await;
    let [second_id, Some(_)] = member_sessions(&mgr) else {
        panic!("the third connection waits for its OPEN");
    };
    read_first_open(&mut second).await;
    send_bgp_message(&mut second, &Message::Open(restarting_open(65099))).await;
    // Handled in OpenConfirm: an Established session closes the other anyway.
    let open = next_notice(&mut mgr, |notice| {
        matches!(notice, SessionNotification::OpenReceived { .. })
    })
    .await;
    mgr.handle_session_notification(open).await;
    let sent = read_to_close(&mut third).await;
    assert!(
        matches!(sent.last(), Some(Message::Notification(n)) if n.subcode == 7),
        "{sent:?}"
    );
    assert_eq!(member_sessions(&mgr), [second_id, None]);
    send_bgp_message(&mut second, &Message::Keepalive).await;
    assert!(establishes(&mut mgr, second_id.unwrap()).await);
    assert_new_speaker(&mut mgr, &rib_tx, &mut second, peer, 65099).await;
    rib_task.abort();
}

/// A retained member with one stale route, whose reconnect established,
/// announced a route and ended, all unhandled, while a further connection
/// waited with an identity slot of its own. That one is promoted, since the
/// reconnect's OPEN is handled before its end is reported.
struct EndedReconnect {
    mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    promoted: TcpStream,
    promoted_id: u64,
    peer: PeerId,
}

/// How that reconnect ended. All but `Lost` retain nothing.
#[derive(Clone, Copy, PartialEq)]
enum Ended {
    Lost,
    HardReset,
    RangeRemoved,
}

async fn ended_reconnect(ended: Ended) -> EndedReconnect {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    let open = establish_unhandled(&mut mgr, &rib_tx, &mut old, MEMBER_ASN, 1, 1).await;
    mgr.handle_session_notification(open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let end = end_unhandled(&mut mgr, old).await;
    mgr.handle_session_notification(end).await;

    let mut second = accept(&mut mgr).await;
    let promoted = accept_at(&mut mgr, MEMBER).await;
    let promoted_id = member_sessions(&mgr)[1].expect("the third connection waits");
    let open = establish_unhandled(&mut mgr, &rib_tx, &mut second, MEMBER_ASN, 3, 2).await;
    if ended == Ended::HardReset {
        let reset = rustbgpd_wire::NotificationMessage::new(
            rustbgpd_wire::NotificationCode::Cease,
            rustbgpd_wire::notification::cease_subcode::HARD_RESET,
            bytes::Bytes::from_static(&[6, 4]),
        );
        send_bgp_message(&mut second, &Message::Notification(reset)).await;
    }
    let end = end_unhandled(&mut mgr, second).await;
    if ended == Ended::RangeRemoved {
        mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    }
    mgr.handle_session_notification(open).await;
    mgr.handle_session_notification(end).await;
    mgr.release_orphaned_retained_handles();
    assert_eq!(member_sessions(&mgr), [Some(promoted_id), None]);
    EndedReconnect {
        mgr,
        rib_tx,
        rib_task,
        promoted,
        promoted_id,
        peer,
    }
}

async fn assert_member_gone(mgr: &mut PeerManager, rib_tx: &mpsc::Sender<RibUpdate>, peer: PeerId) {
    mgr.release_orphaned_retained_handles();
    assert!(mgr.peers.is_empty());
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    until_retention(rib_tx, peer, |installed, ret| {
        installed == 0 && ret.stale_routes == 0
    })
    .await;
    assert!(!peer.is_live(), "the identity is released");
}

/// The promoted connection opens: from the ended reconnect's AS it continues
/// that neighbor, else it is a new speaker.
#[tokio::test]
async fn a_connection_promoted_over_an_ended_reconnect_continues_its_as() {
    for asn in [MEMBER_ASN, 65099] {
        let EndedReconnect {
            mut mgr,
            rib_tx,
            rib_task,
            promoted,
            peer,
            ..
        } = ended_reconnect(Ended::Lost).await;
        let mut new = establish_as(&mut mgr, promoted, asn).await;
        if asn == MEMBER_ASN {
            assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
            until_retention(&rib_tx, peer, |installed, ret| {
                installed == 2 && ret.stale_routes == 2
            })
            .await;
            let counters = &mgr.neighbor_counters[&key(MEMBER)];
            assert_eq!((counters.flaps(), counters.updates_received()), (2, 2));
            send_bgp_message(&mut new, &end_of_rib()).await;
            until_retention(&rib_tx, peer, |installed, _| installed == 0).await;
            assert!(peer.is_live());
            assert_eq!(mgr.dynamic_peer_count, 1);
        } else {
            assert_new_speaker(&mut mgr, &rib_tx, &mut new, peer, asn).await;
        }
        rib_task.abort();
    }
}

/// The promoted connection ends without an OPEN: the neighbor stays retained,
/// and its next connection continues it.
#[tokio::test]
async fn a_connection_promoted_over_an_ended_reconnect_that_never_opens_keeps_the_neighbor() {
    let EndedReconnect {
        mut mgr,
        rib_tx,
        rib_task,
        promoted,
        promoted_id,
        peer,
    } = ended_reconnect(Ended::Lost).await;
    drop(promoted);
    wait_back_to_idle(&mut mgr, promoted_id).await;
    settle(&mut mgr).await;
    mgr.release_orphaned_retained_handles();
    assert!(mgr.peers.is_empty());
    let retained = &mgr.retained_dynamic[&key(MEMBER)];
    assert!(retained.theirs && retained.check_at.is_some());
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 2);
    assert_eq!(mgr.dynamic_peer_count, 1);

    let reconnect = accept(&mut mgr).await;
    let _new = establish_as(&mut mgr, reconnect, MEMBER_ASN).await;
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 2);
    rib_task.abort();
}

/// The ended reconnect left nothing retained. Its identity still belongs to
/// the record: the promoted connection continues it, releases it from another
/// AS, or leaves it to the next check when it never opens.
#[tokio::test]
async fn a_connection_promoted_over_a_reconnect_without_retention_leaves_no_identity_behind() {
    for (ended, asn) in [
        (Ended::HardReset, Some(MEMBER_ASN)),
        (Ended::HardReset, Some(65099)),
        (Ended::HardReset, None),
        (Ended::RangeRemoved, None),
    ] {
        let EndedReconnect {
            mut mgr,
            rib_tx,
            rib_task,
            promoted,
            promoted_id,
            peer,
        } = ended_reconnect(ended).await;
        if ended == Ended::HardReset {
            until_retention(&rib_tx, peer, |installed, _| installed == 0).await;
        }
        match asn {
            Some(MEMBER_ASN) => {
                let _new = establish_as(&mut mgr, promoted, MEMBER_ASN).await;
                assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
                assert!(peer.is_live());
                assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 2);
            }
            Some(asn) => {
                let mut new = establish_as(&mut mgr, promoted, asn).await;
                assert_new_speaker(&mut mgr, &rib_tx, &mut new, peer, asn).await;
            }
            None => {
                drop(promoted);
                wait_back_to_idle(&mut mgr, promoted_id).await;
                settle(&mut mgr).await;
                assert_member_gone(&mut mgr, &rib_tx, peer).await;
            }
        }
        rib_task.abort();
    }
}

/// The operator disables the member while the promoted connection has sent no
/// OPEN: the member stays with its identity until its range is removed.
#[tokio::test]
async fn a_member_disabled_after_that_promotion_releases_its_identity_with_its_range() {
    let EndedReconnect {
        mut mgr,
        rib_tx,
        rib_task,
        promoted,
        promoted_id,
        peer,
    } = ended_reconnect(Ended::Lost).await;
    mgr.disable_peer(key(MEMBER), None).await.unwrap();
    drop(promoted);
    wait_back_to_idle(&mut mgr, promoted_id).await;
    mgr.release_orphaned_retained_handles();
    assert_eq!(member_sessions(&mgr), [Some(promoted_id), None]);
    assert!(!mgr.peers[&key(MEMBER)].enabled);
    assert!(peer.is_live());
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));

    mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    assert_member_gone(&mut mgr, &rib_tx, peer).await;
    rib_task.abort();
}

/// The connection that waits beside a reconnect: silent, with its OPEN
/// handled first, or accepted once the reconnect had established.
#[derive(Clone, Copy, PartialEq)]
enum Waiting {
    Silent,
    OpenFirst,
    Reconnect,
}

/// A retained member's reconnect from `ended_asn` established, announced a
/// route and ended while a further connection waited. The manager handles all
/// of it together: the reconnect continues the retained neighbor or ends its
/// retention, and the connection that comes from `asn` finds what it left.
#[tokio::test]
async fn an_ended_reconnect_is_judged_by_its_own_open_first() {
    for waiting in [Waiting::Silent, Waiting::OpenFirst, Waiting::Reconnect] {
        for (ended_asn, asn) in [
            (MEMBER_ASN, MEMBER_ASN),
            (MEMBER_ASN, 65099),
            (65099, MEMBER_ASN),
            (65099, 65099),
        ] {
            let (mut mgr, rib_tx, rib_task) = manager_with_rib();
            let mut old = accept(&mut mgr).await;
            let open = establish_unhandled(&mut mgr, &rib_tx, &mut old, MEMBER_ASN, 1, 1).await;
            mgr.handle_session_notification(open).await;
            let peer = mgr.rib_peer_of(&key(MEMBER));
            let end = end_unhandled(&mut mgr, old).await;
            mgr.handle_session_notification(end).await;

            let mut second = accept(&mut mgr).await;
            let mut third = None;
            if waiting != Waiting::Reconnect {
                third = Some(accept_at(&mut mgr, MEMBER).await);
            }
            let mut notices = Vec::new();
            if let Some(third) = third.as_mut()
                && waiting == Waiting::OpenFirst
            {
                read_first_open(third).await;
                send_bgp_message(third, &Message::Open(restarting_open(asn))).await;
                let open = next_notice(&mut mgr, |notice| {
                    matches!(notice, SessionNotification::OpenReceived { .. })
                });
                notices.push(open.await);
            }
            notices
                .push(establish_unhandled(&mut mgr, &rib_tx, &mut second, ended_asn, 3, 2).await);
            let ended = mgr.rib_peer_of(&key(MEMBER));
            assert_eq!(ended == peer, ended_asn == MEMBER_ASN);
            if waiting == Waiting::Reconnect {
                third = Some(accept_at(&mut mgr, MEMBER).await);
            }
            notices.push(end_unhandled(&mut mgr, second).await);
            for notice in notices {
                mgr.session_notify_tx.send(notice).unwrap();
            }
            mgr.drain_ready_session_notifications(None).await;
            mgr.reconcile_retained_dynamic_candidates();
            mgr.release_orphaned_retained_handles();
            settle(&mut mgr).await;
            let stale = if ended == peer { 2 } else { 1 };
            assert_eq!(retention(&rib_tx, ended).await.stale_routes, stale);
            assert_eq!(peer.is_live(), ended == peer, "no identity is left behind");
            assert_eq!(mgr.dynamic_peer_count, 1);

            // Only the same neighbor's restart keeps its waiting connection.
            let promoted = waiting == Waiting::Reconnect && ended == peer;
            assert_eq!(member_sessions(&mgr)[0].is_some(), promoted);
            let reconnect = match third {
                Some(third) if promoted => third,
                _ => accept(&mut mgr).await,
            };
            let mut new = establish_as(&mut mgr, reconnect, asn).await;
            if asn == ended_asn {
                assert_eq!(mgr.rib_peer_of(&key(MEMBER)), ended);
                let counters = &mgr.neighbor_counters[&key(MEMBER)];
                assert_eq!(
                    (counters.flaps(), counters.updates_received()),
                    (stale as u64, stale as u64)
                );
            } else {
                assert_new_speaker(&mut mgr, &rib_tx, &mut new, ended, asn).await;
            }
            rib_task.abort();
        }
    }
}

/// Zero peer Restart Time: takeover must not assume retention when the retired
/// primary reports nothing retained (`theirs: false, ours_for: None`), and
/// when a real zero-Restart-Time peer fails its reconnect, settling confirms
/// the RIB holds no stale routes.
#[tokio::test]
async fn zero_peer_restart_time_does_not_assume_retention() {
    // Part A: when the retired session reports no retention at all (as under
    // Restart Time 0 with no helper retention), retain_dynamic_after_graceful_takeover
    // creates no retained_dynamic entry.
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_with(
        &mut mgr,
        &mut old,
        gr_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2), 90, 0),
    )
    .await;
    let session_id = mgr.peers[&key(MEMBER)].session_id();
    let registration = mgr.peers[&key(MEMBER)].handle().rib_registration_state();
    mgr.retain_dynamic_after_graceful_takeover(
        &key(MEMBER),
        session_id,
        session_id,
        &registration,
        HARD_RESET,
        false,
    );
    assert!(
        mgr.retained_dynamic.is_empty(),
        "zero-retention end must not create a retained_dynamic record"
    );
    drop(old);
    rib_task.abort();

    // Part B: real session with peer Restart Time = 0 and no LLGR. After
    // takeover and candidate failure, the RIB holds 0 stale routes and settle
    // clears `theirs`.
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_with(
        &mut mgr,
        &mut old,
        gr_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2), 90, 0),
    )
    .await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let (second, second_id) = start_takeover(
        &mut mgr,
        gr_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2), 90, 0),
    )
    .await;
    drop(second);
    wait_back_to_idle(&mut mgr, second_id).await;
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 0 && ret.stale_routes == 0
    })
    .await;
    if let Some(retained) = mgr.retained_dynamic.get_mut(&key(MEMBER)) {
        retained.ours_until = None;
        retained.check_at = Some(tokio::time::Instant::now());
    }
    settle(&mut mgr).await;
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    drop(old);
    rib_task.abort();
}

/// RFC 9494 §4.1: a member that lists no family for the ordinary phase takes
/// over its Established session too, and a failed reconnect keeps its routes
/// and its slot in the long-lived phase.
#[tokio::test]
async fn long_lived_only_member_takes_over_and_keeps_its_routes() {
    let mut open = gr_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2), 90, 120);
    for capability in &mut open.capabilities {
        if let Capability::GracefulRestart { families, .. } = capability {
            families.clear();
        }
    }
    open.capabilities
        .push(Capability::LongLivedGracefulRestart(vec![
            rustbgpd_wire::LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
                stale_time: 300,
            },
        ]));
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.current_config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .llgr_stale_time = Some(3600);
    let mut old = accept(&mut mgr).await;
    establish_with(&mut mgr, &mut old, open.clone()).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let (new, session) = start_takeover(&mut mgr, open).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), session);
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 1
    })
    .await;
    drop(new);
    wait_back_to_idle(&mut mgr, session).await;
    settle(&mut mgr).await;

    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(mgr.dynamic_peer_count, 1);
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 1
    })
    .await;
    rib_task.abort();
}

/// Commit a peer-group edit through the real mutation path.
async fn edit_group(
    mgr: &mut PeerManager,
    edit: impl FnOnce(&mut rustbgpd_api::peer_types::PeerGroupDefinition),
) {
    let mut definition = crate::policy_admin::config_peer_group_to_api(
        &mgr.current_config.peer_groups["ix-members"],
    );
    edit(&mut definition);
    mgr.apply_peer_group_change(
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "ix-members".to_string(),
            definition,
            ack: None,
        },
        Vec::new(),
    )
    .await
    .unwrap();
}

/// A role edit on a running reflector takes effect on the next connection,
/// while the source's retained route still belongs to the same RIB peer.
#[tokio::test]
async fn dynamic_rr_role_edit_reaches_the_retained_reconnect_before_eor() {
    for old in [false, true] {
        let cluster = Ipv4Addr::new(10, 0, 0, 254);
        let mut config = make_dynamic_manager_config();
        config.global.cluster_id = Some(cluster.to_string());
        config.dynamic_neighbors[0].remote_asn = config.global.asn;
        config
            .peer_groups
            .get_mut("ix-members")
            .unwrap()
            .route_reflector_client = Some(old);
        let asn = config.global.asn;
        let (tx, rx) = mpsc::channel(64);
        let (_queries, query_rx) = mpsc::channel(4);
        let rib = RibManager::new(rx, query_rx, None, Some(cluster), BgpMetrics::new());
        let task = tokio::spawn(rib.run());
        let mut mgr = PeerManager::new_with_config(
            mpsc::channel(16).1,
            mpsc::channel(1).1,
            asn,
            config.global.router_id.parse().unwrap(),
            Some(cluster),
            None,
            BgpMetrics::new(),
            tx.clone(),
            None,
            None,
            config,
        );
        let mut client = accept(&mut mgr).await;
        let mut open = gr_open(asn, Ipv4Addr::new(10, 0, 0, 2), 90, 120);
        establish_with(&mut mgr, &mut client, open.clone()).await;
        let first = &mgr.peers[&key(MEMBER)];
        let peer = first.transport_config.rib_peer.get().unwrap();
        let id = first.session_id();
        assert_eq!(first.transport_config.route_reflector_client, old);
        announce_burst(&mut client, 1, 1).await;
        until_retention(&tx, peer, |installed, _| installed == 1).await;

        edit_group(&mut mgr, |group| group.route_reflector_client = Some(!old)).await;
        assert_eq!(mgr.peers[&key(MEMBER)].session_id(), id);
        drop_until_idle(&mut mgr, client).await;
        assert_eq!(mgr.retained_dynamic[&key(MEMBER)].last_session, Some(id));
        until_retention(&tx, peer, |_, state| state.stale_routes == 1).await;

        for capability in &mut open.capabilities {
            if let Capability::GracefulRestart { restart_state, .. } = capability {
                *restart_state = true;
            }
        }
        let mut resumed = accept(&mut mgr).await;
        establish_with(&mut mgr, &mut resumed, open).await;
        // Our outbound marker proves registration. Send no inbound marker.
        let marker = tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut resumed, &mut BytesMut::new()),
        )
        .await
        .unwrap();
        assert_eq!(marker, end_of_rib());
        let second = &mgr.peers[&key(MEMBER)];
        assert_ne!(second.session_id(), id);
        assert_eq!(second.transport_config.rib_peer.get(), Some(peer));
        assert_eq!(second.transport_config.route_reflector_client, !old);
        assert_eq!(retention(&tx, peer).await.stale_routes, 1);
        assert_eq!(loc_rib_count(&tx).await, 1);
        task.abort();
    }
}

/// The promoted session starts from the member's running settings. An edit
/// already applied to the live member leaves the takeover available; one that
/// applies on the next session refuses it, at the candidate's OPEN when it
/// lands in between and before any OPEN afterwards. The old session then ends
/// on its own and the next accept takes the new settings.
#[tokio::test]
async fn takeover_is_refused_once_the_group_has_settings_for_the_next_session() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let old_session = mgr.peers[&key(MEMBER)].session_id();

    edit_group(&mut mgr, |group| {
        group.max_prefixes = Some(50);
        group.gr_peer_restart_time_max = Some(1_800);
    })
    .await;
    let mut mid = accept_at(&mut mgr, MEMBER).await;
    let mid_id = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("an edit applied in place does not refuse the takeover")
        .session_id;

    edit_group(&mut mgr, |group| group.hold_time = Some(30)).await;
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut mid, &mut buf))
            .await
            .unwrap(),
        Message::Open(_)
    ));
    send_bgp_message(&mut mid, &Message::Open(restarting_open(MEMBER_ASN))).await;
    wait_candidate_open(&mut mgr, mid_id).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());

    let mut dropped = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_closed_without_a_byte(&mut dropped).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), old_session);
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    rib_task.abort();
}

/// A reload that changes only a set no policy uses keeps the member's
/// installed chains. They differ from newly resolved ones in source, not in
/// behavior, so the takeover stays available.
#[tokio::test]
async fn takeover_survives_a_reload_that_keeps_the_installed_policies() {
    let dir = tempfile::tempdir().unwrap();
    let load = |unused: &str| {
        let policy = format!(
            "prefix-set unused {{ {unused} }}\n\
             policy members {{ term all {{ set med 10; accept }} }}"
        );
        std::fs::write(dir.path().join("members.rpol"), policy).unwrap();
        let path = dir.path().join("config.toml");
        let config = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
log_format = "json"

[policy]
rpol_files = ["members.rpol"]

[peer_groups.ix-members]
import_policy_chain = ["members"]
export_policy_chain = ["members"]

[[dynamic_neighbors]]
prefix = "127.0.0.0/8"
peer_group = "ix-members"
remote_asn = 0
"#;
        std::fs::write(&path, config).unwrap();
        crate::config::Config::load_with_diagnostics(path.to_str().unwrap()).unwrap()
    };
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    mgr.current_config = load("192.0.2.0/24");
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let installed = mgr.peers[&key(MEMBER)].import_policy.clone();

    let candidate = load("198.51.100.0/24");
    let actions = crate::config::plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(mgr.apply_reload_generation(
        candidate.clone(),
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(mgr.current_config, candidate);
    let member = &mgr.peers[&key(MEMBER)];
    assert_eq!(member.import_policy, installed);

    assert!(mgr.dynamic_takeover_admitted(&key(MEMBER)));
    let (_new, session) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), session);
    rib_task.abort();
}

/// A graceful takeover's dormant record remembers the retired supplier's
/// installed import policy. Removing that policy from the next accept's
/// configuration must end the supplier's retained routes: the comparison uses
/// the retired chain, not an absent one that makes the removal look unchanged.
#[tokio::test]
async fn takeover_purges_retained_routes_when_the_supplier_import_policy_is_removed() {
    let config = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix-members]
import_policy_chain = ["filter"]

[policy.definitions.filter]
default_action = "permit"

[[dynamic_neighbors]]
prefix = "127.0.0.9/32"
peer_group = "ix-members"
remote_asn = 0
"#;
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.replace_current_config(load_test_config(config));
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;

    let (new, successor) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    assert!(mgr.retained_dynamic[&key(MEMBER)].check_at.is_none());
    until_retention(&rib_tx, peer, |_, retained| retained.stale_routes == 1).await;
    drop(new);
    wait_back_to_idle(&mut mgr, successor).await;
    assert!(mgr.retained_dynamic[&key(MEMBER)].check_at.is_some());

    let candidate = load_test_config(&config.replace("import_policy_chain = [\"filter\"]\n", ""));
    let actions = crate::config::plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    let outcome = Box::pin(mgr.apply_reload_generation(
        candidate,
        actions,
        crate::config::PreparedDatasetGeneration::default(),
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&rib_tx).await, 0);
    rib_task.abort();
}

/// A member's reconnect while Established spends an accept token like any
/// other dynamic accept (ADR-0120), so it cannot start candidate sessions
/// faster than the limiter admits.
#[tokio::test]
async fn takeover_is_bounded_by_the_accept_rate_limit() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    mgr.inbound_admission = crate::peer_manager::admission::InboundAdmission::from_config(
        &crate::config::InboundAdmissionConfig {
            enabled: true,
            rate_per_minute: 1,
            burst: 2,
            ..crate::config::InboundAdmissionConfig::default()
        },
    );
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;

    // The second accept is inside the burst; without Graceful Restart in its
    // OPEN the candidate is closed and the old session stays.
    offer_takeover(&mut mgr, plain_open(MEMBER_ASN, Ipv4Addr::new(10, 0, 0, 2))).await;

    let mut second = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(read_to_close(&mut second).await.len(), 0);
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    rib_task.abort();
}

/// So does one that replaces a silent reconnect. Without a token the silent
/// one stays, and the session with it.
#[tokio::test]
async fn replacing_a_silent_takeover_is_bounded_by_the_accept_rate_limit() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    mgr.inbound_admission = crate::peer_manager::admission::InboundAdmission::from_config(
        &crate::config::InboundAdmissionConfig {
            enabled: true,
            rate_per_minute: 1,
            burst: 3,
            ..crate::config::InboundAdmissionConfig::default()
        },
    );
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let _silent = accept_at(&mut mgr, MEMBER).await;
    let _newer = accept_at(&mut mgr, MEMBER).await;
    let pending_id = |mgr: &PeerManager| {
        let pending = mgr.peers[&key(MEMBER)].pending_inbound.as_ref();
        pending.expect("candidate pending").session_id
    };
    let newer = pending_id(&mgr);

    let mut over = accept_at(&mut mgr, MEMBER).await;
    assert_closed_without_a_byte(&mut over).await;
    assert_eq!(pending_id(&mgr), newer);
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    rib_task.abort();
}

/// The old session misses the shutdown deadline and is aborted: its task
/// waits for BMP room for its Peer Down. It published what it left retained
/// when it left Established, before that wait, so the record is complete and
/// a failed reconnect still keeps the stale routes.
#[tokio::test]
async fn takeover_records_retention_when_the_old_session_misses_the_shutdown_deadline() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let (bmp_tx, _bmp_rx) = mpsc::channel(64);
    mgr.bmp_tx = Some(bmp_tx.clone());
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
    let _full = bmp_tx.reserve_many(bmp_tx.capacity()).await.unwrap();

    let started = std::time::Instant::now();
    let (second, second_id) = start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    assert!(
        started.elapsed() >= crate::peer_manager::PEER_LIFECYCLE_COMMAND_TIMEOUT,
        "the old session's join ran into the deadline"
    );
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), second_id);
    assert!(mgr.retained_dynamic[&key(MEMBER)].theirs);

    drop(second);
    wait_back_to_idle(&mut mgr, second_id).await;
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert!(mgr.retained_dynamic[&key(MEMBER)].check_at.is_some());
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 1
    })
    .await;
    rib_task.abort();
}

/// The promoted candidate falls to Idle while the manager still joins the old
/// session (its verdict wait can expire there), so its `BackToIdle` is queued
/// when that join ends. It must find the retention recorded. Red proof: draining the notices
/// before the record exists deletes the member and withdraws its routes.
#[tokio::test]
async fn takeover_candidate_idle_while_the_old_session_stops_keeps_the_routes() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let (bmp_tx, _bmp_rx) = mpsc::channel(64);
    mgr.bmp_tx = Some(bmp_tx.clone());
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
    // The old session's BMP Peer Down has no room, which holds its task open
    // for the whole join.
    let _full = bmp_tx.reserve_many(bmp_tx.capacity()).await.unwrap();

    let mut new = accept_at(&mut mgr, MEMBER).await;
    let candidate = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("candidate spawned")
        .session_id;
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut new, &mut buf))
            .await
            .unwrap(),
        Message::Open(_)
    ));
    send_bgp_message(&mut new, &Message::Open(restarting_open(MEMBER_ASN))).await;
    // The old connection closes only once the candidate is claimed.
    let notices = mgr.session_notify_tx.clone();
    let lost = tokio::spawn(async move {
        read_to_close(&mut old).await;
        notices
            .send(SessionNotification::BackToIdle {
                session_id: candidate,
                role: SessionRole::InboundCandidate,
                peer_addr: MEMBER,
            })
            .unwrap();
    });
    wait_candidate_open(&mut mgr, candidate).await;
    lost.await.unwrap();

    assert!(mgr.peers.is_empty(), "the idle candidate was drained");
    assert!(mgr.retained_dynamic[&key(MEMBER)].check_at.is_some());
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    settle(&mut mgr).await;
    let retained = retention(&rib_tx, peer).await;
    assert_eq!(
        (loc_rib_count(&rib_tx).await, retained.stale_routes),
        (1, 1)
    );
    rib_task.abort();
}

/// An Established member with one route in the RIB, its reconnect accepted
/// beside it, and the old session's id, the candidate's id and the RIB peer.
struct PendingReconnect {
    mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    old: TcpStream,
    old_id: u64,
    new: TcpStream,
    candidate: u64,
    peer: PeerId,
}

async fn established_member() -> (
    PeerManager,
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
    TcpStream,
    PeerId,
) {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;
    let peer = mgr.peers[&key(MEMBER)]
        .transport_config
        .rib_peer
        .get()
        .unwrap();
    announce_burst(&mut old, 1, 1).await;
    until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
    (mgr, rib_tx, rib_task, old, peer)
}

async fn pending_reconnect() -> PendingReconnect {
    let (mut mgr, rib_tx, rib_task, old, peer) = established_member().await;
    let old_id = mgr.peers[&key(MEMBER)].session_id();
    let new = accept_at(&mut mgr, MEMBER).await;
    let candidate = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("the reconnect becomes a candidate")
        .session_id;
    PendingReconnect {
        mgr,
        rib_tx,
        rib_task,
        old,
        old_id,
        new,
        candidate,
        peer,
    }
}

/// Read our OPEN but leave the peer's OPEN outstanding.
async fn read_first_open(client: &mut TcpStream) {
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(client, &mut buf))
            .await
            .expect("session sends OPEN"),
        Message::Open(_)
    ));
}

#[tokio::test]
async fn pre_open_close_releases_one_slot_without_refunding_the_accept() {
    let (mut mgr, _rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    mgr.dynamic_neighbor_limit = 1;
    mgr.inbound_admission = crate::peer_manager::admission::InboundAdmission::from_config(
        &crate::config::InboundAdmissionConfig {
            enabled: true,
            rate_per_minute: 1,
            burst: 2,
            ..crate::config::InboundAdmissionConfig::default()
        },
    );
    for _ in 0..2 {
        let mut client = accept(&mut mgr).await;
        read_first_open(&mut client).await;
        assert_eq!(mgr.dynamic_peer_count, 1);
        drop(client);
        let end = next_notice(&mut mgr, |n| {
            matches!(n, SessionNotification::BackToIdle { .. })
        })
        .await;
        // Delay the manager: the session itself must not schedule a dial.
        let state = mgr.peers[&key(MEMBER)]
            .handle()
            .query_state()
            .await
            .unwrap();
        assert_eq!(state.fsm_state, SessionState::Idle);
        assert_eq!(state.reconnect_in_secs, 0);
        mgr.handle_session_notification(end).await;
        assert!(mgr.peers.is_empty() && mgr.retained_dynamic.is_empty());
        assert_eq!(mgr.dynamic_peer_count, 0);
        assert_eq!(
            gauge_value(&metrics, "bgp_dynamic_neighbor_slots_used"),
            Some(0.0)
        );
    }
    let mut over = accept_at(&mut mgr, MEMBER).await;
    assert_eq!(read_to_close(&mut over).await.len(), 0);
    assert_eq!(inbound_drop_metric(&metrics, "rate_limited"), Some(1.0));
    assert_eq!(mgr.dynamic_peer_count, 0);
    rib_task.abort();
}

#[tokio::test]
async fn pre_open_close_of_a_retained_reconnect_keeps_the_original_deadline() {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let peer = retained_member(&mut mgr, &rib_tx, THEIRS).await;
    let before = retention(&rib_tx, peer).await;
    let mut client = accept(&mut mgr).await;
    read_first_open(&mut client).await;
    drop_until_idle(&mut mgr, client).await;
    settle(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 1);
    let after = retention(&rib_tx, peer).await;
    assert_eq!(after.stale_routes, 3);
    assert_eq!(after.next_deadline, before.next_deadline);
    assert_eq!(mgr.next_retained_dynamic_check(), before.next_deadline);

    tokio::time::pause();
    tokio::time::sleep_until(before.next_deadline.unwrap() + Duration::from_secs(1)).await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    settle(&mut mgr).await;
    assert!(mgr.retained_dynamic.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    rib_task.abort();
}

async fn candidate_loss_at_promotion(close_first: bool) {
    let PendingReconnect {
        mut mgr,
        rib_tx,
        rib_task,
        old,
        old_id,
        mut new,
        candidate,
        peer,
    } = pending_reconnect().await;
    read_first_open(&mut new).await;
    drop(old);
    let end = next_notice(&mut mgr, |n| {
        matches!(n, SessionNotification::BackToIdle { session_id, .. } if *session_id == old_id)
    }).await;
    let (_, before) = until_retention(&rib_tx, peer, |_, ret| ret.stale_routes == 1).await;
    if close_first {
        drop(new);
        let pending = mgr.peers[&key(MEMBER)].pending_inbound.as_ref().unwrap();
        let registration = pending.handle.rib_registration_state();
        wait_for_tcp_loss(&pending.handle).await;
        // Hold the notice back: the claim itself must reject a connection
        // lost after the manager's last notification drain.
        let late = mgr.session_notify_rx.try_recv();
        mgr.handle_session_notification(end).await;
        assert!(!registration.promotion_committed());
        mgr.handle_session_notification(late.unwrap()).await;
    } else {
        mgr.handle_session_notification(end).await;
        assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);
        drop_until_idle(&mut mgr, new).await;
    }
    assert!(mgr.peers.is_empty());
    settle(&mut mgr).await;
    let after = retention(&rib_tx, peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, before.next_deadline);
    assert_eq!(mgr.next_retained_dynamic_check(), before.next_deadline);
    assert_eq!(mgr.dynamic_peer_count, 1);
    let deadline = before.next_deadline.unwrap();
    let last = mgr.retained_dynamic[&key(MEMBER)]
        .ours_until
        .unwrap_or(deadline)
        .max(deadline);
    tokio::time::pause();
    tokio::time::sleep_until(last + Duration::from_secs(1)).await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 0);
    settle(&mut mgr).await;
    assert_eq!(mgr.dynamic_peer_count, 0);
    rib_task.abort();
}

#[tokio::test]
async fn pre_open_close_before_promotion_refuses_the_claim() {
    Box::pin(candidate_loss_at_promotion(true)).await;
}

#[tokio::test]
async fn pre_open_close_after_promotion_returns_to_retention() {
    Box::pin(candidate_loss_at_promotion(false)).await;
}

#[tokio::test]
async fn pre_open_hold_expiry_releases_the_dynamic_slot_without_a_dial() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let mut client = accept(&mut mgr).await;
    read_first_open(&mut client).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(241)).await;
    let end = next_notice(&mut mgr, |n| {
        matches!(n, SessionNotification::BackToIdle { .. })
    })
    .await;
    let state = mgr.peers[&key(MEMBER)]
        .handle()
        .query_state()
        .await
        .unwrap();
    assert_eq!(state.reconnect_in_secs, 0);
    mgr.handle_session_notification(end).await;
    assert_eq!(mgr.dynamic_peer_count, 0);
    rib_task.abort();
}

#[tokio::test]
async fn pre_open_close_reopens_the_candidate_slot_but_static_primary_retries() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    // Start the configured peer on a real accepted socket, without dialing.
    mgr.add_peer_with_admin_state(make_config(MEMBER, MEMBER_ASN), false)
        .await
        .unwrap();
    mgr.peers.get_mut(&key(MEMBER)).unwrap().enabled = true;
    let mut primary = accept_at(&mut mgr, MEMBER).await;
    read_first_open(&mut primary).await;
    let id = mgr.peers[&key(MEMBER)].session_id();
    let mut candidate = accept_at(&mut mgr, MEMBER).await;
    read_first_open(&mut candidate).await;
    let pending = mgr.peers[&key(MEMBER)].pending_inbound.as_ref().unwrap();
    let first = pending.session_id;
    drop(candidate);
    wait_for_tcp_loss(&pending.handle).await;
    while let Ok(notice) = mgr.session_notify_rx.try_recv() {
        mgr.handle_session_notification(notice).await;
    }
    let mut retry = accept_at(&mut mgr, MEMBER).await;
    let owner = &mgr.peers[&key(MEMBER)];
    let next = owner.pending_inbound.as_ref().unwrap().session_id;
    assert_ne!(next, first);
    assert_eq!(owner.session_id(), id);
    read_first_open(&mut retry).await;
    drop(retry);
    wait_back_to_idle(&mut mgr, next).await;
    drop(primary);
    assert_eq!(
        wait_for_tcp_loss(mgr.peers[&key(MEMBER)].handle()).await,
        SessionState::Active
    );
    assert_eq!(mgr.dynamic_peer_count, 0);
    rib_task.abort();
}

async fn wait_for_tcp_loss(handle: &PeerHandle) -> SessionState {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let state = handle.query_state().await.unwrap().fsm_state;
            if state != SessionState::OpenSent {
                return state;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the session processes the close")
}

/// Take notices off the channel, unhandled, up to the one `wanted` names.
async fn next_notice(
    mgr: &mut PeerManager,
    wanted: impl Fn(&SessionNotification) -> bool,
) -> SessionNotification {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notice = mgr.session_notify_rx.recv().await.unwrap();
            if wanted(&notice) {
                return notice;
            }
        }
    })
    .await
    .expect("the session reports")
}

/// Answer `session`'s OPEN and handle the notice that reports it.
async fn answer_open(mgr: &mut PeerManager, stream: &mut TcpStream, session: u64) {
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(stream, &mut buf))
            .await
            .expect("the session sends its OPEN"),
        Message::Open(_)
    ));
    send_bgp_message(stream, &Message::Open(restarting_open(MEMBER_ASN))).await;
    wait_candidate_open(mgr, session).await;
}

/// The old connection fails after the reconnect is accepted and before its
/// OPEN. The candidate becomes the session, as for a static neighbor, with
/// the old session's retention recorded: it completes the restart.
/// Red proof: retiring the member with its candidate closes the reconnect.
#[tokio::test]
async fn old_session_ending_before_the_reconnects_open_promotes_it() {
    let PendingReconnect {
        mut mgr,
        rib_tx,
        rib_task,
        old,
        old_id,
        mut new,
        candidate,
        peer,
    } = pending_reconnect().await;

    drop(old);
    wait_back_to_idle(&mut mgr, old_id).await;
    let managed = mgr
        .peers
        .get(&key(MEMBER))
        .expect("the member stays in the inventory");
    assert_eq!(managed.session_id(), candidate, "the reconnect is kept");
    assert!(managed.pending_inbound.is_none());
    assert!(mgr.retained_dynamic[&key(MEMBER)].theirs);
    assert_eq!(mgr.retained_dynamic[&key(MEMBER)].check_at, None);
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 1
    })
    .await;

    establish_restarting(&mut mgr, &mut new).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
    announce_burst(&mut new, 1, 1).await;
    send_bgp_message(&mut new, &end_of_rib()).await;
    until_retention(&rib_tx, peer, |installed, ret| {
        installed == 1 && ret.stale_routes == 0
    })
    .await;
    // The route alone ends the stale state. The End-of-RIB counts as an
    // UPDATE once the session reads it.
    tokio::time::timeout(Duration::from_secs(5), async {
        while mgr.neighbor_counters[&key(MEMBER)].updates_received() < 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the session reads the End-of-RIB");
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 3);
    rib_task.abort();
}

/// The promoted reconnect then fails before it establishes: the retained
/// record and the restart timer are the old session's, and the slot and
/// counters stay counted once.
#[tokio::test]
async fn reconnect_promoted_by_the_old_sessions_end_that_fails_keeps_the_retention() {
    let PendingReconnect {
        mut mgr,
        rib_tx,
        rib_task,
        old,
        old_id,
        mut new,
        candidate,
        peer,
    } = pending_reconnect().await;

    drop(old);
    wait_back_to_idle(&mut mgr, old_id).await;
    let (_, before) = until_retention(&rib_tx, peer, |_, ret| ret.stale_routes == 1).await;
    let retained_at = mgr.retained_dynamic[&key(MEMBER)].retained_at;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);

    answer_open(&mut mgr, &mut new, candidate).await;
    drop(new);
    wait_back_to_idle(&mut mgr, candidate).await;
    assert!(mgr.peers.is_empty());
    let retained = &mgr.retained_dynamic[&key(MEMBER)];
    assert_eq!(retained.retained_at, retained_at);
    assert!(retained.theirs && retained.check_at.is_some());
    settle(&mut mgr).await;
    let after = retention(&rib_tx, peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, before.next_deadline);
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].updates_received(), 1);
    rib_task.abort();
}

/// The reconnect's OPEN is handled while the old session is already Idle but
/// its end notice is not handled yet. The promotion carries the retention
/// all the same, and the late notice is stale.
#[tokio::test]
async fn reconnects_open_handled_before_the_old_sessions_end_keeps_the_retention() {
    let PendingReconnect {
        mut mgr,
        rib_tx,
        rib_task,
        old,
        old_id,
        mut new,
        candidate,
        peer,
    } = pending_reconnect().await;

    drop(old);
    let end = next_notice(
        &mut mgr,
        |notice| matches!(notice, SessionNotification::BackToIdle { session_id, .. } if *session_id == old_id),
    )
    .await;
    answer_open(&mut mgr, &mut new, candidate).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);
    mgr.handle_session_notification(end).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);

    drop(new);
    wait_back_to_idle(&mut mgr, candidate).await;
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    settle(&mut mgr).await;
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
    assert_eq!(loc_rib_count(&rib_tx).await, 1);
    assert_eq!(mgr.dynamic_peer_count, 1);
    assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
    rib_task.abort();
}

/// The old session's end is already queued when the reconnect arrives. The
/// accept path handles it first; one queued during that path's state query
/// is handled there. Either way the member is retained and the connection is
/// a new accept that resumes it.
#[tokio::test]
async fn reconnect_behind_the_old_sessions_queued_end_resumes_the_member() {
    for during_the_query in [false, true] {
        let (mut mgr, rib_tx, rib_task, old, peer) = established_member().await;
        let old_id = mgr.peers[&key(MEMBER)].session_id();
        drop(old);
        let end = next_notice(
            &mut mgr,
            |notice| matches!(notice, SessionNotification::BackToIdle { session_id, .. } if *session_id == old_id),
        )
        .await;
        mgr.session_notify_tx.send(end).unwrap();

        let mut new = if during_the_query {
            accept_at(&mut mgr, MEMBER).await
        } else {
            let (server, client) = localhost_inbound_stream().await;
            mgr.accept_inbound(server, sock(MEMBER), None, None, None)
                .await;
            client
        };
        assert!(
            mgr.peers.contains_key(&key(MEMBER)),
            "the reconnect is kept (during the query: {during_the_query})"
        );
        assert_ne!(mgr.peers[&key(MEMBER)].session_id(), old_id);
        assert_eq!(mgr.retained_dynamic[&key(MEMBER)].check_at, None);
        establish_restarting(&mut mgr, &mut new).await;
        assert_eq!(mgr.rib_peer_of(&key(MEMBER)), peer);
        assert_eq!(mgr.dynamic_peer_count, 1);
        assert_eq!(mgr.neighbor_counters[&key(MEMBER)].flaps(), 1);
        assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
        rib_task.abort();
    }
}

/// Admission is checked again when the old session's end would promote the
/// reconnect. Refused, the reconnect is closed and the member is handled as
/// without one: kept by its retention while a range admits it, else deleted.
#[tokio::test]
async fn old_sessions_end_does_not_promote_a_reconnect_the_range_refuses() {
    for range_removed in [false, true] {
        let PendingReconnect {
            mut mgr,
            rib_tx,
            rib_task,
            old,
            old_id,
            mut new,
            peer,
            ..
        } = pending_reconnect().await;
        if range_removed {
            mgr.delete_dynamic_range("127.0.0.0/8").unwrap();
        } else {
            edit_group(&mut mgr, |group| group.hold_time = Some(30)).await;
        }

        drop(old);
        wait_back_to_idle(&mut mgr, old_id).await;
        assert!(mgr.peers.is_empty());
        let sent = read_to_close(&mut new).await;
        assert!(
            !sent.iter().any(|m| matches!(m, Message::Keepalive)),
            "{sent:?}"
        );
        settle(&mut mgr).await;
        let kept = usize::from(!range_removed);
        assert_eq!(mgr.retained_dynamic.len(), kept);
        assert_eq!(mgr.dynamic_peer_count, kept);
        until_retention(&rib_tx, peer, |installed, ret| {
            installed == kept && ret.stale_routes == kept
        })
        .await;
        rib_task.abort();
    }
}

/// The old session ends without anything to retain (a Hard Reset, RFC 8538)
/// while the reconnect waits. The reconnect continues in the member's slot
/// with no retained record; if it fails too, nothing of the member is left.
#[tokio::test]
async fn reconnect_continues_when_the_old_session_ends_without_retention() {
    for establishes in [true, false] {
        let PendingReconnect {
            mut mgr,
            rib_tx,
            rib_task,
            mut old,
            old_id,
            mut new,
            candidate,
            peer,
        } = pending_reconnect().await;

        let hard_reset = rustbgpd_wire::NotificationMessage::new(
            rustbgpd_wire::NotificationCode::Cease,
            rustbgpd_wire::notification::cease_subcode::HARD_RESET,
            bytes::Bytes::new(),
        );
        send_bgp_message(&mut old, &Message::Notification(hard_reset)).await;
        wait_back_to_idle(&mut mgr, old_id).await;
        assert_eq!(mgr.peers[&key(MEMBER)].session_id(), candidate);
        assert!(mgr.retained_dynamic.is_empty());
        assert_eq!(mgr.dynamic_peer_count, 1);
        until_retention(&rib_tx, peer, |installed, ret| {
            installed == 0 && ret.stale_routes == 0
        })
        .await;

        if establishes {
            establish_restarting(&mut mgr, &mut new).await;
            announce_burst(&mut new, 1, 1).await;
            until_retention(&rib_tx, peer, |installed, _| installed == 1).await;
            assert_eq!(mgr.dynamic_peer_count, 1);
        } else {
            answer_open(&mut mgr, &mut new, candidate).await;
            drop(new);
            wait_back_to_idle(&mut mgr, candidate).await;
            assert!(mgr.peers.is_empty() && mgr.retained_dynamic.is_empty());
            assert_eq!(mgr.dynamic_peer_count, 0);
        }
        rib_task.abort();
    }
}

/// A BFD hold keeps BGP down: the old session's end retires the member with
/// its candidate, and the retained routes stay.
#[tokio::test]
async fn old_sessions_end_under_a_bfd_hold_closes_the_reconnect() {
    let PendingReconnect {
        mgr,
        rib_tx,
        rib_task,
        old,
        old_id,
        mut new,
        peer,
        ..
    } = pending_reconnect().await;
    let (desired_tx, _desired) =
        tokio::sync::watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_states, states_rx) = crate::bfd_runtime::state_change_channel();
    let mut mgr = mgr.with_bfd_coupling(desired_tx, states_rx, HashMap::new());
    mgr.mark_bfd_withheld(MEMBER);
    assert!(mgr.bfd_withholding(&MEMBER), "the fixture holds BGP");

    drop(old);
    wait_back_to_idle(&mut mgr, old_id).await;
    assert!(mgr.peers.is_empty());
    read_to_close(&mut new).await;
    settle(&mut mgr).await;
    assert_eq!(mgr.retained_dynamic.len(), 1);
    assert_eq!(retention(&rib_tx, peer).await.stale_routes, 1);
    rib_task.abort();
}

/// The accept checks the range, the rate, and last the settings comparison,
/// which compiles the group's policies. After an edit that comparison refuses,
/// an accept within the rate closes before our OPEN, and one over it is counted
/// as rate-limited, not compared. A connection outside the range spends no
/// token; one that replaces a silent candidate does.
#[tokio::test]
async fn accept_compares_the_settings_only_within_the_rate() {
    let (mut mgr, _rib_tx, metrics, rib_task) = manager_sharing_metrics_with_rib();
    mgr.inbound_admission = crate::peer_manager::admission::InboundAdmission::from_config(
        &crate::config::InboundAdmissionConfig {
            enabled: true,
            rate_per_minute: 1,
            burst: 4,
            ..crate::config::InboundAdmissionConfig::default()
        },
    );
    let limited = || crate::peer_manager::tests::inbound_drop_metric(&metrics, "rate_limited");
    let mut old = accept(&mut mgr).await;
    establish_restarting(&mut mgr, &mut old).await;

    // No token: outside the range.
    let ranges = std::mem::take(&mut mgr.dynamic_ranges);
    let mut unmatched = accept_at(&mut mgr, MEMBER).await;
    assert_closed_without_a_byte(&mut unmatched).await;
    mgr.dynamic_ranges = ranges;
    let _silent = accept_at(&mut mgr, MEMBER).await;
    let mut pending = accept_at(&mut mgr, MEMBER).await;
    let candidate = mgr.peers[&key(MEMBER)]
        .pending_inbound
        .as_ref()
        .expect("the third token admits the candidate that replaces the silent one")
        .session_id;

    // An edit between the accept and the OPEN refuses the reconnect there.
    edit_group(&mut mgr, |group| group.hold_time = Some(30)).await;
    answer_open(&mut mgr, &mut pending, candidate).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_eq!(limited(), Some(0.0));

    let mut within = accept_at(&mut mgr, MEMBER).await;
    assert!(mgr.peers[&key(MEMBER)].pending_inbound.is_none());
    assert_closed_without_a_byte(&mut within).await;
    assert_eq!(limited(), Some(0.0), "the fourth token was left for it");

    let mut over = accept_at(&mut mgr, MEMBER).await;
    assert_closed_without_a_byte(&mut over).await;
    assert_eq!(limited(), Some(1.0));
    assert!(mgr.peers[&key(MEMBER)].handle().is_established());
    rib_task.abort();
}

/// The connection ends with nothing from us: no OPEN and no NOTIFICATION.
async fn assert_closed_without_a_byte(stream: &mut TcpStream) {
    let mut sent = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut sent))
        .await
        .expect("the connection closes")
        .expect("it closes cleanly");
    assert!(sent.is_empty(), "{sent:?}");
}
