//! RFC 9069 Loc-RIB BMP tap tests: recompute-commit emissions,
//! VPN best-change emission, the collector-connect table dump, and
//! install-time timestamps.

use crate::test_support::peer_v4;
use std::time::{Instant, SystemTime};

use rustbgpd_bmp::{BmpDumpCursor, BmpEvent, BmpPathStatus, tlv as bmp_tlv};
use rustbgpd_wire::{COMMUNITY_LLGR_STALE, UpdateMessage};

use super::*;

const ALL_BMP_FAMILIES: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv6, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
];

/// Decode a synthesized Loc-RIB PDU with the fabricated-OPEN session
/// parameters (4-octet ASN, no Add-Path).
pub(super) fn decode_pdu(pdu: &bytes::Bytes) -> rustbgpd_wire::ParsedUpdate {
    let mut buf = pdu.clone();
    let header =
        rustbgpd_wire::BgpHeader::decode(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)
            .unwrap();
    let body_len = usize::from(header.length) - 19;
    UpdateMessage::decode(&mut buf, body_len)
        .unwrap()
        .parse(true, false, &[])
        .unwrap()
}

/// Fold what is queued on `rx` into what BMP was told last about each prefix.
/// `reasons` keeps why a path won. BMP is not told again when only that changes,
/// so it depends on the order of the changes.
pub(super) fn read_monitored(
    rx: &mut mpsc::Receiver<BmpEvent>,
    told: &mut BTreeMap<Prefix, String>,
    reasons: bool,
) {
    while let Ok(event) = rx.try_recv() {
        let BmpEvent::LocRibRouteMonitoring {
            update_pdu,
            mut path_status,
            ..
        } = event
        else {
            panic!("{event:?}");
        };
        if let Some(status) = path_status.as_mut().filter(|_| !reasons) {
            status.reason = None;
        }
        let update = decode_pdu(&update_pdu);
        let mut announced: Vec<_> = (update.announced.iter())
            .map(|row| Prefix::V4(row.prefix))
            .collect();
        let mut withdrawn: Vec<_> = (update.withdrawn.iter())
            .map(|row| Prefix::V4(row.prefix))
            .collect();
        for attribute in &update.attributes {
            match attribute {
                PathAttribute::MpReachNlri(reach) => {
                    announced.extend(reach.announced.iter().map(|row| row.prefix));
                }
                PathAttribute::MpUnreachNlri(gone) => {
                    withdrawn.extend(gone.withdrawn.iter().map(|row| row.prefix));
                }
                _ => {}
            }
        }
        for prefix in withdrawn {
            told.remove(&prefix);
        }
        for prefix in announced {
            let state = format!("{:?} {path_status:?}", update.attributes);
            told.insert(prefix, state);
        }
    }
}

async fn recv_loc_rib_rm(
    bmp_rx: &mut mpsc::Receiver<BmpEvent>,
) -> (bytes::Bytes, std::time::SystemTime, Option<BmpPathStatus>) {
    let event = tokio::time::timeout(Duration::from_secs(2), bmp_rx.recv())
        .await
        .expect("expected a Loc-RIB BMP event")
        .expect("BMP channel open");
    match event {
        BmpEvent::LocRibRouteMonitoring {
            update_pdu,
            timestamp,
            path_status,
        } => (update_pdu, timestamp, path_status),
        other => panic!("expected LocRibRouteMonitoring, got {other:?}"),
    }
}

fn assert_no_event(bmp_rx: &mut mpsc::Receiver<BmpEvent>) {
    match bmp_rx.try_recv() {
        Err(mpsc::error::TryRecvError::Empty) => {}
        other => panic!("expected no BMP event, got {other:?}"),
    }
}

/// Drive the resumable Loc-RIB dump the way the BMP forwarder does —
/// request one bounded chunk, then the next from the returned cursor —
/// asserting the per-request allocation bound on every chunk. Returns
/// the messages in arrival order plus the number of chunk requests.
async fn drive_loc_rib_dump_from(
    tx: &mpsc::Sender<RibUpdate>,
    mut cursor: Option<BmpDumpCursor>,
    started_at: Instant,
) -> (
    Vec<(bytes::Bytes, SystemTime, Option<BmpPathStatus>)>,
    usize,
) {
    let mut messages = Vec::new();
    let mut requests = 0usize;
    loop {
        let (reply, chunk_rx) = oneshot::channel();
        tx.send(RibUpdate::QueryBmpLocRibDump {
            cursor,
            started_at,
            reply,
        })
        .await
        .unwrap();
        let chunk = tokio::time::timeout(Duration::from_secs(2), chunk_rx)
            .await
            .expect("dump chunk within timeout")
            .expect("RIB manager replies to every chunk request");
        requests += 1;
        // Per-request allocation bound: chunk size, plus the per-family
        // End-of-RIB markers on the final chunk only.
        let bound = if chunk.next.is_some() {
            BMP_DUMP_CHUNK_SIZE
        } else {
            BMP_DUMP_CHUNK_SIZE + crate::bmp_sync::LOC_RIB_FAMILIES.len()
        };
        assert!(
            chunk.messages.len() <= bound,
            "chunk of {} messages exceeds the per-request bound {bound}",
            chunk.messages.len()
        );
        messages.extend(chunk.messages);
        match chunk.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    (messages, requests)
}

/// A prefix whose row the dump has still to send.
fn not_yet_dumped(cursor: &BmpDumpCursor) -> Ipv4Prefix {
    match cursor {
        BmpDumpCursor::Unicast { keys, .. } => match keys[0] {
            Prefix::V4(prefix) => prefix,
            Prefix::V6(_) => unreachable!("an IPv4 table"),
        },
        BmpDumpCursor::Vpn(_) => panic!("the unicast walk has not ended"),
    }
}

/// Announced unicast prefixes across a slice of dump messages, in dump
/// order (End-of-RIB and VPN PDUs contribute none).
fn dumped_unicast_prefixes(
    messages: &[(bytes::Bytes, SystemTime, Option<BmpPathStatus>)],
) -> Vec<Ipv4Prefix> {
    let mut prefixes = Vec::new();
    for (pdu, _, _) in messages {
        prefixes.extend(decode_pdu(pdu).announced.iter().map(|e| e.prefix));
    }
    prefixes
}

/// New best → RM announce; better path from another peer → RM announce
/// of the new best; a change that leaves the best untouched → no
/// emission; best withdrawn entirely → RM withdraw.
#[tokio::test]
async fn recompute_best_changes_emit_loc_rib_route_monitoring() {
    let (tx, rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_bmp_tx(bmp_tx);
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16);
    let peer_a = Ipv4Addr::new(10, 0, 0, 1);
    let peer_b = Ipv4Addr::new(10, 0, 0, 2);

    // 1. New best → announce.
    tx.send(registering_peer_up(peer_v4(peer_a), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer_a),
        session_id: 0,
        announced: vec![make_route_with_lp(prefix, peer_a, 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let (pdu, _, status) = recv_loc_rib_rm(&mut bmp_rx).await;
    let parsed = decode_pdu(&pdu);
    assert_eq!(parsed.announced.len(), 1);
    assert_eq!(parsed.announced[0].prefix, prefix);
    // Path Marking: sole candidate is Best with no reason (nothing was
    // compared against it).
    let status = status.expect("announce carries a path status");
    assert_eq!(status.status, bmp_tlv::PATH_STATUS_BEST);
    assert_eq!(status.reason, None);

    // 2. Higher LOCAL_PREF from another peer → best changes → announce
    // of the new best (next-hop = peer B).
    tx.send(registering_peer_up(peer_v4(peer_b), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer_b),
        session_id: 0,
        announced: vec![make_route_with_lp(prefix, peer_b, 200)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let (pdu, _, status) = recv_loc_rib_rm(&mut bmp_rx).await;
    let parsed = decode_pdu(&pdu);
    assert_eq!(parsed.announced[0].prefix, prefix);
    assert!(
        parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::NextHop(nh) if *nh == peer_b)),
        "announce must carry the NEW best's next-hop"
    );
    // Two candidates decided on LOCAL_PREF: Best bit + the draft's
    // "local preference" Reason Code re-derived vs the runner-up.
    let status = status.expect("announce carries a path status");
    assert_eq!(status.status, bmp_tlv::PATH_STATUS_BEST);
    assert_eq!(status.reason, Some(bmp_tlv::REASON_LOCAL_PREF));

    // 3. Losing path withdrawn — the best (peer B) is unchanged → no
    // Loc-RIB emission.
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer_a),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    // Synchronize on the RIB task having processed the withdraw.
    let _ = query_vpn_routes(&tx).await;
    assert_no_event(&mut bmp_rx);

    // 4. Best withdrawn entirely → RM withdraw.
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer_b),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let (pdu, _, status) = recv_loc_rib_rm(&mut bmp_rx).await;
    let parsed = decode_pdu(&pdu);
    assert_eq!(parsed.announced.len(), 0);
    assert_eq!(parsed.withdrawn.len(), 1);
    assert_eq!(parsed.withdrawn[0].prefix, prefix);
    assert_eq!(status, None, "withdrawals carry no path status");

    drop(tx);
    handle.await.unwrap();
}

/// path-marking-05 §3.1 Stale: a best route flagged by the GR/LLGR
/// stale machinery carries Best | Stale in its Path Marking payload.
#[tokio::test]
async fn stale_best_route_sets_stale_path_status_bit() {
    let (tx, rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_bmp_tx(bmp_tx);
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 7, 0, 0), 16);
    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let mut route = make_route_with_lp(prefix, peer, 100);
    route.is_stale = true; // what the RFC 4724 helper marks at restart
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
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
    let (_, _, status) = recv_loc_rib_rm(&mut bmp_rx).await;
    let status = status.expect("stale announce still carries a path status");
    assert_eq!(
        status.status,
        bmp_tlv::PATH_STATUS_BEST | bmp_tlv::PATH_STATUS_STALE
    );

    drop(tx);
    handle.await.unwrap();
}

/// A received `LLGR_STALE` community has the same least-preferred rank as
/// locally marked LLGR routes, even when neither local stale flag is set.
/// Live emissions and the collector-connect dump must retain that status.
#[tokio::test]
async fn received_llgr_stale_best_has_consistent_loc_rib_status() {
    let (tx, rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_bmp_tx(bmp_tx);
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 8, 0, 0), 16);
    let mut unicast = make_route_with_lp(prefix, peer, 100);
    let mut vpn = make_vpn_rib_route(peer, 43, 1043, 100);
    for attrs in [&mut unicast.attributes, &mut vpn.attributes] {
        AttrSet::edit(attrs, |attrs| {
            attrs.push(PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE]));
        });
    }
    assert!(!unicast.is_stale && !unicast.status.is_llgr_stale());
    assert!(!vpn.is_stale && !vpn.status.is_llgr_stale());

    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![unicast],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![vpn],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let expected = bmp_tlv::PATH_STATUS_BEST | bmp_tlv::PATH_STATUS_STALE;
    for is_vpn in [false, true] {
        let (pdu, _, status) = recv_loc_rib_rm(&mut bmp_rx).await;
        let parsed = decode_pdu(&pdu);
        assert_eq!(
            parsed
                .attributes
                .iter()
                .any(|attr| matches!(attr, PathAttribute::MpReachNlri(_))),
            is_vpn,
            "live status must cover unicast and VPN"
        );
        assert!(
            parsed.attributes.iter().any(|attr| matches!(
                attr,
                PathAttribute::Communities(values) if values.contains(&COMMUNITY_LLGR_STALE)
            )),
            "received community must survive Loc-RIB synthesis"
        );
        let status = status.expect("live best carries internal status");
        assert_eq!(status.status, expected);
        assert_eq!(status.reason, None);
    }

    let (messages, _) = drive_loc_rib_dump_from(&tx, None, Instant::now()).await;
    assert_eq!(messages.len(), 2 + crate::bmp_sync::LOC_RIB_FAMILIES.len());
    for (is_vpn, (pdu, _, status)) in [false, true].into_iter().zip(&messages[..2]) {
        let parsed = decode_pdu(pdu);
        assert_eq!(
            parsed
                .attributes
                .iter()
                .any(|attr| matches!(attr, PathAttribute::MpReachNlri(_))),
            is_vpn,
            "dump status must cover unicast and VPN"
        );
        assert!(
            parsed.attributes.iter().any(|attr| matches!(
                attr,
                PathAttribute::Communities(values) if values.contains(&COMMUNITY_LLGR_STALE)
            )),
            "received community must survive dump synthesis"
        );
        let status = status.expect("dumped best carries internal status");
        assert_eq!(status.status, expected);
        assert_eq!(status.reason, None);
    }
    assert!(messages[2..].iter().all(|(_, _, status)| status.is_none()));

    drop(tx);
    handle.await.unwrap();
}

/// A VPN best change emits an MP announce; losing the last candidate
/// emits an MP withdraw carrying the RD+prefix identity.
#[tokio::test]
async fn vpn_best_change_emits_loc_rib_route_monitoring() {
    let (tx, rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_bmp_tx(bmp_tx);
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 5);
    let route = make_vpn_rib_route(peer, 42, 1042, 100);
    let nlri = route.nlri.clone();
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let (pdu, _, status) = recv_loc_rib_rm(&mut bmp_rx).await;
    let parsed = decode_pdu(&pdu);
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("VPN announce rides in MP_REACH");
    assert_eq!(mp.vpn_announced.len(), 1);
    assert_eq!(mp.vpn_announced[0].nlri, nlri);
    // VPN announces mark Best (bits only — the VPN ladder has no
    // with-reason variant).
    let status = status.expect("VPN announce carries a path status");
    assert_eq!(status.status, bmp_tlv::PATH_STATUS_BEST);
    assert_eq!(status.reason, None);

    tx.send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![crate::route::VpnRibRouteKey {
            nlri_key: nlri.key(),
            path_id: 0,
        }],
    })
    .await
    .unwrap();
    let (pdu, _, status) = recv_loc_rib_rm(&mut bmp_rx).await;
    let parsed = decode_pdu(&pdu);
    let mp = parsed
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::MpUnreachNlri(mp) => Some(mp),
            _ => None,
        })
        .expect("VPN withdraw rides in MP_UNREACH");
    assert_eq!(mp.vpn_withdrawn.len(), 1);
    assert_eq!(mp.vpn_withdrawn[0].nlri.key(), nlri.key());
    assert_eq!(status, None, "VPN withdrawals carry no path status");

    drop(tx);
    handle.await.unwrap();
}

fn monitored_bests() -> (RibManager, mpsc::Receiver<BmpEvent>, Route, VpnRibRoute) {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, bmp_rx) = mpsc::channel(8);
    let mut manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_bmp_tx(bmp_tx);
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    manager.handle_update(registering_peer_up(peer_v4(peer), 0));
    manager
        .ribs
        .insert(peer_v4(peer), AdjRibIn::new(peer_v4(peer)));
    (
        manager,
        bmp_rx,
        make_route_with_lp(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24), peer, 100),
        make_vpn_rib_route(peer, 42, 1042, 100),
    )
}

fn dump_bests(manager: &RibManager) -> Vec<(bytes::Bytes, SystemTime, Option<BmpPathStatus>)> {
    let started_at = Instant::now();
    let mut messages = Vec::new();
    let mut cursor = None;
    loop {
        let (reply, mut rx) = oneshot::channel();
        manager.handle_query_bmp_loc_rib_dump(cursor, started_at, reply);
        let chunk = rx.try_recv().unwrap();
        messages.extend(chunk.messages);
        cursor = chunk.next;
        if cursor.is_none() {
            return messages;
        }
    }
}

#[tokio::test]
async fn lost_loc_rib_withdrawal_fences_only_collectors_using_that_view() {
    use rustbgpd_bmp::{
        BmpControlEvent, BmpLocRibConfig, BmpManager, BmpMonitorFilter, BmpVersion,
    };
    use std::time::Duration;

    let (manager, events, route, _) = monitored_bests();
    let (control, commands) = mpsc::channel(2);
    let (dump, _requests) = mpsc::channel(1);
    let addr = "127.0.0.1:11019".parse().unwrap();
    let loc = BmpMonitorFilter {
        rib_in_post: false,
        loc_rib: true,
        ..Default::default()
    };
    let bmp = BmpManager::new(
        events,
        commands,
        vec![
            (addr, loc, BmpVersion::V3),
            (addr, BmpMonitorFilter::default(), BmpVersion::V3),
        ],
        manager.metrics.clone(),
    )
    .with_loc_rib(
        BmpLocRibConfig {
            local_asn: 65001,
            router_id: Ipv4Addr::LOCALHOST,
            open_pdu: bytes::Bytes::from_static(&[0xab; 29]),
        },
        dump,
    );
    let manager = manager.with_bmp_loc_rib_loss(bmp.loc_rib_loss_signal());
    let tx = manager.bmp_tx.as_ref().unwrap();
    let task = tokio::spawn(bmp.run());
    let connect = async |collector_id| {
        let (sender, rx) = mpsc::channel(1);
        let (bootstrap, reply) = oneshot::channel();
        control
            .send(BmpControlEvent::CollectorConnected {
                collector_id,
                collector_addr: addr,
                sender,
                bootstrap,
            })
            .await
            .unwrap();
        assert_eq!(
            reply.await.unwrap().messages.len(),
            usize::from(collector_id == 0)
        );
        rx
    };
    let mut monitored = connect(0).await;
    let mut other = connect(1).await;

    // Lose the change during bootstrap, without a subsequent route to trigger repair.
    let _full = tx.reserve_many(tx.max_capacity()).await.unwrap();
    let warnings = Arc::default();
    let guard = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: Arc::clone(&warnings),
    }
    .scoped();
    tracing::callsite::rebuild_interest_cache();
    for _ in 0..5 {
        manager.emit_bmp_loc_rib(
            crate::bmp_sync::synthesize_unicast_withdraw(route.prefix),
            None,
            SystemTime::now(),
        );
    }
    drop(guard);
    assert_eq!(warnings.lock().unwrap().len(), 1, "one line for five drops");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), monitored.recv())
            .await
            .expect("lost withdrawal left the Loc-RIB collector connected")
            .is_none()
    );
    assert!(matches!(
        other.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    task.abort();
}

#[test]
fn unencodable_bests_withdraw_live_and_in_dump_before_eors() {
    let (mut manager, mut events, mut route, mut vpn) = monitored_bests();
    let prefix = route.prefix;
    let key = vpn.nlri.key();
    manager.process_announce_chunk(route.peer, vec![route.clone()], None);
    manager.handle_vpn_routes_received(vpn.peer, vec![vpn.clone()], vec![]);
    for _ in 0..2 {
        assert!(matches!(
            events.try_recv(),
            Ok(BmpEvent::LocRibRouteMonitoring {
                path_status: Some(_),
                ..
            })
        ));
    }

    // AS4 /24: 65,531 bytes on input, 65,538 with policy-added LOCAL_PREF.
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.retain(|a| !matches!(a, PathAttribute::LocalPref(_)));
        attrs.push(PathAttribute::Communities((1..=16_370).collect()));
    });
    assert_eq!(
        crate::bmp_sync::synthesize_unicast_announce(&route)
            .unwrap()
            .len(),
        65_531
    );
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
    });
    vpn.attributes.clone_from(&route.attributes);
    let warnings = Arc::default();
    let _guard = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: Arc::clone(&warnings),
    }
    .scoped();
    manager.process_announce_chunk(route.peer, vec![route], None);
    manager.handle_vpn_routes_received(vpn.peer, vec![vpn], vec![]);
    let best = manager.loc_rib.get(&prefix).unwrap();
    let vpn_best = manager.loc_rib.get_vpn(&key).unwrap();
    assert_eq!(best.local_pref(), 200);
    assert_eq!(vpn_best.local_pref_attr(), Some(200));
    let expected = [
        crate::bmp_sync::synthesize_unicast_withdraw(prefix).unwrap(),
        crate::bmp_sync::synthesize_vpn_withdraw(&vpn_best.nlri).unwrap(),
    ];
    let dump = dump_bests(&manager);
    for (index, withdrawal) in expected.iter().enumerate() {
        let BmpEvent::LocRibRouteMonitoring {
            update_pdu,
            path_status,
            ..
        } = events
            .try_recv()
            .expect("failed replacement must withdraw the previous best")
        else {
            unreachable!()
        };
        assert_eq!(&update_pdu, withdrawal);
        assert_eq!(path_status, None);
        assert_eq!(&dump[index].0, withdrawal);
        assert_eq!(dump[index].2, None);
    }
    assert_no_event(&mut events);
    assert_eq!(dump.len(), 6);
    for ((afi, safi), (pdu, _, status)) in crate::bmp_sync::LOC_RIB_FAMILIES
        .into_iter()
        .zip(&dump[2..])
    {
        assert_eq!(
            pdu,
            &crate::bmp_sync::synthesize_end_of_rib(afi, safi).unwrap()
        );
        assert_eq!(*status, None);
    }
    let drops = counter_metric_value(
        &manager.metrics,
        "bmp_loc_rib_source_drops_total",
        &[("event", "route_monitoring"), ("reason", "encode_error")],
    );
    assert!(
        (drops - 4.0).abs() < f64::EPSILON,
        "one loss per failed live/dump announcement: {drops}"
    );
    assert_eq!(
        warnings
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.0.contains_key("what") && event.0.contains_key("error"))
            .count(),
        4,
        "one warning per failed synthesis"
    );
}

#[test]
fn loc_rib_peer_up_permits_extended_live_and_dump_pdus() {
    use rustbgpd_bmp::{BmpLocRibConfig, BmpVersion, codec};
    use rustbgpd_wire::{BgpHeader, Capability, ExtendedNextHopFamily, OpenMessage};

    let (mut manager, mut events, mut route, mut vpn) = monitored_bests();
    let next_hop = "2001:db8::1".parse().unwrap();
    route.next_hop = next_hop;
    vpn.next_hop = next_hop;
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities((1..=1250).collect()));
    });
    manager.process_announce_chunk(route.peer, vec![route], None);
    manager.handle_vpn_routes_received(vpn.peer, vec![vpn], vec![]);
    let dump = dump_bests(&manager);
    for (index, safi) in [Safi::Unicast, Safi::MplsVpn].into_iter().enumerate() {
        let BmpEvent::LocRibRouteMonitoring { update_pdu, .. } = events.try_recv().unwrap() else {
            unreachable!()
        };
        assert_eq!(update_pdu, dump[index].0);
        assert!(decode_pdu(&update_pdu).attributes.iter().any(|attr| matches!(attr,
            PathAttribute::MpReachNlri(mp) if mp.afi == Afi::Ipv4 && mp.safi == safi && mp.next_hop == next_hop)));
    }
    assert!(dump[0].0.len() > 4096);

    let router_id = Ipv4Addr::new(192, 0, 2, 1);
    let config = BmpLocRibConfig {
        local_asn: 65001,
        router_id,
        open_pdu: crate::bmp_sync::loc_rib_open_pdu(65001, router_id),
    };
    let up = codec::encode_loc_rib_peer_up(&config, SystemTime::now(), BmpVersion::V3);
    let mut opens = up.slice(6 + 42 + 20..);
    for side in ["sent", "received"] {
        let header = BgpHeader::decode(&mut opens, 4096).unwrap();
        let open = OpenMessage::decode(&mut opens, usize::from(header.length) - 19).unwrap();
        assert!(
            open.capabilities.contains(&Capability::ExtendedMessage),
            "{side} OPEN rejects a >4096-byte UPDATE"
        );
        for nlri_safi in [Safi::Unicast, Safi::MplsVpn] {
            let family = ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi,
                next_hop_afi: Afi::Ipv6,
            };
            assert!(
                open.capabilities.iter().any(|cap| matches!(cap,
                Capability::ExtendedNextHop(families) if families.contains(&family))),
                "{side} OPEN missing {family:?}"
            );
        }
    }
}

/// The Loc-RIB dump streams every best (unicast + VPN) in chunks and
/// closes with exactly one End-of-RIB per streamed family; dump-entry
/// timestamps reflect route install time, not dump time.
#[tokio::test]
async fn query_bmp_loc_rib_dump_streams_routes_then_eor_per_family() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![
            make_route_with_lp(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16), peer, 100),
            make_route_with_lp(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16), peer, 100),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![make_vpn_rib_route(peer, 42, 1042, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    // Let the routes age so install-time and dump-time are separable.
    tokio::time::sleep(Duration::from_millis(1200)).await;

    let dump_wall = SystemTime::now();
    let dump_started = Instant::now();
    let (messages, requests) = drive_loc_rib_dump_from(&tx, None, dump_started).await;
    // Two resumable requests: the unicast phase, then the VPN phase
    // closing with the End-of-RIB markers.
    assert_eq!(requests, 2, "unicast chunk, then VPN + EoR chunk");
    // 2 unicast + 1 VPN route, then 4 EoRs (v4u, v6u, vpnv4, vpnv6).
    assert_eq!(messages.len(), 3 + 4, "routes then one EoR per family");

    let (route_msgs, eor_msgs) = messages.split_at(3);
    let mut dumped_prefixes = Vec::new();
    let mut dumped_vpn = 0;
    for (pdu, timestamp, status) in route_msgs {
        // Dump entries are Loc-RIB bests: Best bit, no reason code.
        let status = status.expect("dump route carries a path status");
        assert_eq!(status.status, bmp_tlv::PATH_STATUS_BEST);
        assert_eq!(status.reason, None);
        let parsed = decode_pdu(pdu);
        assert!(
            *timestamp < dump_wall - Duration::from_millis(900),
            "dump timestamp must be the route install time, not the dump time"
        );
        if let Some(mp) = parsed.attributes.iter().find_map(|a| match a {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        }) {
            dumped_vpn += mp.vpn_announced.len();
        } else {
            dumped_prefixes.extend(parsed.announced.iter().map(|e| e.prefix));
        }
    }
    dumped_prefixes.sort_by_key(|p| p.addr);
    assert_eq!(
        dumped_prefixes,
        vec![
            Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16),
            Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16),
        ]
    );
    assert_eq!(dumped_vpn, 1);

    // The trailing four PDUs are EoRs: no NLRI anywhere, one per family.
    let mut eor_families = Vec::new();
    for (pdu, _, status) in eor_msgs {
        assert_eq!(*status, None, "EoR markers carry no path status");
        let parsed = decode_pdu(pdu);
        assert!(parsed.announced.is_empty() && parsed.withdrawn.is_empty());
        match parsed.attributes.iter().find_map(|a| match a {
            PathAttribute::MpUnreachNlri(mp) => Some(mp),
            _ => None,
        }) {
            Some(mp) => {
                assert!(mp.withdrawn.is_empty() && mp.vpn_withdrawn.is_empty());
                eor_families.push((mp.afi, mp.safi));
            }
            None => eor_families.push((Afi::Ipv4, Safi::Unicast)),
        }
    }
    eor_families.sort_by_key(|&(afi, safi)| (afi as u16, safi as u8));
    assert_eq!(
        eor_families,
        vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv6, Safi::MplsVpn),
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

/// Loc-RIB timestamps project the stored monotonic install instant into
/// current wall-clock time: both live and dump emissions stay real wall
/// timestamps near the install, not monotonic instants or dump times.
#[tokio::test]
async fn dump_timestamps_project_install_instants_to_real_time() {
    let (tx, rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_bmp_tx(bmp_tx);
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16);
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![make_route_with_lp(prefix, peer, 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let (_, unicast_live_ts, _) = recv_loc_rib_rm(&mut bmp_rx).await;

    tx.send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![make_vpn_rib_route(peer, 42, 1042, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let (_, vpn_live_ts, _) = recv_loc_rib_rm(&mut bmp_rx).await;

    // Let wall time move on so a dump-time timestamp would be visibly later.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let dump_wall = SystemTime::now();
    let (messages, _) = drive_loc_rib_dump_from(&tx, None, Instant::now()).await;
    let (route_msgs, _) = messages.split_at(2);
    for (pdu, timestamp, _) in route_msgs {
        let parsed = decode_pdu(pdu);
        let is_vpn = parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::MpReachNlri(mp) if !mp.vpn_announced.is_empty()));
        let expected = if is_vpn { vpn_live_ts } else { unicast_live_ts };
        let difference = if *timestamp >= expected {
            timestamp.duration_since(expected).unwrap()
        } else {
            expected.duration_since(*timestamp).unwrap()
        };
        assert!(
            difference < Duration::from_secs(1),
            "dump and live timestamps project the same install instant"
        );
        for stamp in [*timestamp, expected] {
            let age = dump_wall
                .duration_since(stamp)
                .expect("install timestamp predates the dump");
            assert!(
                age >= Duration::from_millis(900) && age < Duration::from_secs(10),
                "timestamp must be the install's real wall time, not dump time or a monotonic instant: age {age:?}"
            );
        }
    }

    drop(tx);
    handle.await.unwrap();
}

/// The connection start and the installs are read from one clock. A route of
/// the same instant is a row of the table: its live change can have passed
/// before the collector connected. A later one comes only as a live change.
#[test]
fn loc_rib_dump_has_the_routes_of_the_instant_it_starts_in() {
    let (mut manager, _bmp, route, vpn) = monitored_bests();
    let prefix = route.prefix;
    manager.loc_rib.recompute(prefix, std::iter::once(&route));
    manager.loc_rib.insert_vpn(vpn.clone());
    let unicast = manager.loc_rib.install_time(&prefix).unwrap();
    let vpn = manager.loc_rib.vpn_install_time(&vpn.nlri.key()).unwrap();
    assert!(unicast < vpn, "the VPN route is installed second");
    let tick = Duration::from_nanos(1);
    let rows = |started_at: Instant| {
        let (mut cursor, mut rows) = (None, 0);
        loop {
            let chunk = loc_rib_chunk(&manager, cursor.take(), started_at);
            rows += chunk.messages.len();
            cursor = chunk.next;
            if cursor.is_none() {
                return rows - crate::bmp_sync::LOC_RIB_FAMILIES.len();
            }
        }
    };
    assert_eq!(rows(unicast.checked_sub(tick).unwrap()), 0);
    assert_eq!(rows(unicast), 1);
    assert_eq!(rows(vpn.checked_sub(tick).unwrap()), 1);
    assert_eq!(rows(vpn), 2);
}

/// A corrected wall clock moves the reported install time with it.
#[test]
fn install_wall_time_follows_a_clock_that_was_set_back() {
    let installed = Instant::now();
    let now = installed + Duration::from_secs(5);
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_123);
    for wall in [wall, wall.checked_sub(Duration::from_hours(1)).unwrap()] {
        assert_eq!(
            crate::loc_rib::install_wall_time(installed, (now, wall)),
            wall.checked_sub(Duration::from_secs(5)).unwrap()
        );
    }
}

/// A table larger than one chunk streams to completion across multiple
/// bounded chunk requests: every route present exactly once, no chunk
/// above the per-request allocation bound (asserted in the drive
/// helper), and the End-of-RIB markers only on the final chunk.
#[tokio::test]
async fn loc_rib_dump_chunks_stream_complete_table() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let total = 2 * BMP_DUMP_CHUNK_SIZE + 88;
    let prefixes: Vec<Ipv4Prefix> = (0..total)
        .map(|i| {
            Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    0,
                ),
                24,
            )
        })
        .collect();
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: prefixes
            .iter()
            .map(|&p| make_route_with_lp(p, peer, 100))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Barrier: a serviced stats query proves the actor has applied the
    // install batch before the generation-start stamp is taken.
    let (barrier_reply, barrier_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpLocRibStats {
        reply: barrier_reply,
    })
    .await
    .unwrap();
    barrier_rx.await.unwrap();

    let (messages, requests) = drive_loc_rib_dump_from(&tx, None, Instant::now()).await;
    // Three bounded unicast chunks (256 + 256 + 88), then the VPN
    // phase closing the dump with the four EoR markers.
    assert_eq!(requests, 4, "dump streams across multiple chunk requests");
    assert_eq!(
        messages.len(),
        total + 4,
        "every route plus one EoR per family"
    );

    let mut dumped = dumped_unicast_prefixes(&messages);
    assert_eq!(
        dumped.len(),
        total,
        "no route lost or duplicated across chunks"
    );
    dumped.sort_unstable();
    assert_eq!(dumped, prefixes, "every route present exactly once");

    drop(tx);
    handle.await.unwrap();
}

/// Live RIB commands interleave between dump chunk requests, and the
/// key-based cursor is robust to mutations mid-dump: a stats query
/// fired between chunks is serviced before the dump resumes, a route
/// inserted mid-dump stays off the dump (post-`started_at` installs are
/// live-stream territory — LAN-885), and a
/// not-yet-dumped route withdrawn between chunks never appears. The
/// dump still completes with the End-of-RIB set.
#[expect(
    clippy::too_many_lines,
    reason = "one mid-dump mutation walk: chunk, mutate, live query, resume, membership asserts"
)]
#[tokio::test]
async fn loc_rib_dump_interleaves_live_commands_between_chunks() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let total = BMP_DUMP_CHUNK_SIZE + 44;
    let prefixes: Vec<Ipv4Prefix> = (0..total)
        .map(|i| {
            Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    0,
                ),
                24,
            )
        })
        .collect();
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: prefixes
            .iter()
            .map(|&p| make_route_with_lp(p, peer, 100))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Barrier: a serviced stats query proves the actor has applied the
    // install batch, so the routes' stored install times all precede
    // the generation-start stamp taken next.
    let (barrier_reply, barrier_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpLocRibStats {
        reply: barrier_reply,
    })
    .await
    .unwrap();
    barrier_rx.await.unwrap();

    // First chunk by hand (the forwarder's opening request), with a
    // resume cursor that holds the keys still to come.
    let dump_started = Instant::now();
    let (reply, chunk_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpLocRibDump {
        cursor: None,
        started_at: dump_started,
        reply,
    })
    .await
    .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), chunk_rx)
        .await
        .expect("first chunk within timeout")
        .expect("RIB manager replies");
    assert_eq!(first.messages.len(), BMP_DUMP_CHUNK_SIZE);
    let cursor = first.next.expect("table larger than one chunk");

    // Mutate the table between chunk requests: two post-start prefixes
    // (the dump must skip both — they belong to the live stream), and
    // withdraw a not-yet-dumped prefix.
    let low = Ipv4Prefix::new(Ipv4Addr::new(1, 0, 0, 0), 24);
    let high = Ipv4Prefix::new(Ipv4Addr::new(240, 0, 0, 0), 24);
    let withdrawn_mid = not_yet_dumped(&cursor);
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![
            make_route_with_lp(low, peer, 100),
            make_route_with_lp(high, peer, 100),
        ],
        withdrawn: vec![(Prefix::V4(withdrawn_mid), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // A live query between chunk requests is serviced before the dump
    // resumes — the dump holds no lock on the manager.
    let (stats_reply, stats_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpLocRibStats { reply: stats_reply })
        .await
        .unwrap();
    let stats = tokio::time::timeout(Duration::from_secs(2), stats_rx)
        .await
        .expect("stats reply while the dump is mid-flight")
        .expect("stats channel open");
    let v4_count = stats
        .iter()
        .find(|&&(afi, safi, _)| afi == Afi::Ipv4 as u16 && safi == Safi::Unicast as u8)
        .map(|&(_, _, count)| count)
        .unwrap();
    assert_eq!(
        v4_count,
        u64::try_from(total + 2 - 1).unwrap(),
        "the mutation batch was applied between dump chunks"
    );

    // Resume the dump to completion from the first chunk's cursor.
    let (rest, _) = drive_loc_rib_dump_from(&tx, Some(cursor), dump_started).await;
    let mut messages = first.messages;
    messages.extend(rest);

    let dumped = dumped_unicast_prefixes(&messages);
    let mut expected: Vec<Ipv4Prefix> = prefixes
        .iter()
        .copied()
        .filter(|&p| p != withdrawn_mid)
        .collect();
    expected.sort_unstable();
    let mut sorted = dumped.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted, expected,
        "surviving pre-start routes exactly once; post-start inserts \
         and the mid-dump withdrawal absent"
    );
    assert!(
        !dumped.contains(&low) && !dumped.contains(&high),
        "post-start insertion is live-stream territory (LAN-885)"
    );

    drop(tx);
    handle.await.unwrap();
}

/// LAN-885 dump/live boundary: a Loc-RIB mutation admitted after the
/// collector's generation started must never be emitted as dump
/// content — its live delta brings it to the collector.
/// Covers a fresh insert, an attribute replace of a not-yet-dumped
/// route (install-time refresh), and a post-start VPN install.
#[expect(
    clippy::too_many_lines,
    reason = "one boundary walk: install, stamp, chunk, post-start churn, resume, membership asserts"
)]
#[tokio::test]
async fn loc_rib_dump_excludes_routes_admitted_after_dump_start() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    let total = BMP_DUMP_CHUNK_SIZE + 8;
    let prefixes: Vec<Ipv4Prefix> = (0..total)
        .map(|i| {
            Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    0,
                ),
                24,
            )
        })
        .collect();
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: prefixes
            .iter()
            .map(|&p| make_route_with_lp(p, peer, 100))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Barrier: a serviced stats query proves the actor has applied the
    // install batch, so the routes' stored install times all precede
    // the generation-start stamp taken next.
    let (barrier_reply, barrier_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpLocRibStats {
        reply: barrier_reply,
    })
    .await
    .unwrap();
    barrier_rx.await.unwrap();

    // Generation start: the instant the BMP manager begins holding
    // live deltas back. Everything installed above precedes it.
    let dump_started = Instant::now();
    let (reply, chunk_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpLocRibDump {
        cursor: None,
        started_at: dump_started,
        reply,
    })
    .await
    .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), chunk_rx)
        .await
        .expect("first chunk within timeout")
        .expect("RIB manager replies");
    let cursor = first.next.expect("table larger than one chunk");

    // Post-start churn: a fresh prefix, a replace (changed local-pref
    // refreshes the stored install time) of a route the dump has not
    // reached yet, and a fresh VPN route ahead of the (not yet
    // started) VPN phase.
    let fresh = Ipv4Prefix::new(Ipv4Addr::new(240, 0, 0, 0), 24);
    let replaced = not_yet_dumped(&cursor);
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![
            make_route_with_lp(fresh, peer, 100),
            make_route_with_lp(replaced, peer, 200),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![make_vpn_rib_route(peer, 42, 1042, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let (rest, _) = drive_loc_rib_dump_from(&tx, Some(cursor), dump_started).await;
    let mut messages = first.messages;
    messages.extend(rest);

    let dumped = dumped_unicast_prefixes(&messages);
    assert!(
        !dumped.contains(&fresh),
        "post-start insert ahead of the cursor leaked into dump content"
    );
    assert!(
        !dumped.contains(&replaced),
        "post-start replace of a not-yet-dumped route leaked its new \
         state into dump content (the held-back live delta covers it)"
    );
    let mut expected: Vec<Ipv4Prefix> = prefixes
        .iter()
        .copied()
        .filter(|&p| p != replaced)
        .collect();
    expected.sort_unstable();
    let mut sorted = dumped.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, expected, "pre-start routes dumped exactly once");
    // No VPN announce made it either: dump rows + the four EoR markers
    // account for every message.
    assert_eq!(
        messages.len(),
        expected.len() + 4,
        "post-start VPN install leaked into dump content"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Per-family Loc-RIB counts for the RFC 9069 stats report.
#[tokio::test]
async fn query_bmp_loc_rib_stats_counts_per_family() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = Ipv4Addr::new(10, 0, 0, 1);
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![
            make_route_with_lp(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16), peer, 100),
            make_route_with_lp(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16), peer, 100),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![make_vpn_rib_route(peer, 42, 1042, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let (reply, rx_stats) = oneshot::channel();
    tx.send(RibUpdate::QueryBmpLocRibStats { reply })
        .await
        .unwrap();
    let counts = rx_stats.await.unwrap();
    assert_eq!(
        counts,
        vec![
            (Afi::Ipv4 as u16, Safi::Unicast as u8, 2),
            (Afi::Ipv6 as u16, Safi::Unicast as u8, 0),
            (Afi::Ipv4 as u16, Safi::MplsVpn as u8, 1),
            (Afi::Ipv6 as u16, Safi::MplsVpn as u8, 0),
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

/// The periodic BMP Loc-RIB stats query reads the Loc-RIB's maintained
/// family counts, not a table walk: at route-server scale neither the
/// best-route map nor the VPN map may be iterated per 60-second tick.
/// Red on the parent: the query walked both maps.
#[test]
fn bmp_loc_rib_stats_read_counters_not_a_table_walk() {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer_id = peer_v4(peer_addr);
    manager.handle_update(registering_peer_up(peer_id, 0));
    manager.ribs.insert(peer_id, AdjRibIn::new(peer_id));
    let v4 = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16),
        peer_addr,
        100,
    );
    let mut v6 = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16),
        peer_addr,
        100,
    );
    v6.prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    let mut w6 = make_vpn_rib_route(peer_addr, 42, 1042, 100);
    w6.nlri.prefix = rustbgpd_wire::VpnPrefix::v6(Ipv6Addr::LOCALHOST, 128).unwrap();
    manager.process_announce_chunk(peer_id, vec![v4, v6], None);
    manager
        .loc_rib
        .insert_vpn(make_vpn_rib_route(peer_addr, 41, 1041, 100));
    manager.loc_rib.insert_vpn(w6);

    let (reply, mut rx_stats) = oneshot::channel();
    let ((), counts) = crate::manager::tests::grouped_move_work::measured(|| {
        manager.handle_update(RibUpdate::QueryBmpLocRibStats { reply });
    });
    assert_eq!(
        counts.total("best route iter visits") + counts.total("vpn route iter visits"),
        0,
        "the stats query walked the tables"
    );
    assert_eq!(
        rx_stats.try_recv().unwrap(),
        vec![
            (Afi::Ipv4 as u16, Safi::Unicast as u8, 1),
            (Afi::Ipv6 as u16, Safi::Unicast as u8, 1),
            (Afi::Ipv4 as u16, Safi::MplsVpn as u8, 1),
            (Afi::Ipv6 as u16, Safi::MplsVpn as u8, 1),
        ],
        "the maintained counts equal the walked counts on a mixed table"
    );
}

/// A mutation probe for the counter swap: with asymmetric per-family
/// counts (2/1 unicast, 1/2 VPN), crossing two family slots in the
/// query changes the reply. Red proof kept in the work notes: swapping
/// `lens.unicast[0]` and `lens.unicast[1]` turns this red (IPv4 and
/// IPv6 read each other's counts).
#[test]
fn bmp_loc_rib_stats_reply_depends_on_the_family_slots() {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer_id = peer_v4(peer_addr);
    manager.handle_update(registering_peer_up(peer_id, 0));
    manager.ribs.insert(peer_id, AdjRibIn::new(peer_id));
    let v4a = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16),
        peer_addr,
        100,
    );
    let v4b = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(10, 3, 0, 0), 16),
        peer_addr,
        100,
    );
    let mut v6 = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16),
        peer_addr,
        100,
    );
    v6.prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    let vpn_v4 = make_vpn_rib_route(peer_addr, 41, 1041, 100);
    let mut vpn_second = make_vpn_rib_route(peer_addr, 42, 1042, 100);
    vpn_second.nlri.prefix = rustbgpd_wire::VpnPrefix::v6(Ipv6Addr::LOCALHOST, 128).unwrap();
    let mut vpn_third = make_vpn_rib_route(peer_addr, 43, 1043, 100);
    vpn_third.nlri.prefix =
        rustbgpd_wire::VpnPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1), 128).unwrap();
    manager.process_announce_chunk(peer_id, vec![v4a, v4b, v6], None);
    manager.loc_rib.insert_vpn(vpn_v4);
    manager.loc_rib.insert_vpn(vpn_second);
    manager.loc_rib.insert_vpn(vpn_third);
    let (reply, mut rx_stats) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpLocRibStats { reply });
    // Asymmetric per-family counts: 2 IPv4 / 1 IPv6 unicast and
    // 1 VPNv4 / 2 VPNv6, so crossing any two slots changes the reply.
    assert_eq!(
        rx_stats.try_recv().unwrap(),
        vec![
            (Afi::Ipv4 as u16, Safi::Unicast as u8, 2),
            (Afi::Ipv6 as u16, Safi::Unicast as u8, 1),
            (Afi::Ipv4 as u16, Safi::MplsVpn as u8, 1),
            (Afi::Ipv6 as u16, Safi::MplsVpn as u8, 2),
        ]
    );
}

/// Without the tap installed (no collector monitors `loc_rib`), best
/// changes emit nothing and cost only the `is_some()` check — proven by
/// the absence of any panic/blocking with no BMP channel at all, and
/// the default construction path used by every other test in this
/// suite.
#[tokio::test]
async fn no_bmp_tx_means_no_synthesis() {
    let (tx, rx) = mpsc::channel(8);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let peer = Ipv4Addr::new(10, 0, 0, 1);
    tx.send(registering_peer_up(peer_v4(peer), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: vec![make_route_with_lp(
            Ipv4Prefix::new(Ipv4Addr::new(10, 9, 0, 0), 16),
            peer,
            100,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let (reply, rx_count) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(rx_count.await.unwrap(), 1);
    drop(tx);
    handle.await.unwrap();
}

/// The exact-export family labels in telemetry cover every family the wire
/// crate configures: a family added to `CONFIGURED_FAMILIES` without a
/// telemetry label would appear as `"unknown"` in the export-rejection and
/// suppressed-family series. Lives in the rib tests because telemetry
/// depends on no other workspace crate.
#[test]
fn exact_export_family_labels_cover_every_configured_family() {
    for &(label, _afi, _safi) in rustbgpd_wire::CONFIGURED_FAMILIES {
        assert_eq!(
            rustbgpd_telemetry::metrics::BgpMetrics::exact_export_family_label(label),
            label,
            "CONFIGURED_FAMILIES label {label} must map to itself"
        );
    }
}

/// The GR-stale sweep derives its family tuples from the wire crate's one
/// `CONFIGURED_FAMILIES` list. This pins that derivation against the
/// hand-written list the sweep used to carry, so removing a family from
/// `CONFIGURED_FAMILIES` (or the sweep losing one) fails here instead of
/// silently not sweeping that family's stale routes at GR/LLGR expiry.
#[test]
fn gr_sweep_tuples_equal_the_configured_family_list() {
    const HAND_WRITTEN: [(Afi, Safi); 14] = [
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::Ipv6, Safi::FlowSpec),
        (Afi::Ipv4, Safi::FlowSpecVpn),
        (Afi::Ipv6, Safi::FlowSpecVpn),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::BgpLs, Safi::BgpLs),
        (Afi::BgpLs, Safi::BgpLsVpn),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::LabeledUnicast),
        (Afi::Ipv4, Safi::RtConstrain),
    ];
    let derived: Vec<(Afi, Safi)> = rustbgpd_wire::CONFIGURED_FAMILIES
        .iter()
        .map(|&(_, afi, safi)| (afi, safi))
        .collect();
    let key = |family: &(Afi, Safi)| format!("{family:?}");
    let expected: std::collections::HashSet<String> = HAND_WRITTEN.iter().map(key).collect();
    let derived: std::collections::HashSet<String> = derived.iter().map(key).collect();
    assert_eq!(
        derived, expected,
        "the GR sweep's derived family list changed against the pinned tuples"
    );
}
fn decode_post_pdu(
    pdu: &bytes::Bytes,
    four_octet_as: bool,
    add_path: bool,
) -> rustbgpd_wire::ParsedUpdate {
    let mut buf = pdu.clone();
    let header =
        rustbgpd_wire::BgpHeader::decode(&mut buf, rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN)
            .unwrap();
    let body_len = usize::from(header.length) - 19;
    let families: &[(Afi, Safi)] = if add_path {
        &[
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
        ]
    } else {
        &[]
    };
    UpdateMessage::decode(&mut buf, body_len)
        .unwrap()
        .parse(four_octet_as, add_path, families)
        .unwrap()
}

fn post_dump_manager() -> (RibManager, mpsc::Receiver<BmpEvent>, PeerId) {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, bmp_rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
        peer,
        session_id: 1,
        connection_id: 1,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    manager.handle_update(registering_peer_up(peer, 1));
    manager.ribs.insert(peer, AdjRibIn::new(peer));
    (manager, bmp_rx, peer)
}

/// Expected connections for a test dump, taken from the manager.
fn post_dump_connections(manager: &RibManager, neighbors: &[u64]) -> Vec<u64> {
    neighbors
        .iter()
        .map(|&neighbor| {
            PeerId::from_raw(neighbor)
                .and_then(|peer| manager.bmp_in_post_peers.get(&peer))
                .map_or(0, |context| context.connection_id)
        })
        .collect()
}

fn drive_post_dump(
    manager: &RibManager,
    neighbors: &[u64],
) -> (Vec<rustbgpd_bmp::BmpPostDumpMessage>, usize) {
    let mut messages = Vec::new();
    let mut cursor = None;
    let mut requests = 0usize;
    loop {
        let (reply, mut reply_rx) = oneshot::channel();
        let connections = post_dump_connections(manager, neighbors);
        manager.handle_query_bmp_in_post_dump(neighbors, &connections, cursor, reply);
        let chunk = reply_rx.try_recv().expect("post dump chunk");
        requests += 1;
        let bound = if chunk.next.is_some() {
            BMP_DUMP_CHUNK_SIZE
        } else {
            BMP_DUMP_CHUNK_SIZE + 4
        };
        assert!(
            chunk.messages.len() <= bound,
            "post dump chunk {} exceeds bound {bound}",
            chunk.messages.len()
        );
        messages.extend(chunk.messages);
        match chunk.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    (messages, requests)
}

#[test]
fn post_dump_passes_a_bounded_number_of_neighbors_without_its_families() {
    let (mut manager, _bmp_rx, last) = post_dump_manager();
    let mut neighbors = Vec::new();
    for n in 0..3 * BMP_DUMP_CHUNK_SIZE {
        let [.., high, low] = n.to_be_bytes();
        let peer = peer_v4(Ipv4Addr::new(10, 0, high, low));
        manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
            peer,
            session_id: 1,
            connection_id: 1,
            four_octet_as: true,
            add_path_receive_families: Vec::new(),
            negotiated_families: vec![(Afi::L2Vpn, Safi::Evpn)],
        });
        manager.handle_update(registering_peer_up(peer, 1));
        neighbors.push(peer.to_raw());
    }
    neighbors.push(last.to_raw());

    // Three chunks pass the EVPN neighbors, the fourth has the last table.
    let (messages, requests) = drive_post_dump(&manager, &neighbors);
    assert_eq!(requests, 4);
    assert_eq!(messages.len(), ALL_BMP_FAMILIES.len());
    assert!(
        messages
            .iter()
            .all(|m| m.end_of_rib && m.neighbor == last.to_raw())
    );
}

#[test]
fn post_dump_streams_scoped_families_with_path_ids_and_eor() {
    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let rib = manager.ribs.get_mut(&peer).unwrap();
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24));
    let mut route = crate::test_support::make_route_with_path_id(prefix, 7);
    route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    rib.insert(route);
    let mut vpn = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 9, 1042, 100);
    vpn.path_id = 11;
    let vpn_key = vpn.key();
    rib.insert_vpn(vpn);

    let (messages, requests) = drive_post_dump(&manager, &[peer.to_raw()]);
    assert!(requests >= 1);
    assert!(messages.iter().all(|m| m.neighbor == peer.to_raw()));
    let mut unicast_paths = Vec::new();
    let mut vpn_paths = Vec::new();
    let mut eor_families = Vec::new();
    for message in &messages {
        let markers_before = eor_families.len();
        let parsed = decode_post_pdu(&message.update_pdu, true, true);
        for entry in &parsed.announced {
            unicast_paths.push((Prefix::V4(entry.prefix), entry.path_id));
        }
        for attr in &parsed.attributes {
            if let PathAttribute::MpReachNlri(reach) = attr {
                for entry in &reach.vpn_announced {
                    vpn_paths.push((entry.nlri.key(), entry.path_id));
                }
            }
            if let PathAttribute::MpUnreachNlri(gone) = attr {
                if !gone.withdrawn.is_empty() || !gone.vpn_withdrawn.is_empty() {
                    continue;
                }
                eor_families.push((gone.afi, gone.safi));
            }
        }
        if parsed.announced.is_empty()
            && parsed.withdrawn.is_empty()
            && parsed.attributes.is_empty()
        {
            eor_families.push((Afi::Ipv4, Safi::Unicast));
        }
        assert_eq!(
            message.end_of_rib,
            eor_families.len() != markers_before,
            "{parsed:?}"
        );
    }
    assert_eq!(unicast_paths, vec![(prefix, 7)]);
    assert_eq!(vpn_paths, vec![(vpn_key.nlri_key, 11)]);
    eor_families.sort_by_key(|&(afi, safi)| (format!("{afi:?}"), format!("{safi:?}")));
    let mut expected = vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
    ];
    expected.sort_by_key(|&(afi, safi)| (format!("{afi:?}"), format!("{safi:?}")));
    assert_eq!(eor_families, expected);
}

fn post_dump_eor_families(messages: &[rustbgpd_bmp::BmpPostDumpMessage]) -> Vec<(Afi, Safi)> {
    messages
        .iter()
        .filter(|message| message.end_of_rib)
        .filter_map(|message| {
            let parsed = decode_post_pdu(&message.update_pdu, true, true);
            if let Some(family) = parsed.end_of_rib_family() {
                Some(family)
            } else if parsed.announced.is_empty()
                && parsed.withdrawn.is_empty()
                && parsed.attributes.is_empty()
            {
                Some((Afi::Ipv4, Safi::Unicast))
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn post_dump_emits_eor_only_for_negotiated_families() {
    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let rib = manager.ribs.get_mut(&peer).unwrap();
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24));
    let mut route = crate::test_support::make_route_with_path_id(prefix, 7);
    route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    rib.insert(route);
    let prefix_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64));
    let mut route_v6 = crate::test_support::make_route_with_path_id(prefix_v6, 8);
    route_v6.next_hop = "2001:db8::1".parse().unwrap();
    rib.insert(route_v6);
    let mut vpn = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 9, 1042, 100);
    vpn.path_id = 11;
    rib.insert_vpn(vpn);

    // Live enable stages a narrower family set through the RIB update path,
    // not by mutating the framing map directly. Retained IPv6 and VPN rows
    // must stay out of the dump and its End-of-RIB closure.
    manager.handle_update(RibUpdate::SetLiveBmpContext {
        peer,
        session_id: 1,
        connection_id: 1,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        negotiated_families: vec![(Afi::Ipv4, Safi::Unicast)],
    });
    let context = manager.bmp_in_post_peers.get(&peer).unwrap();
    assert_eq!(
        context.negotiated_families,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );

    let (messages, _) = drive_post_dump(&manager, &[peer.to_raw()]);
    let announced: Vec<_> = messages
        .iter()
        .filter(|message| !message.end_of_rib)
        .filter_map(|message| {
            let parsed = decode_post_pdu(&message.update_pdu, true, true);
            (parsed.announced.len() == 1).then(|| parsed.announced[0].prefix)
        })
        .collect();
    assert_eq!(announced, vec![prefix_v4_host(prefix)]);
    assert_eq!(
        post_dump_eor_families(&messages),
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
}

fn prefix_v4_host(prefix: Prefix) -> Ipv4Prefix {
    match prefix {
        Prefix::V4(prefix) => prefix,
        Prefix::V6(_) => panic!("expected IPv4 prefix"),
    }
}

/// A re-established session with fewer negotiated families publishes only
/// the new session's End-of-RIB markers, even while older retained rows for
/// an unnegotiated family remain stored.
#[test]
fn post_dump_reestablishment_uses_the_new_session_families_and_skips_retained_rows() {
    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let rib = manager.ribs.get_mut(&peer).unwrap();
    let prefix_v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 24));
    let mut route_v4 = crate::test_support::make_route_with_path_id(prefix_v4, 7);
    route_v4.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    rib.insert(route_v4);
    let prefix_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:20::".parse().unwrap(), 64));
    let mut route_v6 = crate::test_support::make_route_with_path_id(prefix_v6, 8);
    route_v6.next_hop = "2001:db8::1".parse().unwrap();
    rib.insert(route_v6);
    let mut vpn = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 9, 1042, 100);
    vpn.path_id = 11;
    rib.insert_vpn(vpn);

    let (messages, _) = drive_post_dump(&manager, &[peer.to_raw()]);
    assert_eq!(post_dump_eor_families(&messages).len(), 4);

    manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
        peer,
        session_id: 2,
        connection_id: 2,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: vec![(Afi::Ipv4, Safi::Unicast)],
    });
    manager.handle_update(registering_peer_up(peer, 2));
    let context = manager.bmp_in_post_peers.get(&peer).unwrap();
    assert_eq!(context.connection_id, 2);
    assert_eq!(
        context.negotiated_families,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
    // Rows retained for the peer, including unnegotiated families, stay out
    // of the new session's dump.
    let rib = manager
        .ribs
        .entry(peer)
        .or_insert_with(|| AdjRibIn::new(peer));
    let mut route_v4 = crate::test_support::make_route_with_path_id(prefix_v4, 7);
    route_v4.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    rib.insert(route_v4);
    let mut route_v6 = crate::test_support::make_route_with_path_id(prefix_v6, 8);
    route_v6.next_hop = "2001:db8::1".parse().unwrap();
    rib.insert(route_v6);
    let mut vpn = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 9, 1042, 100);
    vpn.path_id = 11;
    rib.insert_vpn(vpn);
    let (messages, _) = drive_post_dump(&manager, &[peer.to_raw()]);
    assert_eq!(
        post_dump_eor_families(&messages),
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
    let announced: Vec<_> = messages
        .iter()
        .filter(|message| !message.end_of_rib)
        .filter_map(|message| {
            let parsed = decode_post_pdu(&message.update_pdu, true, true);
            (parsed.announced.len() == 1).then(|| parsed.announced[0].prefix)
        })
        .collect();
    assert_eq!(announced, vec![prefix_v4_host(prefix_v4)]);
}

#[test]
fn post_dump_chunks_over_256_routes_and_closes_with_all_family_eors() {
    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let rib = manager.ribs.get_mut(&peer).unwrap();
    for i in 0..300u16 {
        let octet = (i / 256) as u8;
        let host = u8::try_from(i % 256).unwrap();
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, octet, host, 0), 30));
        let mut route = crate::test_support::make_route_with_path_id(prefix, u32::from(i) + 1);
        route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        rib.insert(route);
    }
    let (messages, requests) = drive_post_dump(&manager, &[peer.to_raw()]);
    assert!(requests >= 2, "300 routes plus EoRs must span chunks");
    let announced = messages
        .iter()
        .filter_map(|m| {
            let parsed = decode_post_pdu(&m.update_pdu, true, true);
            if parsed.announced.len() == 1 {
                Some((parsed.announced[0].prefix, parsed.announced[0].path_id))
            } else {
                None
            }
        })
        .count();
    assert_eq!(announced, 300);
}

#[test]
fn post_dump_withdraws_unencodable_unicast_and_vpn_rows() {
    let (mut manager, mut bmp_rx, peer) = post_dump_manager();
    let peer_addr = Ipv4Addr::new(192, 0, 2, 1);
    let rib = manager.ribs.get_mut(&peer).unwrap();
    let prefix_v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 80, 0, 0), 24);
    let prefix = Prefix::V4(prefix_v4);
    let mut route = crate::test_support::make_route_with_path_id(prefix, 7);
    route.next_hop = IpAddr::V4(peer_addr);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Origin(Origin::Igp));
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001])],
        }));
        attrs.push(PathAttribute::Communities((1..=16_370).collect()));
        attrs.push(PathAttribute::LocalPref(200));
    });
    assert!(
        crate::bmp_sync::synthesize_post_unicast_announce(&route, true, true).is_none(),
        "fixture must be too large to announce"
    );
    let mut vpn = make_vpn_rib_route(peer_addr, 9, 1042, 100);
    vpn.path_id = 11;
    let vpn_key = vpn.nlri.key();
    vpn.attributes.clone_from(&route.attributes);
    assert!(
        crate::bmp_sync::synthesize_post_vpn_announce(&vpn, true, true).is_none(),
        "VPN fixture must be too large to announce"
    );
    vpn.received_at = Instant::now()
        .checked_sub(std::time::Duration::from_secs(3600))
        .unwrap();
    let key = vpn.key();
    rib.insert(route);
    rib.insert_vpn(vpn);
    let before = SystemTime::now();
    manager.emit_bmp_in_post_changes(peer, &[(prefix, 7)], &[key]);

    let (messages, requests) = drive_post_dump(&manager, &[peer.to_raw()]);
    assert!(requests >= 1);
    // Live and replay must both withdraw, with the send time rather than
    // the receipt time of the route that failed to encode.
    let sent = before..=SystemTime::now();
    let mut withdrawals = messages.iter().filter(|row| {
        let parsed = decode_post_pdu(&row.update_pdu, true, true);
        !parsed.withdrawn.is_empty() || parsed.attributes.iter().any(|attr| {
            matches!(attr, PathAttribute::MpUnreachNlri(gone) if !gone.vpn_withdrawn.is_empty())
        })
    });
    for _ in 0..2 {
        let row = withdrawals.next().expect("table withdrawal");
        let Ok(BmpEvent::RibInPostRouteMonitoring {
            update_pdu,
            timestamp,
            ..
        }) = bmp_rx.try_recv()
        else {
            panic!("no live withdrawal");
        };
        assert_eq!(update_pdu, row.update_pdu);
        assert!(sent.contains(&timestamp) && sent.contains(&row.timestamp));
    }
    let mut unicast_withdrawn = Vec::new();
    let mut vpn_withdrawn = Vec::new();
    let mut eor_families = Vec::new();
    for message in &messages {
        let parsed = decode_post_pdu(&message.update_pdu, true, true);
        assert!(
            parsed.announced.is_empty(),
            "unencodable row must not announce"
        );
        for entry in &parsed.withdrawn {
            unicast_withdrawn.push((entry.prefix, entry.path_id));
        }
        for attr in &parsed.attributes {
            if let PathAttribute::MpUnreachNlri(gone) = attr {
                for entry in &gone.vpn_withdrawn {
                    vpn_withdrawn.push((entry.nlri.key(), entry.path_id));
                }
                if gone.vpn_withdrawn.is_empty() {
                    eor_families.push((gone.afi, gone.safi));
                }
            }
        }
        if parsed.withdrawn.is_empty() && parsed.attributes.is_empty() {
            eor_families.push((Afi::Ipv4, Safi::Unicast));
        }
    }
    assert_eq!(unicast_withdrawn, vec![(prefix_v4, 7)]);
    assert_eq!(vpn_withdrawn, vec![(vpn_key, 11)]);
    assert_eq!(eor_families.len(), 4, "all four families close with EoR");
}

#[test]
fn post_dump_ipv6_chunk_visits_only_its_family() {
    use crate::adj_rib_in::prefix_group_visits;

    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let rib = manager.ribs.get_mut(&peer).unwrap();
    for i in 0..100_000u32 {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0A00_0000 + i), 32));
        rib.insert(crate::test_support::make_route_with_path_id(prefix, 0));
    }
    let prefix_v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 64));
    let mut route_v6 = crate::test_support::make_route_with_path_id(prefix_v6, 0);
    route_v6.next_hop = "2001:db8::1".parse().unwrap();
    rib.insert(route_v6);
    let cursor = Some(rustbgpd_bmp::BmpPostDumpCursor {
        neighbor: peer.to_raw(),
        family: 1,
        after: None,
        emit_eor: false,
        incomplete: false,
        vpn_page: None,
    });
    let (reply, mut reply_rx) = oneshot::channel();
    let _ = prefix_group_visits::take();
    manager.handle_query_bmp_in_post_dump(&[peer.to_raw()], &[1], cursor, reply);
    let chunk = reply_rx.try_recv().expect("post dump chunk");
    assert_eq!(
        prefix_group_visits::take(),
        1,
        "IPv6 page must visit only its IPv6 prefix"
    );
    assert!(
        chunk.messages.iter().any(|message| {
            let parsed = decode_post_pdu(&message.update_pdu, true, false);
            parsed.attributes.iter().any(|attr| {
                matches!(attr, PathAttribute::MpReachNlri(reach)
                    if reach.announced.iter().any(|entry| entry.prefix == prefix_v6))
            })
        }),
        "IPv6 route is included"
    );
}

#[test]
fn post_dump_waits_for_rib_session_registration_before_starting() {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, _bmp_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let rib = manager
        .ribs
        .entry(peer)
        .or_insert_with(|| AdjRibIn::new(peer));
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 90, 0, 0), 24));
    let mut route = crate::test_support::make_route_with_path_id(prefix, 5);
    route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    rib.insert(route);
    manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
        peer,
        session_id: 2,
        connection_id: 2,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    let (reply, mut reply_rx) = oneshot::channel();
    manager.handle_query_bmp_in_post_dump(&[peer.to_raw()], &[2], None, reply);
    let refused = reply_rx.try_recv().expect("dump refusal");
    assert!(
        refused.retry,
        "dump must wait until the RIB registers this session"
    );
    assert!(refused.messages.is_empty());
    let cursor = refused.next;
    manager.handle_update(registering_peer_up(peer, 2));
    let (reply, mut reply_rx) = oneshot::channel();
    manager.handle_query_bmp_in_post_dump(&[peer.to_raw()], &[2], cursor, reply);
    let chunk = reply_rx
        .try_recv()
        .expect("dump starts once the RIB registers the session");
    let row = chunk.messages.first().expect("route row");
    let parsed = decode_post_pdu(&row.update_pdu, true, true);
    assert_eq!(parsed.announced.len(), 1);
    assert_eq!(parsed.announced[0].path_id, 5);
}

#[test]
fn post_dump_vpn_keys_are_collected_once_per_dump() {
    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let peer_addr = Ipv4Addr::new(192, 0, 2, 1);
    let rib = manager.ribs.get_mut(&peer).unwrap();
    for i in 0..1_000u32 {
        let mut route = make_vpn_rib_route(peer_addr, 1, 1042, 100);
        route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0A00_0000 + i), 32).unwrap();
        rib.insert_vpn(route);
    }
    let (_dump, work) =
        crate::manager::grouped_move_work::measured(|| drive_post_dump(&manager, &[peer.to_raw()]));
    assert_eq!(work.total("vpn route iter visits"), 1_000);
    assert_eq!(work.total("vpn key page passes"), 1);
}

#[test]
fn loc_rib_vpn_dump_keys_are_collected_once_per_dump() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    for i in 0..1_000u32 {
        let mut route = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 1, 1042, 100);
        route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0A00_0000 + i), 32).unwrap();
        manager.loc_rib.insert_vpn(route);
    }
    let started_at = Instant::now()
        .checked_add(Duration::from_secs(1))
        .expect("an instant after now");
    let ((), work) = crate::manager::grouped_move_work::measured(|| {
        let mut cursor = None;
        loop {
            let (reply, mut reply_rx) = oneshot::channel();
            manager.handle_query_bmp_loc_rib_dump(cursor, started_at, reply);
            let chunk = reply_rx.try_recv().expect("Loc-RIB dump chunk");
            cursor = chunk.next;
            if cursor.is_none() {
                break;
            }
        }
    });
    assert_eq!(work.total("vpn route iter visits"), 1_000);
    assert_eq!(work.total("vpn key page passes"), 1);
}

#[test]
fn vpn_dump_key_pages_bound_passes_on_40k_routes() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    for i in 0..40_000u32 {
        let mut route = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 1, 1042, 100);
        route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0A00_0000 + i), 32).unwrap();
        manager.loc_rib.insert_vpn(route);
    }
    let started_at = Instant::now()
        .checked_add(Duration::from_secs(1))
        .expect("an instant after now");
    let ((), work) = crate::manager::grouped_move_work::measured(|| {
        let mut cursor = None;
        loop {
            let (reply, mut reply_rx) = oneshot::channel();
            manager.handle_query_bmp_loc_rib_dump(cursor, started_at, reply);
            let chunk = reply_rx.try_recv().expect("Loc-RIB dump chunk");
            cursor = chunk.next;
            if cursor.is_none() {
                break;
            }
        }
    });
    assert_eq!(work.total("vpn key page passes"), 3);
    assert_eq!(work.total("vpn route iter visits"), 120_000);

    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let peer_addr = Ipv4Addr::new(192, 0, 2, 1);
    let rib = manager.ribs.get_mut(&peer).unwrap();
    for i in 0..40_000u32 {
        let mut route = make_vpn_rib_route(peer_addr, 1, 1042, 100);
        route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0A00_0000 + i), 32).unwrap();
        rib.insert_vpn(route);
    }
    let (_dump, work) =
        crate::manager::grouped_move_work::measured(|| drive_post_dump(&manager, &[peer.to_raw()]));
    assert_eq!(work.total("vpn key page passes"), 3);
    assert_eq!(work.total("vpn route iter visits"), 120_000);
}

#[tokio::test]
async fn post_live_unicast_and_policy_withdrawal_emit_post_policy_attributes() {
    let (tx, rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let handle = tokio::spawn(manager.run());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    tx.send(RibUpdate::SetPeerBmpRibInPostContext {
        peer,
        session_id: 1,
        connection_id: 1,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    })
    .await
    .unwrap();
    tx.send(registering_peer_up(peer, 1)).await.unwrap();
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 24));
    let mut route = crate::test_support::make_route_with_path_id(prefix, 5);
    route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    tx.send(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced: vec![route],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    let announced = tokio::time::timeout(Duration::from_secs(2), bmp_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let BmpEvent::RibInPostRouteMonitoring {
        neighbor,
        update_pdu,
        ..
    } = announced
    else {
        panic!("expected post RM");
    };
    assert_eq!(neighbor, peer.to_raw());
    let parsed = decode_post_pdu(&update_pdu, true, true);
    assert_eq!(parsed.announced[0].path_id, 5);

    // Import policy now denies the same path id: the transport batch carries
    // that identity in `withdrawn`; the stored row disappears and BMP gets a
    // withdrawal for the exact path id, not a fresh announcement.
    tx.send(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced: Vec::new(),
        withdrawn: vec![(prefix, 5)],
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    let withdrawn = tokio::time::timeout(Duration::from_secs(2), bmp_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let BmpEvent::RibInPostRouteMonitoring { update_pdu, .. } = withdrawn else {
        panic!("expected post RM");
    };
    let parsed = decode_post_pdu(&update_pdu, true, true);
    assert_eq!(parsed.announced, [] as [rustbgpd_wire::Ipv4NlriEntry; 0]);
    assert_eq!(parsed.withdrawn.len(), 1);
    assert_eq!(parsed.withdrawn[0].path_id, 5);
    drop(tx);
    handle.await.unwrap();
}

/// Every scoped writer seam in one model-collector check: apply live
/// `RibInPostRouteMonitoring` events (and `PeerUp` table dumps) to a
/// model collector, then compare its keys and stored-policy state
/// against the RIB's stored rows after each step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ModelKey {
    Unicast {
        neighbor: u64,
        prefix: Prefix,
        path_id: u32,
    },
    Vpn {
        neighbor: u64,
        nlri: rustbgpd_wire::VpnRouteKey,
        path_id: u32,
    },
}

impl ModelKey {
    const fn neighbor(self) -> u64 {
        match self {
            Self::Unicast { neighbor, .. } | Self::Vpn { neighbor, .. } => neighbor,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelState {
    local_pref: u32,
    next_hop: IpAddr,
    link_local: Option<IpAddr>,
    communities: Vec<u32>,
}

#[derive(Clone, Copy)]
enum ModelFamily {
    UnicastV4,
    UnicastV6,
    VpnV4,
    VpnV6,
}

const MODEL_FAMILIES: [ModelFamily; 4] = [
    ModelFamily::UnicastV4,
    ModelFamily::UnicastV6,
    ModelFamily::VpnV4,
    ModelFamily::VpnV6,
];

const MODEL_SCOPED: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv6, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
];

fn model_unicast_route(
    prefix: Prefix,
    peer_addr: Ipv4Addr,
    path_id: u32,
    local_pref: u32,
    community: u32,
) -> Route {
    let mut route = crate::test_support::make_route_with_path_id(prefix, path_id);
    route.peer = peer_v4(peer_addr);
    route.next_hop = match prefix {
        Prefix::V4(_) => IpAddr::V4(peer_addr),
        Prefix::V6(_) => IpAddr::V6("2001:db8::1".parse().unwrap()),
    };
    route.link_local_next_hop = match prefix {
        Prefix::V4(_) => None,
        Prefix::V6(_) => Some("fe80::1".parse().unwrap()),
    };
    route.attributes = crate::attr_set::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001])],
        }),
        PathAttribute::LocalPref(local_pref),
        PathAttribute::Communities(vec![community]),
    ]);
    route
}

fn model_vpn_route(
    family: ModelFamily,
    peer_addr: Ipv4Addr,
    prefix_octet: u8,
    path_id: u32,
    local_pref: u32,
    community: u32,
) -> VpnRibRoute {
    let (prefix, next_hop, link_local) = match family {
        ModelFamily::VpnV4 => (
            VpnPrefix::v4(Ipv4Addr::new(10, 40, prefix_octet, 0), 24).unwrap(),
            IpAddr::V4(peer_addr),
            None,
        ),
        ModelFamily::VpnV6 => (
            VpnPrefix::v6(format!("2001:db8:{prefix_octet}::").parse().unwrap(), 48).unwrap(),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            Some("fe80::1".parse().unwrap()),
        ),
        _ => unreachable!(),
    };
    VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![MplsLabelEntry::try_new(1042, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
            prefix,
        },
        next_hop,
        link_local_next_hop: link_local,
        next_hop_scope: None,
        peer: peer_v4(peer_addr),
        attributes: crate::attr_set::AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
            PathAttribute::Communities(vec![community]),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer_addr,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id,
    }
}

fn model_communities(attrs: &[PathAttribute]) -> Vec<u32> {
    let mut communities = attrs
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::Communities(values) => Some(values.clone()),
            _ => None,
        })
        .unwrap_or_default();
    communities.sort_unstable();
    communities
}

fn model_local_pref(attrs: &[PathAttribute]) -> u32 {
    attrs
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::LocalPref(value) => Some(*value),
            _ => None,
        })
        .unwrap_or(100)
}

fn apply_post_pdu(model: &mut BTreeMap<ModelKey, ModelState>, neighbor: u64, pdu: &bytes::Bytes) {
    let parsed = decode_post_pdu(pdu, true, true);
    let attrs = parsed.attributes;
    for entry in &parsed.withdrawn {
        model.remove(&ModelKey::Unicast {
            neighbor,
            prefix: Prefix::V4(entry.prefix),
            path_id: entry.path_id,
        });
    }
    for attr in &attrs {
        if let PathAttribute::MpUnreachNlri(gone) = attr {
            for entry in &gone.withdrawn {
                model.remove(&ModelKey::Unicast {
                    neighbor,
                    prefix: entry.prefix,
                    path_id: entry.path_id,
                });
            }
            for entry in &gone.vpn_withdrawn {
                model.remove(&ModelKey::Vpn {
                    neighbor,
                    nlri: entry.nlri.key(),
                    path_id: entry.path_id,
                });
            }
        }
    }
    let v4_state = attrs.iter().find_map(|attr| match attr {
        PathAttribute::NextHop(next_hop) => Some(ModelState {
            local_pref: model_local_pref(&attrs),
            next_hop: IpAddr::V4(*next_hop),
            link_local: None,
            communities: model_communities(&attrs),
        }),
        _ => None,
    });
    for entry in &parsed.announced {
        if let Some(state) = &v4_state {
            model.insert(
                ModelKey::Unicast {
                    neighbor,
                    prefix: Prefix::V4(entry.prefix),
                    path_id: entry.path_id,
                },
                state.clone(),
            );
        }
    }
    for attr in &attrs {
        if let PathAttribute::MpReachNlri(reach) = attr {
            let state = ModelState {
                local_pref: model_local_pref(&attrs),
                next_hop: reach.next_hop,
                link_local: reach.link_local_next_hop.map(IpAddr::V6),
                communities: model_communities(&attrs),
            };
            for entry in &reach.announced {
                model.insert(
                    ModelKey::Unicast {
                        neighbor,
                        prefix: entry.prefix,
                        path_id: entry.path_id,
                    },
                    state.clone(),
                );
            }
            for entry in &reach.vpn_announced {
                model.insert(
                    ModelKey::Vpn {
                        neighbor,
                        nlri: entry.nlri.key(),
                        path_id: entry.path_id,
                    },
                    state.clone(),
                );
            }
        }
    }
}

fn drain_model_events(
    bmp_rx: &mut mpsc::Receiver<BmpEvent>,
    model: &mut BTreeMap<ModelKey, ModelState>,
) {
    while let Ok(event) = bmp_rx.try_recv() {
        let BmpEvent::RibInPostRouteMonitoring {
            neighbor,
            update_pdu,
            ..
        } = event
        else {
            panic!("unexpected BMP event {event:?}");
        };
        apply_post_pdu(model, neighbor, &update_pdu);
    }
}

fn sync_model_table_then_drain(
    manager: &RibManager,
    bmp_rx: &mut mpsc::Receiver<BmpEvent>,
    model: &mut BTreeMap<ModelKey, ModelState>,
    neighbor: u64,
) {
    model.retain(|key, _| key.neighbor() != neighbor);
    let neighbors: std::sync::Arc<[u64]> = std::sync::Arc::from([neighbor]);
    let connections = post_dump_connections(manager, &neighbors);
    let mut cursor = None;
    loop {
        let (reply, mut reply_rx) = oneshot::channel();
        manager.handle_query_bmp_in_post_dump(&neighbors, &connections, cursor, reply);
        let chunk = reply_rx.try_recv().expect("post dump chunk");
        for message in chunk.messages {
            apply_post_pdu(model, message.neighbor, &message.update_pdu);
        }
        match chunk.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    drain_model_events(bmp_rx, model);
}

fn model_expected(
    manager: &RibManager,
    active: &std::collections::BTreeSet<u64>,
) -> BTreeMap<ModelKey, ModelState> {
    let mut expected = BTreeMap::new();
    for (&peer, rib) in &manager.ribs {
        let neighbor = peer.to_raw();
        if !active.contains(&neighbor) {
            continue;
        }
        for route in rib.iter() {
            if !matches!(route.prefix, Prefix::V4(_) | Prefix::V6(_)) {
                continue;
            }
            let mut communities = route.communities().to_vec();
            communities.sort_unstable();
            expected.insert(
                ModelKey::Unicast {
                    neighbor,
                    prefix: route.prefix,
                    path_id: route.path_id,
                },
                ModelState {
                    local_pref: route.local_pref_attr().unwrap_or(100),
                    next_hop: route.next_hop,
                    link_local: route.link_local_next_hop.map(IpAddr::V6),
                    communities,
                },
            );
        }
        for route in rib.iter_vpn() {
            if !matches!(route.afi_safi(), (Afi::Ipv4 | Afi::Ipv6, Safi::MplsVpn)) {
                continue;
            }
            let mut communities = route.communities().to_vec();
            communities.sort_unstable();
            expected.insert(
                ModelKey::Vpn {
                    neighbor,
                    nlri: route.nlri.key(),
                    path_id: route.path_id,
                },
                ModelState {
                    local_pref: route.local_pref_attr().unwrap_or(100),
                    next_hop: route.next_hop,
                    link_local: route.link_local_next_hop.map(IpAddr::V6),
                    communities,
                },
            );
        }
    }
    expected
}

fn model_rand(state: &mut u64, bound: u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*state >> 33) % bound
}

fn model_prefix(family: ModelFamily, index: u8) -> Prefix {
    match family {
        ModelFamily::UnicastV4 => Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 10, index, 0), 30)),
        ModelFamily::UnicastV6 => Prefix::V6(Ipv6Prefix::new(
            format!("2001:db8:{index}::").parse().unwrap(),
            64,
        )),
        _ => unreachable!(),
    }
}

fn model_stage_and_up(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    active: &mut std::collections::BTreeSet<u64>,
) {
    manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
        peer,
        session_id,
        connection_id: session_id,
        four_octet_as: true,
        add_path_receive_families: MODEL_SCOPED.to_vec(),
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    manager.handle_update(registering_peer_up(peer, session_id));
    active.insert(peer.to_raw());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one model-collector test drives all scoped writer histories"
)]
fn post_policy_model_collector_matches_stored_routes_across_writer_histories() {
    use std::collections::{BTreeMap, BTreeSet};

    for seed in [7_u64, 41, 99] {
        let (_tx, rx) = mpsc::channel(1);
        let (bmp_tx, mut bmp_rx) = mpsc::channel(4096);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_bmp_in_post_tx(bmp_tx);
        let peers = [
            peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
            peer_v4(Ipv4Addr::new(192, 0, 2, 2)),
        ];
        let addrs = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        let mut sessions = [1_u64, 1];
        let mut active = BTreeSet::new();
        let mut model = BTreeMap::new();
        let mut max_expected = 0usize;
        for idx in 0..2 {
            model_stage_and_up(&mut manager, peers[idx], sessions[idx], &mut active);
        }
        let mut rng = seed;
        for step in 0..100 {
            let idx = usize::try_from(model_rand(&mut rng, 2)).unwrap();
            let peer = peers[idx];
            let addr = addrs[idx];
            let mut op = model_rand(&mut rng, 14);
            if !active.contains(&peer.to_raw()) && op != 7 {
                op = 7;
            }
            match op {
                0..=1 => {
                    let family = if op == 0 {
                        ModelFamily::UnicastV4
                    } else {
                        ModelFamily::UnicastV6
                    };
                    let prefix =
                        model_prefix(family, u8::try_from(model_rand(&mut rng, 4)).unwrap());
                    let path_id = u32::try_from(model_rand(&mut rng, 3) + 1).unwrap();
                    let lp = 100 + u32::try_from(model_rand(&mut rng, 20)).unwrap();
                    let community = 0x0001_0000 + u32::try_from(model_rand(&mut rng, 4)).unwrap();
                    let route = model_unicast_route(prefix, addr, path_id, lp, community);
                    manager.handle_update(RibUpdate::RoutesReceived {
                        peer,
                        session_id: sessions[idx],
                        announced: vec![route],
                        withdrawn: Vec::new(),
                        flowspec_announced: Vec::new(),
                        flowspec_withdrawn: Vec::new(),
                        evpn_announced: Vec::new(),
                        evpn_withdrawn: Vec::new(),
                        validated_with: None,
                    });
                }
                2 => {
                    let family = if model_rand(&mut rng, 2) == 0 {
                        ModelFamily::UnicastV4
                    } else {
                        ModelFamily::UnicastV6
                    };
                    let prefix =
                        model_prefix(family, u8::try_from(model_rand(&mut rng, 4)).unwrap());
                    let path_id = u32::try_from(model_rand(&mut rng, 3) + 1).unwrap();
                    manager.handle_update(RibUpdate::RoutesReceived {
                        peer,
                        session_id: sessions[idx],
                        announced: Vec::new(),
                        withdrawn: vec![(prefix, path_id)],
                        flowspec_announced: Vec::new(),
                        flowspec_withdrawn: Vec::new(),
                        evpn_announced: Vec::new(),
                        evpn_withdrawn: Vec::new(),
                        validated_with: None,
                    });
                }
                3..=4 => {
                    let family = if op == 3 {
                        ModelFamily::VpnV4
                    } else {
                        ModelFamily::VpnV6
                    };
                    let octet = u8::try_from(model_rand(&mut rng, 4)).unwrap();
                    let path_id = u32::try_from(model_rand(&mut rng, 3) + 1).unwrap();
                    let lp = 100 + u32::try_from(model_rand(&mut rng, 20)).unwrap();
                    let community = 0x0002_0000 + u32::try_from(model_rand(&mut rng, 4)).unwrap();
                    let route = model_vpn_route(family, addr, octet, path_id, lp, community);
                    manager.handle_update(RibUpdate::VpnRoutesReceived {
                        peer,
                        session_id: sessions[idx],
                        announced: vec![route],
                        withdrawn: Vec::new(),
                    });
                }
                5 => {
                    let family = if model_rand(&mut rng, 2) == 0 {
                        ModelFamily::VpnV4
                    } else {
                        ModelFamily::VpnV6
                    };
                    let octet = u8::try_from(model_rand(&mut rng, 4)).unwrap();
                    let path_id = u32::try_from(model_rand(&mut rng, 3) + 1).unwrap();
                    let route = model_vpn_route(family, addr, octet, path_id, 100, 0x0002_0000);
                    manager.handle_update(RibUpdate::VpnRoutesReceived {
                        peer,
                        session_id: sessions[idx],
                        announced: Vec::new(),
                        withdrawn: vec![route.key()],
                    });
                }
                6 => {
                    // Policy / max-prefix denial arrives as a withdrawn key.
                    let prefix = model_prefix(
                        if model_rand(&mut rng, 2) == 0 {
                            ModelFamily::UnicastV4
                        } else {
                            ModelFamily::UnicastV6
                        },
                        u8::try_from(model_rand(&mut rng, 4)).unwrap(),
                    );
                    let path_id = u32::try_from(model_rand(&mut rng, 3) + 1).unwrap();
                    manager.handle_update(RibUpdate::RoutesReceived {
                        peer,
                        session_id: sessions[idx],
                        announced: Vec::new(),
                        withdrawn: vec![(prefix, path_id)],
                        flowspec_announced: Vec::new(),
                        flowspec_withdrawn: Vec::new(),
                        evpn_announced: Vec::new(),
                        evpn_withdrawn: Vec::new(),
                        validated_with: None,
                    });
                }
                7 => {
                    sessions[idx] += 1;
                    model_stage_and_up(&mut manager, peer, sessions[idx], &mut active);
                    drain_route_chunks(&mut manager);
                    sync_model_table_then_drain(&manager, &mut bmp_rx, &mut model, peer.to_raw());
                }
                8 => {
                    let family = MODEL_FAMILIES[usize::try_from(model_rand(&mut rng, 4)).unwrap()];
                    let (afi, safi) = match family {
                        ModelFamily::UnicastV4 => (Afi::Ipv4, Safi::Unicast),
                        ModelFamily::UnicastV6 => (Afi::Ipv6, Safi::Unicast),
                        ModelFamily::VpnV4 => (Afi::Ipv4, Safi::MplsVpn),
                        ModelFamily::VpnV6 => (Afi::Ipv6, Safi::MplsVpn),
                    };
                    manager.handle_update(RibUpdate::BeginRouteRefresh {
                        peer,
                        session_id: sessions[idx],
                        afi,
                        safi,
                    });
                    if let Some(route) = manager
                        .ribs
                        .get(&peer)
                        .and_then(|rib| {
                            rib.iter().find(|r| prefix_family(&r.prefix) == (afi, safi))
                        })
                        .cloned()
                    {
                        manager.handle_update(RibUpdate::RoutesReceived {
                            peer,
                            session_id: sessions[idx],
                            announced: vec![route],
                            withdrawn: Vec::new(),
                            flowspec_announced: Vec::new(),
                            flowspec_withdrawn: Vec::new(),
                            evpn_announced: Vec::new(),
                            evpn_withdrawn: Vec::new(),
                            validated_with: None,
                        });
                        drain_route_chunks(&mut manager);
                    }
                    manager.handle_update(RibUpdate::EndRouteRefresh {
                        peer,
                        session_id: sessions[idx],
                        afi,
                        safi,
                    });
                }
                9 => {
                    manager.handle_update(RibUpdate::PeerGracefulRestart {
                        peer,
                        session_id: sessions[idx],
                        restart_time: 120,
                        stale_routes_time: 360,
                        gr_families: MODEL_SCOPED.to_vec(),
                        peer_notification_gr: false,
                        peer_llgr_capable: true,
                        peer_llgr_families: MODEL_SCOPED
                            .iter()
                            .map(|&(afi, safi)| rustbgpd_wire::LlgrFamily {
                                afi,
                                safi,
                                forwarding_preserved: true,
                                stale_time: 120,
                            })
                            .collect(),
                        llgr_stale_time: 60,
                    });
                    active.remove(&peer.to_raw());
                    model.retain(|key, _| key.neighbor() != peer.to_raw());
                }
                10 => {
                    if active.contains(&peer.to_raw()) {
                        manager.sweep_gr_stale(peer);
                    }
                }
                11 => {
                    if active.contains(&peer.to_raw()) {
                        manager.sweep_llgr_stale(peer, &MODEL_SCOPED);
                    }
                }
                12 => {
                    let (afi, safi) =
                        MODEL_SCOPED[usize::try_from(model_rand(&mut rng, 4)).unwrap()];
                    manager.handle_update(RibUpdate::EndOfRib {
                        peer,
                        session_id: sessions[idx],
                        afi,
                        safi,
                    });
                }
                13 => {
                    manager.handle_update(RibUpdate::PeerDown {
                        peer,
                        session_id: sessions[idx],
                    });
                    active.remove(&peer.to_raw());
                    model.retain(|key, _| key.neighbor() != peer.to_raw());
                }
                _ => unreachable!(),
            }
            drain_route_chunks(&mut manager);
            drain_model_events(&mut bmp_rx, &mut model);
            let expected = model_expected(&manager, &active);
            max_expected = max_expected.max(expected.len());
            assert_eq!(
                model, expected,
                "seed {seed} after step {step} diverged from stored post-policy RIB"
            );
        }
        assert!(
            max_expected > 0,
            "model history must store and compare routes"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one seam test covers LLGR promotion, EoR resolution, and EoRR sweep"
)]
fn post_live_llgr_eor_and_eorr_seams_emit_exact_keys() {
    use std::collections::{BTreeMap, BTreeSet};

    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let addr = Ipv4Addr::new(192, 0, 2, 1);
    let mut active = BTreeSet::new();
    let mut model = BTreeMap::new();
    model_stage_and_up(&mut manager, peer, 1, &mut active);

    let prefix_a = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 0, 0), 24));
    let prefix_b = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 1, 0), 24));
    let route_a = model_unicast_route(prefix_a, addr, 4, 150, 0x0001_0000);
    let mut route_b = model_unicast_route(prefix_b, addr, 5, 150, 0x0001_0000);
    route_b.attributes = crate::attr_set::AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001])],
        }),
        PathAttribute::LocalPref(150),
        PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_NO_LLGR]),
    ]);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced: vec![route_a, route_b],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    drain_model_events(&mut bmp_rx, &mut model);
    assert_eq!(model, model_expected(&manager, &active));

    for prefix in [prefix_a, prefix_b] {
        manager.ribs.get_mut(&peer).unwrap().mark_prefix_stale(
            &prefix,
            true,
            None,
            &mut |_| {},
            &mut || {},
        );
    }
    let config = super::super::helpers::LlgrPeerConfig {
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 120,
        }],
        local_llgr_stale_time: 60,
        stale_routes_time: 360,
    };
    manager.enter_llgr_phase(peer, &[(Afi::Ipv4, Safi::Unicast)], &config, None);
    drain_route_chunks(&mut manager);
    drain_model_events(&mut bmp_rx, &mut model);
    assert_eq!(model, model_expected(&manager, &active));
    let promoted = model
        .get(&ModelKey::Unicast {
            neighbor: peer.to_raw(),
            prefix: prefix_a,
            path_id: 4,
        })
        .expect("promoted route announced");
    assert!(
        promoted
            .communities
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "LLGR promotion announcement carries LLGR_STALE"
    );
    assert!(
        !model.contains_key(&ModelKey::Unicast {
            neighbor: peer.to_raw(),
            prefix: prefix_b,
            path_id: 5,
        }),
        "NO_LLGR route withdrawn during promotion"
    );

    manager.sweep_llgr_stale(peer, &[(Afi::Ipv4, Safi::Unicast)]);
    drain_model_events(&mut bmp_rx, &mut model);
    assert_eq!(model, model_expected(&manager, &active));
    assert!(model.is_empty());

    // End-of-RIB stale resolution removes a path-id-bearing route exactly.
    let prefix_c = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 2, 0), 24));
    let route_c = model_unicast_route(prefix_c, addr, 6, 100, 0x0001_0000);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced: vec![route_c],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    drain_model_events(&mut bmp_rx, &mut model);
    assert_eq!(model, model_expected(&manager, &active));
    manager.ribs.get_mut(&peer).unwrap().mark_prefix_stale(
        &prefix_c,
        true,
        None,
        &mut |_| {},
        &mut || {},
    );
    manager
        .gr_peers
        .entry(peer)
        .or_default()
        .insert((Afi::Ipv4, Safi::Unicast));
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    drain_route_chunks(&mut manager);
    drain_model_events(&mut bmp_rx, &mut model);
    assert_eq!(model, model_expected(&manager, &active));
    assert!(model.is_empty());

    // Enhanced route refresh sweeps un-re-advertised path-id keys.
    let prefix_d = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 3, 0), 24));
    let route_d = model_unicast_route(prefix_d, addr, 7, 100, 0x0001_0000);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced: vec![route_d],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    drain_model_events(&mut bmp_rx, &mut model);
    assert_eq!(model, model_expected(&manager, &active));
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    drain_route_chunks(&mut manager);
    drain_model_events(&mut bmp_rx, &mut model);
    assert_eq!(model, model_expected(&manager, &active));
    assert!(model.is_empty());
}

#[test]
fn post_retention_page_work_stays_page_bounded_as_table_grows() {
    use crate::adj_rib_in::prefix_group_visits;
    use crate::manager::graceful_restart::{EndOfRibSweep, RetentionPages};

    fn max_page_visits(count: u16, with_bmp: bool) -> (usize, usize) {
        let (_tx, rx) = mpsc::channel(1);
        let (bmp_tx, _bmp_rx) = mpsc::channel(16);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut manager = if with_bmp {
            manager.with_bmp_in_post_tx(bmp_tx)
        } else {
            manager
        };
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
        let rib = manager
            .ribs
            .entry(peer)
            .or_insert_with(|| AdjRibIn::new(peer));
        for i in 0..count {
            let prefix = Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    u8::try_from(i >> 8).unwrap(),
                    u8::try_from(i & 0xff).unwrap(),
                    0,
                ),
                24,
            );
            rib.insert(crate::test_support::make_route(
                prefix,
                Ipv4Addr::new(192, 0, 2, 1),
            ));
        }
        rib.mark_stale((Afi::Ipv4, Safi::Unicast));
        manager.retention_page_rows = 4;
        let sweep = EndOfRibSweep {
            family: (Afi::Ipv4, Safi::Unicast),
            gr: true,
            llgr: false,
            expiry: false,
        };
        let mut work = RetentionPages::for_end_of_rib(sweep, true);
        let mut max_visits = 0usize;
        let mut pages = 0usize;
        loop {
            let _ = prefix_group_visits::take();
            let _ = manager.retention_page(peer, &mut work, &mut || {});
            max_visits = max_visits.max(prefix_group_visits::take());
            pages += 1;
            if work.done {
                break;
            }
        }
        (max_visits, pages)
    }

    let (small_max, small_pages) = max_page_visits(8, true);
    let (large_max, large_pages) = max_page_visits(64, true);
    let (plain_small, _) = max_page_visits(8, false);
    let (plain_large, _) = max_page_visits(64, false);
    assert!(
        small_max > 0,
        "the page walk must be counted (old whole-table walks add {small_pages} pages)"
    );
    assert_eq!(small_max, 5, "one page reads its rows plus the next prefix");
    assert_eq!(large_max, small_max, "8x table does not grow per-page work");
    assert_eq!(
        plain_small, small_max,
        "no collector: the same per-page walk without BMP keys"
    );
    assert_eq!(plain_large, large_max, "no collector: 8x table stays flat");
    assert!(
        large_pages > small_pages,
        "the larger table takes more pages"
    );
}

#[test]
fn post_dump_unicast_chunk_work_is_cursor_bounded() {
    use crate::adj_rib_in::prefix_group_visits;

    fn first_chunk(count: u16) -> (usize, usize) {
        let (mut manager, _bmp_rx, peer) = post_dump_manager();
        let rib = manager.ribs.get_mut(&peer).unwrap();
        for i in 0..count {
            let prefix = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(
                    10,
                    u8::try_from(i >> 8).unwrap(),
                    u8::try_from(i & 0xff).unwrap(),
                    0,
                ),
                24,
            ));
            let mut route = crate::test_support::make_route_with_path_id(prefix, 1);
            route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            rib.insert(route);
        }
        let (reply, mut reply_rx) = oneshot::channel();
        let _ = prefix_group_visits::take();
        manager.handle_query_bmp_in_post_dump(&[peer.to_raw()], &[1], None, reply);
        let chunk = reply_rx.try_recv().expect("post dump chunk");
        (chunk.messages.len(), prefix_group_visits::take())
    }

    let (small_messages, small_visits) = first_chunk(1_000);
    let (large_messages, large_visits) = first_chunk(8_000);
    assert_eq!(small_messages, BMP_DUMP_CHUNK_SIZE);
    assert_eq!(large_messages, BMP_DUMP_CHUNK_SIZE);
    assert_eq!(small_visits, BMP_DUMP_CHUNK_SIZE);
    assert_eq!(
        small_visits, large_visits,
        "8x table must not grow per-chunk dump work"
    );
}

#[test]
fn post_single_row_projection_reads_only_the_first_retained_path() {
    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let rib = manager.ribs.get_mut(&peer).unwrap();
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 70, 0, 0), 24));
    let mut vpn = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 1), 1, 1042, 100);
    for path_id in (1..=32).rev() {
        rib.insert(crate::test_support::make_route_with_path_id(
            prefix, path_id,
        ));
        vpn.path_id = path_id;
        rib.insert_vpn(vpn.clone());
    }
    AdjRibIn::take_path_visits();
    assert_eq!(rib.first_path_id(&prefix), Some(1));
    assert_eq!(rib.first_vpn_path_id(&vpn.nlri.key()), Some(1));
    assert_eq!(AdjRibIn::take_path_visits(), 2);
}

#[test]
fn post_dump_cursor_spans_many_paths_within_one_prefix() {
    let (mut manager, _bmp_rx, peer) = post_dump_manager();
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 70, 0, 0), 24));
    let rib = manager.ribs.get_mut(&peer).unwrap();
    for path_id in 1..=300u32 {
        let mut route = crate::test_support::make_route_with_path_id(prefix, path_id);
        route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        rib.insert(route);
    }
    AdjRibIn::take_path_visits();
    let (messages, requests) = drive_post_dump(&manager, &[peer.to_raw()]);
    assert_eq!(
        AdjRibIn::take_path_visits(),
        300,
        "no path may be revisited"
    );
    assert!(requests >= 2, "300 paths cross a 256-row chunk boundary");
    let mut path_ids = Vec::new();
    for message in &messages {
        let parsed = decode_post_pdu(&message.update_pdu, true, true);
        path_ids.extend(parsed.announced.iter().map(|entry| entry.path_id));
    }
    path_ids.sort_unstable();
    assert_eq!(path_ids, (1..=300u32).collect::<Vec<_>>());
}

#[test]
fn post_llgr_sweep_over_channel_capacity_signals_one_loss_and_builds_no_pdu() {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(4);
    let loss = Arc::new(tokio::sync::Notify::new());
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx)
        .with_bmp_in_post_loss(Arc::clone(&loss));
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
        peer,
        session_id: 1,
        connection_id: 1,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    manager.handle_update(registering_peer_up(peer, 1));
    let rib = manager
        .ribs
        .entry(peer)
        .or_insert_with(|| AdjRibIn::new(peer));
    for i in 0..5u8 {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 99, i, 0), 24));
        rib.insert(crate::test_support::make_route_with_path_id(prefix, 1));
        rib.mark_prefix_stale(&prefix, true, None, &mut |_| {}, &mut || {});
    }
    let config = super::super::helpers::LlgrPeerConfig {
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 120,
        }],
        local_llgr_stale_time: 60,
        stale_routes_time: 360,
    };
    let mut notified = std::pin::pin!(loss.notified());
    assert!(!notified.as_mut().enable(), "no loss before the sweep");
    manager.enter_llgr_phase(peer, &[(Afi::Ipv4, Safi::Unicast)], &config, None);
    assert!(
        notified.as_mut().enable(),
        "over-limit batch must signal one collector loss"
    );
    assert!(
        bmp_rx.try_recv().is_err(),
        "over-limit batch must not synthesize any PDU"
    );
}

/// A neighbor restarts without having kept its routes. Its retained table
/// leaves in pages before the RIB registers the new session, and the new
/// session's table starts only then, so nothing of it may be reported.
#[test]
fn post_routes_a_restart_ends_before_registration_stay_out_of_the_new_view() {
    for kept in [None, Some((Afi::Ipv6, Safi::Unicast))] {
        let (_tx, rx) = mpsc::channel(1);
        let (bmp_tx, mut bmp_rx) = mpsc::channel(4096);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_bmp_in_post_tx(bmp_tx);
        manager.retention_page_rows = 4;
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
        let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
        let up = |manager: &mut RibManager, session_id, kept: Vec<(Afi, Safi)>| {
            manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer,
                session_id,
                peer_restart_state: false,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: preserved(kept),
                peer_enhanced_refresh: false,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
            manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
                peer,
                session_id,
                connection_id: session_id,
                four_octet_as: true,
                add_path_receive_families: families.clone(),
                negotiated_families: ALL_BMP_FAMILIES.to_vec(),
            });
            manager.handle_update(registering_peer_up(peer, session_id));
        };
        up(&mut manager, 1, families.clone());
        let mut announced: Vec<_> = (0..20u8)
            .map(|i| {
                let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 60, i, 0), 24));
                crate::test_support::make_route_with_path_id(prefix, 7)
            })
            .collect();
        if kept.is_some() {
            let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:60::".parse().unwrap(), 48));
            announced.push(crate::test_support::make_route_with_path_id(prefix, 7));
        }
        manager.handle_update(RibUpdate::RoutesReceived {
            peer,
            session_id: 1,
            announced,
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer,
            session_id: 1,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: families.clone(),
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        while manager.source_departure.is_some() {
            manager.poll_source_departure_turn();
        }
        while bmp_rx.try_recv().is_ok() {}

        up(&mut manager, 2, kept.into_iter().collect());
        assert!(manager.source_departure.is_some(), "the table is paged");
        while manager.source_departure.is_some() {
            manager.poll_source_departure_turn();
        }
        let mut before_table = 0;
        while bmp_rx.try_recv().is_ok() {
            before_table += 1;
        }
        assert_eq!(before_table, 0, "kept {kept:?}");
        let (messages, _) = drive_post_dump(&manager, &[peer.to_raw()]);
        assert_eq!(messages.len(), 4 + usize::from(kept.is_some()));
    }
}

/// A neighbor keeps its routes over a restart but no longer sends Add-Path.
/// Its stored paths then share one row at the collector, and the end of the
/// old path must not take the fresh route out of that row.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one restart, with the table and the live rows of both families"
)]
fn post_restart_without_add_path_keeps_the_fresh_route() {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(4096);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let address = Ipv4Addr::new(192, 0, 2, 1);
    let peer = peer_v4(address);
    let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)];
    let up = |manager: &mut RibManager, session_id, add_path: Vec<(Afi, Safi)>| {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved(families.clone()),
            peer_enhanced_refresh: false,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
            peer,
            session_id,
            connection_id: session_id,
            four_octet_as: true,
            add_path_receive_families: add_path,
            negotiated_families: ALL_BMP_FAMILIES.to_vec(),
        });
        manager.handle_update(registering_peer_up(peer, session_id));
    };
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 80, 0, 0), 24));
    let store = |manager: &mut RibManager, path_id| {
        let rib = manager
            .ribs
            .entry(peer)
            .or_insert_with(|| AdjRibIn::new(peer));
        rib.insert(model_unicast_route(prefix, address, path_id, 100, path_id));
        rib.insert_vpn(model_vpn_route(
            ModelFamily::VpnV4,
            address,
            80,
            path_id,
            100,
            path_id,
        ));
    };
    // What the collector has for the unicast and the VPN row.
    let rows = |pdus: Vec<bytes::Bytes>| {
        let mut rows = [None, None];
        for pdu in pdus {
            let parsed = decode_post_pdu(&pdu, true, false);
            let mark = model_communities(&parsed.attributes).first().copied();
            if !parsed.withdrawn.is_empty() {
                rows[0] = None;
            }
            if !parsed.announced.is_empty() {
                rows[0] = mark;
            }
            for attribute in &parsed.attributes {
                match attribute {
                    PathAttribute::MpUnreachNlri(gone) if !gone.vpn_withdrawn.is_empty() => {
                        rows[1] = None;
                    }
                    PathAttribute::MpReachNlri(reach) if !reach.vpn_announced.is_empty() => {
                        rows[1] = mark;
                    }
                    _ => {}
                }
            }
        }
        rows
    };
    let dump = |manager: &RibManager| {
        let (messages, _) = drive_post_dump(manager, &[peer.to_raw()]);
        messages
            .into_iter()
            .map(|message| message.update_pdu)
            .collect::<Vec<_>>()
    };

    up(&mut manager, 1, families.clone());
    store(&mut manager, 7);
    store(&mut manager, 8);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 1,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: families.clone(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    up(&mut manager, 2, Vec::new());
    let table = dump(&manager);
    assert_eq!(
        table.len(),
        2 + 4,
        "one row for each prefix and four End-of-RIB"
    );
    assert_eq!(rows(table), [Some(7), Some(7)]);

    store(&mut manager, 0);
    assert_eq!(rows(dump(&manager)), [Some(0), Some(0)]);
    while bmp_rx.try_recv().is_ok() {}
    for (afi, safi) in families {
        manager.handle_update(RibUpdate::EndOfRib {
            peer,
            session_id: 2,
            afi,
            safi,
        });
    }
    let rib = &manager.ribs[&peer];
    assert_eq!(rib.iter_prefix(&prefix).count(), 1, "the old paths ended");
    assert_eq!(rib.iter_vpn().count(), 1, "the old VPN paths ended");
    let mut live = Vec::new();
    while let Ok(event) = bmp_rx.try_recv() {
        if let BmpEvent::RibInPostRouteMonitoring { update_pdu, .. } = event {
            live.push(update_pdu);
        }
    }
    assert!(!live.is_empty(), "the end of the old paths is reported");
    assert_eq!(rows(live), [Some(0), Some(0)]);
}

/// The per-peer header has the time a route was received (RFC 7854 section
/// 4.2), so a new table must not make an old route look new.
#[test]
fn post_rows_have_the_receive_time_of_their_route() {
    let (mut manager, mut bmp_rx, peer) = post_dump_manager();
    let address = Ipv4Addr::new(192, 0, 2, 1);
    let age = std::time::Duration::from_secs(3600);
    let received = Instant::now().checked_sub(age).expect("an hour of uptime");
    let mut route = model_vpn_route(ModelFamily::VpnV4, address, 90, 1, 100, 1);
    route.received_at = received;
    let key = route.key();
    manager.ribs.get_mut(&peer).unwrap().insert_vpn(route);
    manager.emit_bmp_in_post_changes(peer, &[], &[key]);
    let Ok(BmpEvent::RibInPostRouteMonitoring { timestamp, .. }) = bmp_rx.try_recv() else {
        panic!("no live row");
    };
    let (messages, _) = drive_post_dump(&manager, &[peer.to_raw()]);
    let row = messages
        .iter()
        .find(|message| message.update_pdu.len() > 40)
        .expect("a table row");
    for timestamp in [timestamp, row.timestamp] {
        let shown = timestamp.elapsed().unwrap();
        assert!(shown >= age && shown < age * 2, "shows an age of {shown:?}");
    }
}

/// A live and a replayed unicast announcement both predate the send. The
/// receive stamp is rounded down to the process's whole-second tick.
#[test]
fn post_unicast_rows_have_the_receive_time_of_their_route() {
    let (mut manager, mut bmp_rx, peer) = post_dump_manager();
    let address = Ipv4Addr::new(192, 0, 2, 1);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 90, 0, 0), 24));
    let route = model_unicast_route(prefix, address, 1, 100, 1);
    let received = route.received_at;
    manager.ribs.get_mut(&peer).unwrap().insert(route);
    let before = SystemTime::now();
    manager.emit_bmp_in_post_changes(peer, &[(prefix, 1)], &[]);
    let Ok(BmpEvent::RibInPostRouteMonitoring { timestamp, .. }) = bmp_rx.try_recv() else {
        panic!("no live row");
    };
    let (messages, _) = drive_post_dump(&manager, &[peer.to_raw()]);
    let earliest = before - received.elapsed();
    for stamp in [timestamp, messages[0].timestamp] {
        assert!(
            (earliest..before).contains(&stamp),
            "receive time {stamp:?} outside {earliest:?}..{before:?}"
        );
    }
}

/// A changed BMP source generation is swapped on the actor in order: the
/// reply follows installation, old taps stop receiving, new taps receive the
/// next changes, and turning both streams off synthesizes nothing.
#[tokio::test]
async fn set_bmp_sources_swaps_live_taps_and_orders_generations() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    tx.send(registering_peer_up(peer, 1)).await.unwrap();

    let (loc1_tx, mut loc1_rx) = mpsc::channel(64);
    let (post1_tx, mut post1_rx) = mpsc::channel(64);
    switch_sources(&tx, Some(loc1_tx), Some(post1_tx)).await;
    tx.send(RibUpdate::SetLiveBmpContext {
        peer,
        session_id: 1,
        connection_id: 11,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    })
    .await
    .unwrap();

    let route = |last: u8| {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 30, last, 0), 24));
        let mut route = crate::test_support::make_route_with_path_id(prefix, 5);
        route.peer = peer;
        route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        route
    };
    send_bmp_test_route(&tx, peer, 1, route(0)).await;
    let event = tokio::time::timeout(Duration::from_secs(2), post1_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let BmpEvent::RibInPostRouteMonitoring {
        neighbor,
        connection_id,
        update_pdu,
        ..
    } = event
    else {
        panic!("expected post RM, got {event:?}");
    };
    assert_eq!(neighbor, peer.to_raw());
    assert_eq!(connection_id, 11);
    assert_eq!(
        decode_post_pdu(&update_pdu, true, true).announced[0].path_id,
        5
    );
    let (pdu, _, _) = recv_loc_rib_rm(&mut loc1_rx).await;
    assert_eq!(
        decode_pdu(&pdu).announced[0].prefix,
        Ipv4Prefix::new(Ipv4Addr::new(10, 30, 0, 0), 24)
    );

    let (loc2_tx, mut loc2_rx) = mpsc::channel(64);
    let (post2_tx, mut post2_rx) = mpsc::channel(64);
    switch_sources(&tx, Some(loc2_tx), Some(post2_tx)).await;

    send_bmp_test_route(&tx, peer, 1, route(1)).await;
    let BmpEvent::RibInPostRouteMonitoring {
        connection_id,
        update_pdu,
        ..
    } = tokio::time::timeout(Duration::from_secs(2), post2_rx.recv())
        .await
        .unwrap()
        .unwrap()
    else {
        panic!("expected post RM on the new generation");
    };
    assert_eq!(connection_id, 11);
    assert_eq!(
        decode_post_pdu(&update_pdu, true, true).announced[0].path_id,
        5
    );
    let (pdu, _, _) = recv_loc_rib_rm(&mut loc2_rx).await;
    assert_eq!(
        decode_pdu(&pdu).announced[0].prefix,
        Ipv4Prefix::new(Ipv4Addr::new(10, 30, 1, 0), 24)
    );
    assert_no_bmp_event(&mut loc1_rx);
    assert_no_bmp_event(&mut post1_rx);

    switch_sources(&tx, None, None).await;
    send_bmp_test_route(&tx, peer, 1, route(2)).await;
    let _ = query_vpn_routes(&tx).await;
    assert_no_bmp_event(&mut loc2_rx);
    assert_no_bmp_event(&mut post2_rx);

    drop(tx);
    handle.await.unwrap();
}

/// An established session that started without post-policy BMP gains its
/// live framing through `SetLiveBmpContext`; unknown session identities never
/// overwrite it.
#[test]
fn live_bmp_context_streams_established_peer_and_ignores_unknown_session() {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    manager.handle_update(registering_peer_up(peer, 1));
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 40, 0, 0), 24));
    let mut route = crate::test_support::make_route_with_path_id(prefix, 7);
    route.peer = peer;
    route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    manager
        .ribs
        .entry(peer)
        .or_insert_with(|| AdjRibIn::new(peer))
        .insert(route);

    manager.emit_bmp_in_post_changes(peer, &[(prefix, 7)], &[]);
    assert_no_bmp_event(&mut bmp_rx);

    let context = |connection_id, families| crate::update::PeerBmpRibInPostContext {
        connection_id,
        four_octet_as: true,
        add_path_receive_families: families,
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    };
    manager.handle_update(RibUpdate::SetLiveBmpContext {
        peer,
        session_id: 1,
        connection_id: 21,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    assert_eq!(
        manager.bmp_in_post_peers.get(&peer),
        Some(&context(21, vec![(Afi::Ipv4, Safi::Unicast)]))
    );
    manager.emit_bmp_in_post_changes(peer, &[(prefix, 7)], &[]);
    let Ok(BmpEvent::RibInPostRouteMonitoring {
        neighbor,
        connection_id,
        update_pdu,
        ..
    }) = bmp_rx.try_recv()
    else {
        panic!("no live post row after live context");
    };
    assert_eq!(neighbor, peer.to_raw());
    assert_eq!(connection_id, 21);
    assert_eq!(
        decode_post_pdu(&update_pdu, true, true).announced[0].path_id,
        7
    );

    manager.handle_update(RibUpdate::SetLiveBmpContext {
        peer,
        session_id: 99,
        connection_id: 99,
        four_octet_as: false,
        add_path_receive_families: Vec::new(),
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    assert_eq!(
        manager.bmp_in_post_peers.get(&peer),
        Some(&context(21, vec![(Afi::Ipv4, Safi::Unicast)]))
    );
    manager.emit_bmp_in_post_changes(peer, &[(prefix, 7)], &[]);
    let Ok(BmpEvent::RibInPostRouteMonitoring { connection_id, .. }) = bmp_rx.try_recv() else {
        panic!("live context must survive an unknown session");
    };
    assert_eq!(connection_id, 21);
}

/// A live context for a displaced collision session updates only that
/// session's record; the active successor keeps its own framing and a
/// failback restores the survivor's latest context.
#[test]
fn live_bmp_context_updates_displaced_session_without_replacing_successor() {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, _bmp_rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let (first_tx, _first_rx) = mpsc::channel(64);
    let (second_tx, _second_rx) = mpsc::channel(64);
    manager.handle_update(registration_with_sender(peer, 1, first_tx));
    manager.handle_update(registration_with_sender(peer, 2, second_tx));
    assert!(manager.bmp_in_post_peers.is_empty());

    let set_live = |manager: &mut RibManager, session_id, connection_id| {
        manager.handle_update(RibUpdate::SetLiveBmpContext {
            peer,
            session_id,
            connection_id,
            four_octet_as: true,
            add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
            negotiated_families: ALL_BMP_FAMILIES.to_vec(),
        });
    };
    set_live(&mut manager, 1, 21);
    assert!(
        manager.bmp_in_post_peers.is_empty(),
        "a displaced session must not publish over the active successor"
    );
    set_live(&mut manager, 2, 31);
    assert_eq!(
        manager
            .bmp_in_post_peers
            .get(&peer)
            .map(|c| c.connection_id),
        Some(31)
    );
    set_live(&mut manager, 1, 41);
    assert_eq!(
        manager
            .bmp_in_post_peers
            .get(&peer)
            .map(|c| c.connection_id),
        Some(31)
    );

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    });
    assert_eq!(
        manager
            .bmp_in_post_peers
            .get(&peer)
            .map(|c| c.connection_id),
        Some(41),
        "collision failback must restore the survivor's live context"
    );
    set_live(&mut manager, 2, 51);
    assert_eq!(
        manager
            .bmp_in_post_peers
            .get(&peer)
            .map(|c| c.connection_id),
        Some(41),
        "a retired session's late context must be ignored"
    );
}

/// Removing the post-policy source releases every framing context. A later
/// enable starts without framing until the established session supplies a
/// fresh live context, so disabled deployments retain nothing.
#[test]
fn removing_post_bmp_source_releases_framing_and_reenable_needs_live_context() {
    let (_tx, rx) = mpsc::channel(1);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_bmp_in_post_tx(bmp_tx);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    manager.handle_update(registering_peer_up(peer, 1));
    manager.handle_update(RibUpdate::SetLiveBmpContext {
        peer,
        session_id: 1,
        connection_id: 21,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    let peer2 = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
        peer: peer2,
        session_id: 5,
        connection_id: 6,
        four_octet_as: true,
        add_path_receive_families: Vec::new(),
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    assert!(manager.bmp_in_post_peers.contains_key(&peer));
    assert!(
        manager
            .pending_peer_bmp_in_post_context
            .contains_key(&(peer2, 5))
    );

    manager.handle_set_bmp_sources(None, None);
    assert!(manager.bmp_in_post_tx.is_none());
    assert!(!manager.bmp_in_post_wanted());
    assert!(manager.bmp_in_post_peers.is_empty());
    assert!(manager.pending_peer_bmp_in_post_context.is_empty());
    assert!(manager.live_sessions.get(&peer).is_some_and(|sessions| {
        sessions
            .iter()
            .all(|record| record.bmp_in_post_context.is_none())
    }));

    // Late live or staged framing after deactivation must not resurrect
    // contexts, including one whose PeerUp follows.
    manager.handle_update(RibUpdate::SetLiveBmpContext {
        peer,
        session_id: 1,
        connection_id: 23,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    manager.handle_update(RibUpdate::SetPeerBmpRibInPostContext {
        peer: peer2,
        session_id: 6,
        connection_id: 7,
        four_octet_as: true,
        add_path_receive_families: Vec::new(),
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    manager.handle_update(registering_peer_up(peer2, 6));
    assert!(manager.bmp_in_post_peers.is_empty());
    assert!(manager.pending_peer_bmp_in_post_context.is_empty());
    assert!(manager.live_sessions.get(&peer).is_some_and(|sessions| {
        sessions
            .iter()
            .all(|record| record.bmp_in_post_context.is_none())
    }));
    assert!(manager.live_sessions.get(&peer2).is_some_and(|sessions| {
        sessions
            .iter()
            .all(|record| record.bmp_in_post_context.is_none())
    }));

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 0, 0), 24));
    let mut route = crate::test_support::make_route_with_path_id(prefix, 7);
    route.peer = peer;
    route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    manager
        .ribs
        .entry(peer)
        .or_insert_with(|| AdjRibIn::new(peer))
        .insert(route);
    manager.emit_bmp_in_post_changes(peer, &[(prefix, 7)], &[]);
    assert_no_bmp_event(&mut bmp_rx);

    let (sender, mut resumed) = mpsc::channel(64);
    manager.handle_set_bmp_sources(None, Some((sender, Arc::default())));
    manager.emit_bmp_in_post_changes(peer, &[(prefix, 7)], &[]);
    assert_no_bmp_event(&mut resumed);

    manager.handle_update(RibUpdate::SetLiveBmpContext {
        peer,
        session_id: 1,
        connection_id: 22,
        four_octet_as: true,
        add_path_receive_families: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_families: ALL_BMP_FAMILIES.to_vec(),
    });
    manager.emit_bmp_in_post_changes(peer, &[(prefix, 7)], &[]);
    let Ok(BmpEvent::RibInPostRouteMonitoring { connection_id, .. }) = resumed.try_recv() else {
        panic!("re-established live context must resume the stream");
    };
    assert_eq!(connection_id, 22);
    assert_no_bmp_event(&mut bmp_rx);
}

fn assert_no_bmp_event(rx: &mut mpsc::Receiver<BmpEvent>) {
    match rx.try_recv() {
        Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {}
        other => panic!("unexpected BMP event: {other:?}"),
    }
}

async fn send_bmp_test_route(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
    route: crate::route::Route,
) {
    tx.send(RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced: vec![route],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
}

async fn switch_sources(
    tx: &mpsc::Sender<RibUpdate>,
    loc: Option<mpsc::Sender<BmpEvent>>,
    post: Option<mpsc::Sender<BmpEvent>>,
) {
    let (reply, ack) = oneshot::channel();
    tx.send(RibUpdate::SetBmpSources {
        loc_rib: loc.map(|sender| (sender, Arc::default())),
        rib_in_post: post.map(|sender| (sender, Arc::default())),
        reply,
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), ack)
        .await
        .unwrap()
        .unwrap();
}

fn numbered_prefix(i: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0A00_0000 + (i << 8)), 24)
}

fn loc_rib_with(routes: u32) -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    install_bests(&mut manager, 0..routes);
    manager
}

fn install_bests(manager: &mut RibManager, routes: std::ops::Range<u32>) {
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    for i in routes {
        let route = make_route_with_lp(numbered_prefix(i), peer, 100);
        manager
            .loc_rib
            .recompute(Prefix::V4(numbered_prefix(i)), std::iter::once(&route));
    }
}

fn loc_rib_chunk(
    manager: &RibManager,
    cursor: Option<BmpDumpCursor>,
    started_at: Instant,
) -> rustbgpd_bmp::BmpDumpChunk {
    let (reply, mut reply_rx) = oneshot::channel();
    manager.handle_query_bmp_loc_rib_dump(cursor, started_at, reply);
    reply_rx.try_recv().expect("Loc-RIB dump chunk")
}

/// A dump reads each key of the table once, so the keys read per row do not
/// grow with the table. No chunk reads more than one part of it.
#[test]
fn loc_rib_dump_reads_each_key_once_at_any_table_size() {
    for routes in [1_000_u32, 10_000, 100_000] {
        let manager = loc_rib_with(routes);
        let started_at = Instant::now()
            .checked_add(Duration::from_secs(1))
            .expect("an instant after now");
        let (mut cursor, mut rows, mut reads, mut most) = (None, 0, 0, 0);
        loop {
            let (chunk, work) = crate::manager::grouped_move_work::measured(|| {
                loc_rib_chunk(&manager, cursor.take(), started_at)
            });
            let read = work.total("best route iter visits");
            reads += read;
            most = most.max(read);
            rows += dumped_unicast_prefixes(&chunk.messages).len();
            cursor = chunk.next;
            if cursor.is_none() {
                break;
            }
        }
        let routes = routes as usize;
        assert_eq!((rows, reads), (routes, routes), "rows sent, keys read");
        assert!(most <= crate::fast_hash::SHARD_SPLIT_AT, "{most} keys");
    }
}

/// The table can split or grow between two chunks. Every route from before the
/// dump is still sent once.
#[test]
fn loc_rib_dump_survives_a_table_that_splits_and_grows() {
    let split = u32::try_from(crate::fast_hash::SHARD_SPLIT_AT).unwrap();
    for (before, added) in [(split - 300, 600), (split + 300, 4 * split)] {
        for chunks_first in [1, 3] {
            let mut manager = loc_rib_with(before);
            let started_at = Instant::now();
            let (mut cursor, mut sent, mut chunks) = (None, Vec::new(), 0);
            loop {
                let chunk = loc_rib_chunk(&manager, cursor.take(), started_at);
                sent.extend(dumped_unicast_prefixes(&chunk.messages));
                chunks += 1;
                if chunks == chunks_first {
                    std::thread::sleep(Duration::from_millis(2));
                    install_bests(&mut manager, before..before + added);
                }
                cursor = chunk.next;
                if cursor.is_none() {
                    break;
                }
            }
            sent.sort_unstable();
            let old: Vec<_> = (0..before).map(numbered_prefix).collect();
            assert!(sent == old, "{} rows of {before}", sent.len());
        }
    }
}

/// What a collector has from its current connection.
#[derive(Default)]
struct CollectorView {
    connections: usize,
    markers: usize,
    /// Changes that came before the End-of-RIB markers of any connection.
    early_changes: usize,
    table: BTreeMap<Ipv4Prefix, u32>,
}

/// A collector that reads at a random pace, closes some connections, and
/// connects again whenever its connection ends.
async fn model_collector(
    collector_id: usize,
    control: mpsc::Sender<rustbgpd_bmp::BmpControlEvent>,
    view: std::sync::Arc<std::sync::Mutex<CollectorView>>,
    steady: std::sync::Arc<std::sync::atomic::AtomicBool>,
    mut seed: u64,
) {
    use rustbgpd_bmp::BmpControlEvent as Control;
    let collector_addr = "192.0.2.9:1790".parse().unwrap();
    let steady = || steady.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        let size = [16, 64, 512, 4096][usize::try_from(model_rand(&mut seed, 4)).unwrap()];
        let (sender, mut rows) = mpsc::channel(size);
        let (reply, bootstrap) = oneshot::channel();
        let connected = Control::CollectorConnected {
            collector_id,
            collector_addr,
            sender,
            bootstrap: reply,
        };
        if control.send(connected).await.is_err() {
            return;
        }
        let Ok(bootstrap) = bootstrap.await else {
            return;
        };
        let generation = bootstrap.generation;
        {
            let mut view = view.lock().unwrap();
            let (connections, early_changes) = (view.connections + 1, view.early_changes);
            *view = CollectorView {
                connections,
                early_changes,
                ..CollectorView::default()
            };
        }
        let done = Control::CollectorBootstrapComplete {
            collector_id,
            generation,
        };
        let _ = control.send(done).await;
        let mut left = 200 + model_rand(&mut seed, 6_000);
        while let Some(message) = rows.recv().await {
            {
                let mut view = view.lock().unwrap();
                let pdu = decode_pdu(&message.slice(48..));
                if pdu.announced.is_empty() && pdu.withdrawn.is_empty() {
                    view.markers += 1;
                }
                for row in &pdu.withdrawn {
                    view.table.remove(&row.prefix);
                    view.early_changes += usize::from(view.markers == 0);
                }
                for row in &pdu.announced {
                    let preference = pdu.attributes.iter().find_map(|attribute| match attribute {
                        PathAttribute::LocalPref(value) => Some(*value),
                        _ => None,
                    });
                    view.table.insert(row.prefix, preference.unwrap());
                }
            }
            if model_rand(&mut seed, 8) == 0 {
                tokio::task::yield_now().await;
            }
            left = left.saturating_sub(1);
            if left == 0 && !steady() {
                break;
            }
        }
        drop(rows);
        let gone = Control::CollectorDisconnected {
            collector_id,
            collector_addr,
            generation,
        };
        let _ = control.send(gone).await;
        tokio::task::yield_now().await;
    }
}

/// Random changes and withdrawals while two collectors connect, lose their
/// connections and read at their own pace, also during each other's table. At
/// the end both have the Loc-RIB.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one history: managers, collector, changes, comparison"
)]
async fn loc_rib_collector_table_equals_the_loc_rib_after_random_histories() {
    use rustbgpd_bmp::{BmpManager, BmpMonitorFilter, BmpVersion};
    let split = u32::try_from(crate::fast_hash::SHARD_SPLIT_AT).unwrap();
    let (mut early, mut connections, mut overlaps) = (0, 0, 0);
    for (seed, size) in [
        (3, 300),
        (14, 900),
        (15, 2_500),
        (92, 5_000),
        (65, split - 200),
    ] {
        let mut random = seed;
        let (tx, rx) = mpsc::channel(4);
        let (query_tx, query_rx) = mpsc::channel(4);
        let (bmp_tx, bmp_rx) = mpsc::channel(4096);
        let (control_tx, control_rx) = mpsc::channel(4);
        let (dump_tx, mut dump_rx) = mpsc::channel::<rustbgpd_bmp::BmpDumpRequest>(8);
        let router_id = Ipv4Addr::new(192, 0, 2, 1);
        let filter = BmpMonitorFilter {
            loc_rib: true,
            ..BmpMonitorFilter::default()
        };
        let bmp = BmpManager::new(
            bmp_rx,
            control_rx,
            vec![("192.0.2.9:1790".parse().unwrap(), filter, BmpVersion::V3); 2],
            BgpMetrics::new(),
        )
        .with_loc_rib(
            rustbgpd_bmp::BmpLocRibConfig {
                local_asn: 65001,
                router_id,
                open_pdu: crate::bmp_sync::loc_rib_open_pdu(65001, router_id),
            },
            dump_tx,
        );
        let manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
            .with_bmp_tx(bmp_tx)
            .with_bmp_loc_rib_loss(bmp.loc_rib_loss_signal());
        let rib = tokio::spawn(manager.run());
        let bmp = tokio::spawn(bmp.run());
        let bridge = tokio::spawn(async move {
            let mut random = seed;
            while let Some(request) = dump_rx.recv().await {
                let (reply, chunk) = oneshot::channel();
                let query = RibUpdate::QueryBmpLocRibDump {
                    cursor: request.cursor,
                    started_at: request.started_at,
                    reply,
                };
                if query_tx.send(query).await.is_err() {
                    break;
                }
                // Routes can change between the read and the delivery.
                let chunk = chunk.await.unwrap();
                for _ in 0..model_rand(&mut random, 30) {
                    tokio::task::yield_now().await;
                }
                let _ = request.reply.send(chunk);
            }
        });

        let peer = Ipv4Addr::new(10, 0, 0, 1);
        tx.send(registering_peer_up(peer_v4(peer), 0))
            .await
            .unwrap();
        let change = async |announced: Vec<(u32, u32)>, withdrawn: Vec<u32>| {
            let update = RibUpdate::RoutesReceived {
                peer: peer_v4(peer),
                session_id: 0,
                announced: announced
                    .iter()
                    .map(|&(i, lp)| make_route_with_lp(numbered_prefix(i), peer, lp))
                    .collect(),
                withdrawn: withdrawn
                    .iter()
                    .map(|&i| (Prefix::V4(numbered_prefix(i)), 0))
                    .collect(),
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            };
            tx.send(update).await.unwrap();
        };
        let mut expected: BTreeMap<Ipv4Prefix, u32> =
            (0..size).map(|i| (numbered_prefix(i), 100)).collect();
        change((0..size).map(|i| (i, 100)).collect(), vec![]).await;

        let views: [std::sync::Arc<std::sync::Mutex<CollectorView>>; 2] = Default::default();
        let steady = std::sync::Arc::<std::sync::atomic::AtomicBool>::default();
        let collectors = [0, 1].map(|id| {
            tokio::spawn(model_collector(
                id,
                control_tx.clone(),
                views[id].clone(),
                steady.clone(),
                seed + id as u64,
            ))
        });
        for step in 0..600_u32 {
            // A route changes once per UPDATE. Later steps also add routes, so
            // the largest table splits while a dump reads it.
            let space = u64::from(size + step);
            let (mut announced, mut withdrawn) = (BTreeMap::new(), Vec::new());
            for _ in 0..=model_rand(&mut random, 30) {
                let i = u32::try_from(model_rand(&mut random, space)).unwrap();
                let preference = 101 + step;
                if announced.contains_key(&i) || withdrawn.contains(&i) {
                    continue;
                }
                if model_rand(&mut random, 3) == 0 {
                    withdrawn.push(i);
                    expected.remove(&numbered_prefix(i));
                } else {
                    announced.insert(i, preference);
                    expected.insert(numbered_prefix(i), preference);
                }
            }
            change(announced.into_iter().collect(), withdrawn).await;
            for _ in 0..model_rand(&mut random, 12) {
                tokio::task::yield_now().await;
            }
            overlaps += usize::from(views.iter().all(|view| {
                let view = view.lock().unwrap();
                view.markers == 0 && !view.table.is_empty()
            }));
        }
        steady.store(true, std::sync::atomic::Ordering::Relaxed);
        let equal = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let equal = views.iter().all(|view| {
                    let view = view.lock().unwrap();
                    view.markers == crate::bmp_sync::LOC_RIB_FAMILIES.len()
                        && view.table == expected
                });
                if equal {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        for view in &views {
            let view = view.lock().unwrap();
            early += view.early_changes;
            connections += view.connections;
            let wrong: Vec<_> = (view.table.iter())
                .filter(|(prefix, value)| expected.get(prefix) != Some(value))
                .take(5)
                .collect();
            assert!(
                equal.is_ok(),
                "seed {seed}: {} rows of {}, {} markers, wrong {wrong:?}",
                view.table.len(),
                expected.len(),
                view.markers
            );
        }
        for collector in &collectors {
            collector.abort();
        }
        drop((tx, control_tx));
        rib.await.unwrap();
        bmp.abort();
        bridge.abort();
    }
    // The histories must have had what they are for.
    assert!(early > 100, "{early} withdrawals during a dump");
    assert!(connections > 20, "{connections} connections");
    assert!(
        overlaps > 100,
        "{overlaps} steps with two tables in progress"
    );
}
