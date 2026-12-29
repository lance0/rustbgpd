//! RFC 9069 Loc-RIB BMP tap tests: recompute-commit emissions,
//! VPN best-change emission, the collector-connect table dump, and
//! install-time timestamps.

use crate::test_support::peer_v4;
use std::time::SystemTime;

use rustbgpd_bmp::{BmpDumpCursor, BmpEvent, BmpPathStatus, tlv as bmp_tlv};
use rustbgpd_wire::{COMMUNITY_LLGR_STALE, UpdateMessage};

use super::*;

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
    started_at: SystemTime,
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
    assert!(!unicast.is_stale && !unicast.is_llgr_stale);
    assert!(!vpn.is_stale && !vpn.is_llgr_stale);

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

    let (messages, _) = drive_loc_rib_dump_from(&tx, None, SystemTime::now()).await;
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
    let started_at = SystemTime::now();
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

    let dump_started = SystemTime::now();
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
            *timestamp < dump_started - Duration::from_millis(900),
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

/// LAN-193: dump timestamps are the STORED wall-clock Loc-RIB install
/// time — byte-identical to the live tap's emission timestamp for the
/// same install — not a reconstruction from the monotonic clock at
/// dump time (which skews if NTP steps the wall clock between install
/// and dump).
#[tokio::test]
async fn dump_timestamps_equal_stored_install_time() {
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

    // Let wall time move on so an "== now at dump time" implementation
    // could not accidentally pass.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (messages, _) = drive_loc_rib_dump_from(&tx, None, SystemTime::now()).await;
    let (route_msgs, _) = messages.split_at(2);
    for (pdu, timestamp, _) in route_msgs {
        let parsed = decode_pdu(pdu);
        let is_vpn = parsed
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::MpReachNlri(mp) if !mp.vpn_announced.is_empty()));
        let expected = if is_vpn { vpn_live_ts } else { unicast_live_ts };
        assert_eq!(
            *timestamp, expected,
            "dump timestamp must be the exact stored install stamp the live \
             emission carried, not a monotonic-clock reconstruction"
        );
    }

    drop(tx);
    handle.await.unwrap();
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

    let (messages, requests) = drive_loc_rib_dump_from(&tx, None, SystemTime::now()).await;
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
/// inserted mid-dump stays off the dump whether its key sorts behind
/// or ahead of the cursor (post-`started_at` installs are live-stream
/// territory, held back until End-of-RIB — LAN-885), and a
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
    // Ascending insertion order == cursor (key) order for these prefixes.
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

    // First chunk by hand (the forwarder's opening request): exactly
    // the chunk-size smallest prefixes, with a resume cursor.
    let dump_started = SystemTime::now();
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

    // Mutate the table between chunk requests: one post-start prefix
    // sorting before the cursor and one after (the dump must skip
    // both — they belong to the held-back live stream), and withdraw
    // a not-yet-dumped prefix.
    let low = Ipv4Prefix::new(Ipv4Addr::new(1, 0, 0, 0), 24);
    let high = Ipv4Prefix::new(Ipv4Addr::new(240, 0, 0, 0), 24);
    let withdrawn_mid = prefixes[BMP_DUMP_CHUNK_SIZE + 10];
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
        "post-start insertion is live-stream territory regardless of \
         which side of the cursor its key sorts on (LAN-885)"
    );

    drop(tx);
    handle.await.unwrap();
}

/// LAN-885 dump/live boundary: a Loc-RIB mutation admitted after the
/// collector's generation started must never be emitted as dump
/// content, even when its key sorts ahead of the cursor — the BMP
/// manager holds its live delta back for post-End-of-RIB replay, and
/// the walker emitting it would put a post-generation-start update on
/// the wire before the dump's `EoR` (the red 2026-08-04 IRR receipt).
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
    let dump_started = SystemTime::now();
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

    // Post-start churn, all sorting ahead of the cursor: a fresh
    // prefix, a replace (changed local-pref refreshes the stored
    // install time) of a route the dump has not reached yet, and a
    // fresh VPN route ahead of the (not yet started) VPN phase.
    let fresh = Ipv4Prefix::new(Ipv4Addr::new(240, 0, 0, 0), 24);
    let replaced = prefixes[BMP_DUMP_CHUNK_SIZE + 4];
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
