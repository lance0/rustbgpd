use super::*;
use crate::PeerId;
use crate::test_support::peer_v4;
use rustbgpd_wire::RouteRefreshSubtype;

fn orf_permit(seq: u32, min: u8, max: u8, p: Ipv4Prefix) -> AddressPrefixOrf {
    AddressPrefixOrf {
        action: OrfAction::Add,
        match_: OrfMatch::Permit,
        sequence: seq,
        min_len: min,
        max_len: max,
        prefix: Some(Prefix::V4(p)),
    }
}

fn orf_deny(seq: u32, min: u8, max: u8, p: Ipv4Prefix) -> AddressPrefixOrf {
    AddressPrefixOrf {
        action: OrfAction::Add,
        match_: OrfMatch::Deny,
        sequence: seq,
        min_len: min,
        max_len: max,
        prefix: Some(Prefix::V4(p)),
    }
}

async fn send_peer_orf(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    when: WhenToRefresh,
    entries: Vec<AddressPrefixOrf>,
) {
    let (rtx, rrx) = oneshot::channel();
    tx.send(RibUpdate::PeerOrfUpdate {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when,
        groups: vec![entries],
        reply: rtx,
    })
    .await
    .unwrap();
    rrx.await.unwrap().unwrap();
}

/// Drain outbound updates until `count` prefixes have been announced.
async fn collect_announced(
    out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    count: usize,
) -> Vec<Prefix> {
    let mut prefixes = Vec::new();
    while prefixes.len() < count {
        let u = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("outbound update should arrive")
            .expect("outbound channel open");
        prefixes.extend(u.announce.iter().map(|r| r.prefix));
    }
    prefixes
}

/// Drain outbound updates until `prefix` has been announced.
async fn collect_until_announced(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>, prefix: Prefix) {
    let deadline = Duration::from_secs(5);
    let result = tokio::time::timeout(deadline, async {
        loop {
            let u = out_rx
                .recv()
                .await
                .map(delivered)
                .expect("outbound channel open");
            if u.announce.iter().any(|route| route.prefix == prefix) {
                break;
            }
        }
    })
    .await;
    assert!(
        result.is_ok(),
        "expected {prefix:?} to be announced within {deadline:?}"
    );
}

/// Set up a manager with two routes (10/8, 192.168/16) in the Loc-RIB and a
/// gated ORF-receive target peer; returns the tx, the target peer, and the
/// target's outbound receiver after draining the (route-less) initial `EoR`.
async fn orf_setup() -> (
    mpsc::Sender<RibUpdate>,
    tokio::task::JoinHandle<()>,
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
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

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // RFC 5291 §6 gate: the initial dump must advertise no routes for the
    // gated family — only the EoR marker.
    let initial = fixture_update(out_rx.recv()).await;
    assert!(
        initial.announce.is_empty(),
        "gated family must not advertise routes initially, got {}",
        initial.announce.len()
    );
    assert!(
        !initial.end_of_rib.is_empty(),
        "EoR still sent for gated family"
    );

    (tx, handle, target, out_rx)
}

#[tokio::test]
async fn orf_gate_lifts_and_floods_filtered_table() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;

    // Permit everything (0/0 le 32) ⇒ gate lifts, both routes flood.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )],
    )
    .await;
    let announced = collect_announced(&mut out_rx, 2).await;
    assert!(announced.contains(&Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))));
    assert!(announced.contains(&Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(192, 168, 0, 0),
        16
    ))));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn orf_filter_constrains_advertised_set() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;

    // Permit only 10/8 (le 32); 192.168/16 is not covered ⇒ implicit deny.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        )],
    )
    .await;
    let announced = collect_announced(&mut out_rx, 1).await;
    assert_eq!(
        announced,
        vec![Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))]
    );
    // No further announce: 192.168/16 must stay filtered out.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "192.168/16 must not be advertised under a 10/8-only ORF"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn orf_capacity_rejection_keeps_filter_for_a_later_plain_refresh() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;
    let cap = u32::try_from(crate::orf::MAX_ORF_ENTRIES).unwrap();
    let permitted = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let denied = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16);
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        (0..cap)
            .map(|seq| orf_permit(seq, 0, 32, permitted))
            .collect(),
    )
    .await;
    assert_eq!(
        collect_announced(&mut out_rx, 1).await,
        vec![Prefix::V4(permitted)]
    );

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::PeerOrfUpdate {
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![
            orf_permit(0, 0, 32, denied),
            orf_permit(cap, 0, 32, denied),
        ]],
        reply,
    })
    .await
    .unwrap();
    assert!(response.await.unwrap().is_err());
    // A subsequent plain refresh from the peer uses the retained filter.
    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: target,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    assert_eq!(
        collect_announced(&mut out_rx, 1).await,
        vec![Prefix::V4(permitted)]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "rejected replacement must not advertise the previously denied route"
    );
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn orf_immediate_withdraws_now_denied_prefix() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;

    // Gate-lift with permit-all → both advertised.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )],
    )
    .await;
    let _ = collect_announced(&mut out_rx, 2).await;

    // Now tighten: permit only 10/8 (IMMEDIATE) → 192.168/16 must be withdrawn.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        )],
    )
    .await;
    let mut withdrawn = Vec::new();
    while withdrawn.is_empty() {
        let u = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("withdraw should arrive")
            .unwrap();
        withdrawn.extend(u.unicast_withdrawals().map(|(p, _)| *p));
    }
    assert!(withdrawn.contains(&Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(192, 168, 0, 0),
        16
    ))));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn orf_defer_then_plain_refresh_withdraws_now_denied_prefix() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;

    // Gate-lift with permit-all → both advertised.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )],
    )
    .await;
    let _ = collect_announced(&mut out_rx, 2).await;

    // Install a deferred filter that keeps 10/8 and denies everything else.
    // DEFER itself must not sweep.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Defer,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        )],
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "DEFER must not sweep already-advertised routes"
    );

    // A later plain ROUTE-REFRESH is the deferred sweep point: permitted routes
    // are re-advertised and previously-advertised routes denied by the installed
    // ORF must be explicitly withdrawn.
    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let denied = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16));
    let mut withdrawn = Vec::new();
    while withdrawn.is_empty() {
        let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .expect("refresh response should arrive")
            .expect("outbound channel open");
        withdrawn.extend(update.unicast_withdrawals().map(|(p, _)| *p));
    }
    assert!(
        withdrawn.contains(&denied),
        "plain refresh after deferred ORF must withdraw the denied prefix"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn orf_unknown_when_resets_filter_and_sweeps() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;

    // First install a restrictive ORF that permits only 10/8, proving the
    // 192.168/16 route is currently suppressed.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        )],
    )
    .await;
    let announced = collect_announced(&mut out_rx, 1).await;
    assert_eq!(
        announced,
        vec![Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "192.168/16 must be suppressed before the malformed ORF control update"
    );

    // RFC 5291 only defines IMMEDIATE and DEFER. An unknown timing value must
    // not silently install the peer's entries as deferred state; reset the
    // negotiated ORF list and force a safe resync.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Unknown(0x7f),
        vec![orf_deny(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )],
    )
    .await;
    collect_until_announced(
        &mut out_rx,
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16)),
    )
    .await;

    drop(tx);
    handle.await.unwrap();
}

/// A manager with `peer` registered for outbound updates and nothing else.
fn manager_with_outbound_peer(peer: PeerId) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let (out_tx, out_rx) = mpsc::channel(1);
    manager.outbound_peers.insert(peer, out_tx);
    (manager, out_rx)
}

/// A well-formed ORF entry whose max length is below its own prefix length
/// (`10/8 le 4`) can never match. It must stay installed — rejecting it would
/// flush the list and fail open to permit-all — and be reported once per
/// apply with the peer, family, and the impossible window.
#[tokio::test]
async fn orf_unmatchable_entry_is_installed_and_warned() {
    use std::sync::{Arc as StdArc, Mutex};

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let entry = orf_permit(2, 0, 4, Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
    let (mut manager, _out_rx) = manager_with_outbound_peer(peer);
    let captured = StdArc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: StdArc::clone(&captured),
    };
    tracing::subscriber::with_default(subscriber, || {
        // Sibling tests drive the same callsite through `manager.run()` on
        // tokio workers with no subscriber; whichever thread registers the
        // callsite first caches its interest process-wide. Warm it on a
        // throwaway manager, then re-register against this subscriber.
        let (mut warm, _warm_rx) = manager_with_outbound_peer(peer);
        let (warm_reply, _) = oneshot::channel();
        warm.handle_peer_orf_update(
            peer,
            Afi::Ipv4,
            Safi::Unicast,
            WhenToRefresh::Defer,
            &[vec![entry]],
            warm_reply,
        );
        tracing::callsite::rebuild_interest_cache();
        captured.lock().unwrap().clear();

        let (reply, _) = oneshot::channel();
        manager.handle_peer_orf_update(
            peer,
            Afi::Ipv4,
            Safi::Unicast,
            WhenToRefresh::Defer,
            &[vec![entry]],
            reply,
        );
    });

    let filter = manager
        .peer_orf_filters
        .get(&peer)
        .and_then(|by_family| by_family.get(&(Afi::Ipv4, Safi::Unicast)))
        .expect("unmatchable entry stays installed");
    assert!(
        !filter.permits(&Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
        "installed entry never matches, so the non-empty list denies"
    );

    let events = captured.lock().unwrap();
    let warned: Vec<&CapturedFields> = events
        .iter()
        .filter(|fields| {
            fields
                .0
                .get("message")
                .is_some_and(|message| message.contains("can never match"))
        })
        .collect();
    assert_eq!(warned.len(), 1, "exactly one warning per apply: {events:?}");
    let fields = &warned[0].0;
    assert_eq!(fields.get("peer").map(String::as_str), Some("10.0.0.2"));
    assert_eq!(
        fields.get("family").map(String::as_str),
        Some("(Ipv4, Unicast)")
    );
    assert_eq!(
        fields.get("examples").map(String::as_str),
        Some(r#"["10.0.0.0/8 min 0 max 4"]"#)
    );
    assert!(
        !events.iter().any(|fields| fields
            .0
            .get("message")
            .is_some_and(|message| message.contains("malformed ORF entry"))),
        "unmatchable is not malformed: the list must not be reset"
    );
}

/// Regression: a graceful-restart flap must clear the RFC 5291 §6
/// initial-advertisement gate. The gate is per-session; previously
/// `handle_peer_graceful_restart` left `peer_orf_pending` populated, so a
/// peer re-establishing WITHOUT ORF inherited the dead session's gate —
/// `send_initial_table` skipped the family and churn stayed suppressed,
/// advertising nothing indefinitely (the new session never negotiated ORF,
/// so it has no reason to send the ROUTE-REFRESH that lifts a gate).
#[tokio::test]
async fn graceful_restart_clears_stale_orf_gate() {
    // orf_setup leaves the target gated (ORF negotiated, no refresh yet).
    let (tx, handle, target, _out_rx) = orf_setup().await;

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: target,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Re-establish WITHOUT ORF: the initial dump must carry the full table.
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let announced = collect_announced(&mut out_rx, 2).await;
    assert!(
        announced.contains(&Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
        "post-GR non-ORF session must receive the initial table (stale gate leak)"
    );
    assert!(announced.contains(&Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(192, 168, 0, 0),
        16
    ))));

    drop(tx);
    handle.await.unwrap();
}

/// Regression: a graceful-restart flap must clear the installed ORF filter
/// set. Previously `handle_peer_graceful_restart` left `peer_orf_filters`
/// populated, so a peer re-establishing WITHOUT ORF kept being filtered by
/// the dead session's prefix list — a ghost filter constraining routes the
/// new session never asked to filter.
#[tokio::test]
async fn graceful_restart_clears_orf_filter() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;

    // First session installs a 10/8-only filter (lifts its gate too).
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        )],
    )
    .await;
    let announced = collect_announced(&mut out_rx, 1).await;
    assert_eq!(
        announced,
        vec![Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))]
    );

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: target,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Re-establish WITHOUT ORF: both routes must flood — the dead session's
    // 10/8-only filter must not survive into the new session.
    let (out_tx, mut out_rx2) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let announced = collect_announced(&mut out_rx2, 2).await;
    assert!(announced.contains(&Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))));
    assert!(
        announced.contains(&Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(192, 168, 0, 0),
            16
        ))),
        "post-GR initial dump must carry the full table"
    );

    // The ghost filter bites on churn, not the initial dump (the initial
    // dump deliberately bypasses ORF filters): announce a fresh prefix the
    // dead session's 10/8-only filter would deny and assert it floods.
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(10, 0, 0, 1)),
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 12),
            Ipv4Addr::new(10, 0, 0, 1),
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
    let churned = collect_announced(&mut out_rx2, 1).await;
    assert_eq!(
        churned,
        vec![Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(172, 16, 0, 0),
            12
        ))],
        "post-GR non-ORF session must not inherit the dead session's filter"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Flap `target` into graceful restart (it becomes a GR RESTARTER we are
/// helping) and re-establish it with the given ORF-receive families; returns
/// the new session's outbound receiver.
async fn gr_flap_and_reup(
    tx: &mpsc::Sender<RibUpdate>,
    target: PeerId,
    gr_families: Vec<(Afi, Safi)>,
    sendable_families: Vec<(Afi, Safi)>,
    negotiated_orf_recv: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: target,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families,
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv,
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    out_rx
}

/// Prefixes announced across `updates`. Announces inside the `EoR`-bearing
/// update itself count as before-`EoR`: transport encodes a single update's
/// `EoR` markers after its route UPDATEs.
fn prefixes_announced(updates: &[OutboundRouteUpdate]) -> Vec<Prefix> {
    updates
        .iter()
        .flat_map(|u| u.announce.iter().map(|r| r.prefix))
        .collect()
}

/// A GR RESTARTER (RFC 4724) whose family is behind the RFC 5291 §6 ORF
/// initial-advertisement gate must NOT receive the immediate initial-table
/// `EoR`: the restarter takes `EoR` as "this peer's initial update is
/// complete", proceeds with route selection, and sweeps the stale routes it
/// retained from our previous session — before the gated flood has been
/// sent, a self-inflicted blackhole window. The `EoR` must instead follow
/// the gated flood once the gate lifts.
#[tokio::test]
async fn gr_restarter_defers_eor_for_orf_gated_family() {
    let (tx, handle, target, _old_rx) = orf_setup().await;
    let mut out_rx = gr_flap_and_reup(
        &tx,
        target,
        vec![(Afi::Ipv4, Safi::Unicast)],
        ipv4_sendable(),
        vec![(Afi::Ipv4, Safi::Unicast)],
    )
    .await;

    // Nothing — neither routes nor EoR — before the gate lifts.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "GR restarter must not receive EoR while the family is still ORF-gated"
    );

    // Gate lifts via an IMMEDIATE ORF push: the filtered flood arrives with
    // the EoR ordered behind it.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )],
    )
    .await;
    let updates = drain_until_eor(&mut out_rx, (Afi::Ipv4, Safi::Unicast)).await;
    assert!(
        updates
            .iter()
            .all(|update| update.refresh_markers.is_empty()),
        "initial ORF flood must not emit BoRR before the deferred EoR"
    );
    let announced = prefixes_announced(&updates);
    assert!(
        announced.contains(&Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
        "gated flood must precede the deferred EoR"
    );
    assert!(announced.contains(&Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(192, 168, 0, 0),
        16
    ))));

    drop(tx);
    handle.await.unwrap();
}

/// Same deferral when the gate is lifted by a plain ROUTE-REFRESH carrying
/// no ORF payload: the refresh response is the gated flood, and the deferred
/// `EoR` follows it.
#[tokio::test]
async fn gr_restarter_deferred_eor_follows_plain_refresh_flood() {
    let (tx, handle, target, _old_rx) = orf_setup().await;
    let mut out_rx = gr_flap_and_reup(
        &tx,
        target,
        vec![(Afi::Ipv4, Safi::Unicast)],
        ipv4_sendable(),
        vec![(Afi::Ipv4, Safi::Unicast)],
    )
    .await;

    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "GR restarter must not receive EoR while the family is still ORF-gated"
    );

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let updates = drain_until_eor(&mut out_rx, (Afi::Ipv4, Safi::Unicast)).await;
    assert!(
        updates
            .iter()
            .all(|update| update.refresh_markers.is_empty()),
        "initial refresh flood must not emit BoRR before the deferred EoR"
    );
    let announced = prefixes_announced(&updates);
    assert!(
        announced.contains(&Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
        "gated flood must precede the deferred EoR"
    );
    assert!(announced.contains(&Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(192, 168, 0, 0),
        16
    ))));

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let subsequent = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(
        subsequent.refresh_markers,
        vec![
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn dirty_initial_dump_refresh_waits_for_pending_eor() {
    for add_path in [true, false] {
        check_dirty_initial_refresh(add_path);
    }
}

fn check_dirty_initial_refresh(add_path: bool) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let family = (Afi::Ipv4, Safi::Unicast);
    manager.enqueue_routes_received(
        peer_v4(source),
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            source,
        )],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        None,
    );
    while manager.process_next_route_chunk() {}
    // Capacity one admits the initial routes but forces the separate EoR
    // among the owed End-of-RIB markers. No scheduler race or synthetic pending state.
    let (outbound_tx, mut out_rx) = mpsc::channel(1);
    manager.handle_update(RibUpdate::PeerUp {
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
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: if add_path {
            add_path_limits([family], 1)
        } else {
            vec![]
        },
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    assert!(manager.eor_pending(peer).contains(&family));
    assert!(manager.dirty_peers.contains(&peer));
    assert!(
        !out_rx
            .try_recv()
            .map(delivered)
            .unwrap()
            .announce
            .is_empty()
    );
    assert_eq!(manager.grouped_member_of(peer).is_none(), add_path);
    assert!(!manager.owed_row_evicted.contains(&peer));
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer,
        afi: family.0,
        safi: family.1,
    });
    assert!(
        matches!(out_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "the peer refresh must wait for its initial EoR"
    );
    assert!(manager.pending_refresh[&peer].contains(&family));

    manager.resync_dirty_peers_bounded();
    let resync = out_rx.try_recv().map(delivered).unwrap();
    assert_eq!(resync.refresh_markers, []);
    assert_eq!(resync.end_of_rib, vec![family]);
    assert!(manager.eor_pending(peer).is_empty());

    // Draining the one-slot writer makes room for the original request.
    manager.resync_dirty_peers_bounded();
    let refresh = out_rx.try_recv().map(delivered).unwrap();
    assert_eq!(refresh.announce.len(), 1);
    assert_eq!(refresh.end_of_rib, vec![family]);
    assert_eq!(
        refresh.refresh_markers,
        vec![
            (family.0, family.1, RouteRefreshSubtype::BoRR),
            (family.0, family.1, RouteRefreshSubtype::EoRR),
        ]
    );
    assert!(!manager.pending_refresh.contains_key(&peer));
    manager.resync_dirty_peers_bounded();
    assert!(matches!(
        out_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

/// Two independently gated families lift independently: each family's
/// deferred `EoR` follows its OWN gate-lift flood, and a still-gated
/// family's `EoR` does not ride along.
#[tokio::test]
async fn gr_restarter_deferred_eor_lifts_per_family() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let v6_prefix = Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 64);

    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 0, 0, 1)), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(10, 0, 0, 1)),
        announced: vec![
            make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_v6_route(v6_prefix, "2001:db8::1".parse().unwrap()),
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

    let both = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: both.clone(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    // First (non-GR) session: both families gated, immediate honest-empty EoR.
    let initial = fixture_update(out_rx.recv()).await;
    assert!(initial.announce.is_empty());
    assert_ne!(initial.end_of_rib.len(), 0);

    let mut out_rx = gr_flap_and_reup(&tx, target, both.clone(), dual_stack_sendable(), both).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "GR restarter must not receive EoR while both families are still gated"
    );

    // Lift IPv4 only: the v4 flood + v4 EoR arrive; the v6 EoR must wait.
    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let updates = drain_until_eor(&mut out_rx, (Afi::Ipv4, Safi::Unicast)).await;
    assert!(prefixes_announced(&updates).contains(&Prefix::V4(v4_prefix)));
    assert!(
        updates
            .iter()
            .all(|u| !u.end_of_rib.contains(&(Afi::Ipv6, Safi::Unicast))),
        "the still-gated family's EoR must wait for its own gate lift"
    );

    // Lift IPv6: its flood + EoR follow.
    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let updates = drain_until_eor(&mut out_rx, (Afi::Ipv6, Safi::Unicast)).await;
    assert!(prefixes_announced(&updates).contains(&Prefix::V6(v6_prefix)));

    drop(tx);
    handle.await.unwrap();
}

/// Regression: a NON-GR ORF peer keeps today's immediate initial-table `EoR`
/// (an honest "empty table so far"). `orf_setup` itself asserts the initial
/// dump carries the `EoR` marker and no routes for the gated family — a
/// client that never sends ROUTE-REFRESH must still see `EoR`.
#[tokio::test]
async fn non_gr_orf_peer_keeps_immediate_initial_eor() {
    let (tx, handle, _target, _out_rx) = orf_setup().await;
    drop(tx);
    handle.await.unwrap();
}

/// Regression: a GR restarter WITHOUT ORF (no gate) keeps the immediate
/// initial dump and `EoR` — no ROUTE-REFRESH is needed.
#[tokio::test]
async fn gr_restarter_without_orf_keeps_immediate_eor() {
    let (tx, handle, target, _old_rx) = orf_setup().await;
    let mut out_rx = gr_flap_and_reup(
        &tx,
        target,
        vec![(Afi::Ipv4, Safi::Unicast)],
        ipv4_sendable(),
        vec![],
    )
    .await;

    // The EoR arrives on its own — no refresh is ever sent here — with the
    // full table ahead of it.
    let updates = drain_until_eor(&mut out_rx, (Afi::Ipv4, Safi::Unicast)).await;
    let announced = prefixes_announced(&updates);
    assert!(
        announced.contains(&Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8))),
        "ungated GR restarter must receive the immediate initial table"
    );
    assert!(announced.contains(&Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::new(192, 168, 0, 0),
        16
    ))));

    drop(tx);
    handle.await.unwrap();
}

/// Peer down while an `EoR` deferral is outstanding must clear the deferral
/// (it is per-session state, torn down with the rest of
/// `clear_outbound_peer_state`).
#[tokio::test]
async fn peer_down_clears_gr_deferred_eor() {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let family = (Afi::Ipv4, Safi::Unicast);

    // Session 1 (no ORF), then a GR flap.
    let (out_tx, _out_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: Vec::new(),
    });
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![family],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });

    // Session 2: the restarter comes back with ORF — the deferral arms.
    let (out_tx2, _out_rx2) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx2,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![family],
        negotiated_llgr_families: Vec::new(),
    });
    assert!(
        manager.eor_behind_orf_table(peer).contains(&family),
        "GR restarter with a gated family must have its EoR deferral armed"
    );

    // Peer down mid-deferral: the deferral must not leak into a later session.
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    assert!(
        manager.eor_behind_orf_table(peer).is_empty(),
        "peer down must clear the outstanding EoR deferral"
    );
}

/// Register `peer` on a synchronous manager with ORF receive negotiated for
/// both unicast families, so both RFC 5291 §6 gates start armed.
fn dual_stack_orf_manager(peer: PeerId) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let out_rx = register_orf_session(&mut manager, peer, 7, false, 0);
    assert_eq!(
        manager.peer_orf_pending.get(&peer).map(HashSet::len),
        Some(2),
        "both families start gated"
    );
    (manager, out_rx)
}

fn register_orf_session(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    per_client_best: bool,
    add_path_max: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best,
        interpret_rfc1997: true,
        session_id,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: if add_path_max == 0 {
            vec![]
        } else {
            add_path_limits(ipv4_sendable(), add_path_max)
        },
        negotiated_orf_recv: dual_stack_sendable(),
        negotiated_llgr_families: Vec::new(),
    });
    out_rx
}

fn push_orf_entries(
    manager: &mut RibManager,
    peer: PeerId,
    afi: Afi,
    entries: Vec<AddressPrefixOrf>,
) -> Result<(), String> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer,
        session_id: 7,
        afi,
        safi: Safi::Unicast,
        when: WhenToRefresh::Defer,
        groups: vec![entries],
        reply,
    });
    response.try_recv().expect("synchronous ORF reply")
}

#[test]
fn orf_capacity_accumulates_atomically_and_remove_all_recovers() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (manager, _out_rx) = dual_stack_orf_manager(peer);
    assert_orf_capacity_and_order(manager, peer);
}

#[test]
fn deferred_orf_keeps_the_registered_capacity_and_order_contract() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _out_rx = hold_orf_registration(&mut manager, &tx, peer, 7, false, 0);
    assert_orf_capacity_and_order(manager, peer);
}

fn assert_orf_capacity_and_order(mut manager: RibManager, peer: PeerId) {
    let family = (Afi::Ipv4, Safi::Unicast);
    let cap = u32::try_from(crate::orf::MAX_ORF_ENTRIES).unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    // Several wire messages accumulate up to the exact boundary.
    for start in (0..cap).step_by(512) {
        push_orf_entries(
            &mut manager,
            peer,
            Afi::Ipv4,
            (start..(start + 512).min(cap))
                .map(|seq| orf_permit(seq, 0, 32, prefix))
                .collect(),
        )
        .unwrap();
    }
    assert_eq!(manager.peer_orf_filters[&peer][&family].len(), cap as usize);
    // Replacement is allowed even at capacity, and sequence order still wins.
    push_orf_entries(
        &mut manager,
        peer,
        Afi::Ipv4,
        vec![orf_deny(0, 0, 32, prefix)],
    )
    .unwrap();
    let before = manager.peer_orf_filters[&peer][&family].clone();
    assert!(!before.permits(&Prefix::V4(prefix)));
    // A replacement before the overflowing ADD must be rolled back too.
    let error = push_orf_entries(
        &mut manager,
        peer,
        Afi::Ipv4,
        vec![orf_permit(0, 0, 32, prefix), orf_permit(cap, 0, 32, prefix)],
    )
    .unwrap_err();
    assert!(error.contains("installed filter retained"));
    assert_eq!(manager.peer_orf_filters[&peer][&family], before);
    assert_eq!(
        counter_metric_value(
            &manager.metrics,
            "bgp_orf_capacity_rejections_total",
            &[("peer", "10.0.0.2"), ("family", "ipv4_unicast")],
        ),
        1.0
    );
    // The other family has its own capacity, and removing one entry frees a slot.
    let mut v6 = orf_permit(0, 0, 0, prefix);
    v6.prefix = Some(Prefix::V6(Ipv6Prefix::new(
        "2001:db8::".parse().unwrap(),
        32,
    )));
    push_orf_entries(&mut manager, peer, Afi::Ipv6, vec![v6]).unwrap();
    let remove = AddressPrefixOrf {
        action: OrfAction::Remove,
        prefix: None,
        ..orf_permit(0, 0, 0, prefix)
    };
    push_orf_entries(
        &mut manager,
        peer,
        Afi::Ipv4,
        vec![remove, orf_permit(cap, 0, 32, prefix)],
    )
    .unwrap();
    assert_eq!(manager.peer_orf_filters[&peer][&family].len(), cap as usize);
    push_orf_entries(
        &mut manager,
        peer,
        Afi::Ipv4,
        vec![AddressPrefixOrf {
            action: OrfAction::RemoveAll,
            ..remove
        }],
    )
    .unwrap();
    assert!(!manager.peer_orf_filters[&peer].contains_key(&family));
    push_orf_entries(
        &mut manager,
        peer,
        Afi::Ipv4,
        vec![orf_permit(cap, 0, 32, prefix)],
    )
    .unwrap();
    assert_eq!(manager.peer_orf_filters[&peer][&family].len(), 1);
}

#[test]
fn orf_malformed_field_resets_even_after_an_overflowing_add() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, _out_rx) = dual_stack_orf_manager(peer);
    let cap = u32::try_from(crate::orf::MAX_ORF_ENTRIES).unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    push_orf_entries(
        &mut manager,
        peer,
        Afi::Ipv4,
        (0..cap).map(|seq| orf_permit(seq, 0, 32, prefix)).collect(),
    )
    .unwrap();
    push_orf_entries(
        &mut manager,
        peer,
        Afi::Ipv4,
        vec![
            orf_permit(cap, 0, 32, prefix),
            orf_permit(cap + 1, 24, 16, prefix),
        ],
    )
    .unwrap();
    assert!(!manager.peer_orf_filters.contains_key(&peer));
    assert_eq!(
        counter_metric_value(
            &manager.metrics,
            "bgp_orf_capacity_rejections_total",
            &[("peer", "10.0.0.2"), ("family", "ipv4_unicast")],
        ),
        0.0
    );
}

#[test]
fn orf_capacity_rejects_oversized_first_group_without_lifting_gate() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, _out_rx) = dual_stack_orf_manager(peer);
    let cap = u32::try_from(crate::orf::MAX_ORF_ENTRIES).unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    assert!(
        push_orf_entries(
            &mut manager,
            peer,
            Afi::Ipv4,
            (0..=cap)
                .map(|seq| orf_permit(seq, 0, 32, prefix))
                .collect(),
        )
        .is_err()
    );
    assert!(!manager.peer_orf_filters.contains_key(&peer));
    assert!(manager.peer_orf_pending[&peer].contains(&(Afi::Ipv4, Safi::Unicast)));
}

/// Regression: once every negotiated family's gate has lifted through the
/// plain ROUTE-REFRESH path, the peer's `peer_orf_pending` entry must go
/// too. `clean_policy_transition_peer_ready` checks the key, not the set,
/// so a stranded empty entry kept reporting the peer as gated for the rest
/// of the session.
#[test]
fn orf_pending_entry_drops_after_last_route_refresh_lift() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, mut out_rx) = dual_stack_orf_manager(peer);
    assert!(!manager.clean_policy_transition_peer_ready(peer));

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 7,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_eq!(
        manager.peer_orf_pending.get(&peer).map(HashSet::len),
        Some(1),
        "one family still gated keeps the entry"
    );
    assert!(!manager.clean_policy_transition_peer_ready(peer));
    // The session sends the first answer before the second request.
    while out_rx.try_recv().is_ok() {}

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 7,
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    assert!(
        !manager.peer_orf_pending.contains_key(&peer),
        "no family gated ⇒ no entry: {:?}",
        manager.peer_orf_pending.get(&peer)
    );
    assert!(
        manager.clean_policy_transition_peer_ready(peer),
        "a fully lifted ORF peer no longer reads as gated"
    );
    // The readiness change is not observable through the transition itself:
    // an ORF-receive peer is never a grouped member, so the cohort falls
    // back at the destination check either way.
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(
        manager
            .clean_policy_transition_destination(peer, None)
            .is_none()
    );
}

/// The `orf_installed` classifier input the live update-group snapshot
/// reports for `peer`.
fn orf_installed_classifier_input(manager: &RibManager, peer: PeerId) -> bool {
    let (reply, mut response) = oneshot::channel();
    manager.handle_query_update_group_snapshot(reply);
    response
        .try_recv()
        .expect("synchronous snapshot reply")
        .peers
        .into_iter()
        .find(|snapshot| snapshot.peer == peer)
        .expect("peer is a registered update-group member")
        .input
        .orf_installed
}

/// Same invariant through the ORF-message path: an IMMEDIATE Address-Prefix
/// ORF push is itself a ROUTE-REFRESH (RFC 5291 §6) and lifts the family's
/// gate; a DEFER push does not.
#[test]
fn orf_pending_entry_drops_after_last_orf_message_lift() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, mut out_rx) = dual_stack_orf_manager(peer);
    for (afi, when) in [
        (Afi::Ipv4, WhenToRefresh::Defer),
        (Afi::Ipv6, WhenToRefresh::Defer),
        (Afi::Ipv4, WhenToRefresh::Immediate),
        (Afi::Ipv6, WhenToRefresh::Immediate),
    ] {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::PeerOrfUpdate {
            peer,
            session_id: 7,
            afi,
            safi: Safi::Unicast,
            when,
            groups: vec![vec![]],
            reply,
        });
        response
            .try_recv()
            .expect("synchronous ORF reply")
            .expect("ORF update accepted");
        // The session drains each refresh answer before the next request.
        while out_rx.try_recv().is_ok() {}
        if when == WhenToRefresh::Defer {
            assert!(
                manager.peer_orf_pending[&peer].contains(&(afi, Safi::Unicast)),
                "DEFER must not lift the {afi:?} gate"
            );
        }
    }
    assert!(
        !manager.peer_orf_pending.contains_key(&peer),
        "no family gated ⇒ no entry: {:?}",
        manager.peer_orf_pending.get(&peer)
    );
    // An empty push installs nothing, so no filter entry may remain either:
    // the readiness predicate and the classifier test this map by key.
    assert!(
        !manager.peer_orf_filters.contains_key(&peer),
        "no filter installed ⇒ no entry: {:?}",
        manager.peer_orf_filters.get(&peer)
    );
    // With both gates lifted and nothing installed, no clause of the
    // readiness predicate holds the peer back — the same end state as the
    // plain ROUTE-REFRESH path above.
    assert!(
        manager.clean_policy_transition_peer_ready(peer),
        "a fully lifted ORF peer with no installed filter no longer reads as gated"
    );
    // What keeps the peer off the clean transition is the session's ORF
    // negotiation, not this map: it stays classified `orf_installed`, is
    // never a grouped member, and so has no transition destination.
    assert!(orf_installed_classifier_input(&manager, peer));
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(
        manager
            .clean_policy_transition_destination(peer, None)
            .is_none()
    );

    // Peer down after the entry is already gone must not disturb teardown.
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 7,
    });
    assert!(!manager.peer_orf_pending.contains_key(&peer));
    assert!(!manager.peer_orf_filters.contains_key(&peer));
    assert!(!manager.outbound_peers.contains_key(&peer));
}

/// A genuinely installed filter keeps the peer's entry, and that entry keeps
/// the peer off the clean transition path; removing the last entry of the
/// last family drops it again. Only the emptied family goes while another
/// family still holds a filter.
#[test]
fn orf_filter_entry_tracks_installed_filters() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, mut out_rx) = dual_stack_orf_manager(peer);
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v6 = (Afi::Ipv6, Safi::Unicast);
    let v6_permit = AddressPrefixOrf {
        action: OrfAction::Add,
        match_: OrfMatch::Permit,
        sequence: 10,
        min_len: 32,
        max_len: 48,
        prefix: Some(Prefix::V6(Ipv6Prefix::new(
            "2001:db8::".parse().unwrap(),
            32,
        ))),
    };
    let remove_all = AddressPrefixOrf {
        action: OrfAction::RemoveAll,
        match_: OrfMatch::Permit,
        sequence: 0,
        min_len: 0,
        max_len: 0,
        prefix: None,
    };
    let mut push = |manager: &mut RibManager, afi, entries| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::PeerOrfUpdate {
            peer,
            session_id: 7,
            afi,
            safi: Safi::Unicast,
            when: WhenToRefresh::Immediate,
            groups: vec![entries],
            reply,
        });
        response
            .try_recv()
            .expect("synchronous ORF reply")
            .expect("ORF update accepted");
        while out_rx.try_recv().is_ok() {}
    };

    push(
        &mut manager,
        Afi::Ipv4,
        vec![orf_permit(
            10,
            8,
            24,
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        )],
    );
    push(&mut manager, Afi::Ipv6, vec![v6_permit]);
    assert!(!manager.peer_orf_pending.contains_key(&peer));
    let installed = |manager: &RibManager| -> Vec<(Afi, Safi)> {
        let mut families: Vec<_> = manager
            .peer_orf_filters
            .get(&peer)
            .into_iter()
            .flat_map(|by_family| by_family.keys().copied())
            .collect();
        families.sort_unstable_by_key(|&(afi, safi)| (afi as u16, safi as u8));
        families
    };
    assert_eq!(installed(&manager), vec![v4, v6]);
    // The installed filter keeps this peer off the clean transition path.
    assert!(!manager.clean_policy_transition_peer_ready(peer));
    assert!(orf_installed_classifier_input(&manager, peer));

    // Emptying one family leaves the other family's filter installed.
    push(&mut manager, Afi::Ipv4, vec![remove_all]);
    assert_eq!(installed(&manager), vec![v6]);
    assert!(!manager.clean_policy_transition_peer_ready(peer));

    // Emptying the last family drops the peer's entry.
    push(&mut manager, Afi::Ipv6, vec![remove_all]);
    assert!(!manager.peer_orf_filters.contains_key(&peer));
    assert!(manager.clean_policy_transition_peer_ready(peer));
    assert!(orf_installed_classifier_input(&manager, peer));
}

/// Peer-scoped `ExplainBestPath` applies both RFC 5291 gates live Add-Path
/// staging applies: no path holds an advertised path ID while the family
/// waits on the peer's first ROUTE-REFRESH (§6), nor for a prefix the
/// peer's Address-Prefix ORF denies, exactly like the peer's Adj-RIB-Out;
/// a permitted prefix keeps its ranks once the gate lifts. Both unicast
/// families, since each gate is keyed by family.
#[test]
fn explain_best_path_add_path_ranks_match_live_orf_staging() {
    let v6 = |segment| {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, segment, 0, 0, 0, 0, 0),
            48,
        ))
    };
    for (afi, denied, permitted) in [
        (
            Afi::Ipv4,
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 130, 0), 24)),
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 131, 0), 24)),
        ),
        (Afi::Ipv6, v6(0x130), v6(0x131)),
    ] {
        explain_best_path_orf_case(afi, denied, permitted);
    }
}

fn explain_best_path_orf_case(afi: Afi, denied: Prefix, permitted: Prefix) {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 130));
    let (outbound_tx, _outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits(dual_stack_sendable(), 4),
        negotiated_orf_recv: vec![(afi, Safi::Unicast)],
        negotiated_llgr_families: vec![],
    });

    let sibling = Ipv4Addr::new(198, 51, 100, 131);
    for (source, local_pref) in [(Ipv4Addr::new(198, 51, 100, 130), 200), (sibling, 100)] {
        register_test_peer(&mut manager, peer_v4(source), 0);
        let route = |prefix: Prefix| {
            let unspecified = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
            let mut route = make_route_with_lp(unspecified, source, local_pref);
            route.prefix = prefix;
            if let Prefix::V6(_) = prefix {
                let host = u16::from(source.octets()[3]);
                route.next_hop = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host));
            }
            route
        };
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: vec![route(denied), route(permitted)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }

    // §6: the family is still gated, so live staging has staged nothing.
    for prefix in [denied, permitted] {
        let (explained, held) = explain_ranks_and_adj_rib_out(&mut manager, target, prefix);
        assert!(held.is_empty(), "the §6 gate stages nothing: {held:?}");
        assert_eq!(explained, held, "{prefix} under the §6 gate");
    }

    // An IMMEDIATE ORF permitting only `permitted` lifts the gate; the
    // unmatched `denied` is filtered (RFC 5292 implicit deny).
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        session_id: 0,
        peer: target,
        afi,
        safi: Safi::Unicast,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 10,
            min_len: permitted.prefix_len(),
            max_len: permitted.prefix_len(),
            prefix: Some(permitted),
        }]],
        reply,
    });
    result.try_recv().unwrap().unwrap();
    drain_route_chunks(&mut manager);
    assert!(!manager.peer_orf_pending.contains_key(&target));

    let (explained, held) = explain_ranks_and_adj_rib_out(&mut manager, target, denied);
    assert!(
        held.is_empty(),
        "the ORF filter withdraws every path: {held:?}"
    );
    assert_eq!(explained, held, "ORF-denied {denied}");
    let (explained, held) = explain_ranks_and_adj_rib_out(&mut manager, target, permitted);
    assert!(
        held.contains_key(&peer_v4(sibling)),
        "{permitted}: {held:?}"
    );
    assert_eq!(explained, held, "ORF-permitted {permitted}");
}

fn push_orf_groups(
    manager: &mut RibManager,
    peer: PeerId,
    when: WhenToRefresh,
    groups: Vec<Vec<AddressPrefixOrf>>,
) -> Result<(), String> {
    push_session_orf(manager, peer, 7, when, groups)
}

fn push_session_orf(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    when: WhenToRefresh,
    groups: Vec<Vec<AddressPrefixOrf>>,
) -> Result<(), String> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer,
        session_id,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when,
        groups,
        reply,
    });
    response.try_recv().expect("synchronous ORF reply")
}

pub(super) fn refuse_first_immediate(manager: &mut RibManager, peer: PeerId, session_id: u64) {
    let cap = u32::try_from(crate::orf::MAX_ORF_ENTRIES).unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let entries = (0..=cap)
        .map(|seq| orf_permit(seq, 0, 32, prefix))
        .collect();
    assert!(!manager.peer_orf_filters.contains_key(&peer));
    let err = push_session_orf(
        manager,
        peer,
        session_id,
        WhenToRefresh::Immediate,
        vec![entries],
    )
    .expect_err("the complete group exceeds the entry limit");
    assert!(err.contains("entry limit"), "{err}");
    assert!(!manager.peer_orf_filters.contains_key(&peer));
}

fn permit_only(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    when: WhenToRefresh,
    prefix: Ipv4Prefix,
) {
    push_session_orf(
        manager,
        peer,
        session_id,
        when,
        vec![vec![orf_permit(1, 24, 24, prefix)]],
    )
    .unwrap();
}

fn first_ipv4_inventory(outbound: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<Prefix> {
    let mut announced = Vec::new();
    let mut eor = 0;
    while let Ok(update) = outbound.try_recv() {
        if !update.announce.is_empty() {
            assert_eq!(eor, 0, "initial announcements precede EoR");
            announced.extend(update.announce.iter().map(|route| route.prefix));
        }
        eor += usize::from(update.end_of_rib.contains(&(Afi::Ipv4, Safi::Unicast)));
    }
    assert_eq!(eor, 1);
    announced
}

/// Hold the registration owner at its existing one-step boundary. Every ORF
/// response is read synchronously, before the test grants a registration turn.
fn hold_orf_registration(
    manager: &mut RibManager,
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
    per_client_best: bool,
    add_path_max: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (reply, _response) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    manager.initial_dump_defer_min_routes = 0;
    let out_rx = register_orf_session(manager, peer, session_id, per_client_best, add_path_max);
    assert!(matches!(
        manager.rx.try_recv(),
        Ok(RibUpdate::QueryLocRibCount { .. })
    ));
    assert_eq!(manager.current_session_id(peer), Some(session_id));
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(!manager.outbound_peers.contains_key(&peer));
    out_rx
}

#[test]
fn acknowledged_orf_filters_first_inventory_for_each_export_mode() {
    let allowed = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let family = (Afi::Ipv4, Safi::Unicast);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let source_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source = peer_v4(source_addr);
    for (per_client_best, add_path_max) in [(false, 0), (true, 0), (false, 1), (false, 2)] {
        let (tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        register_test_peer(&mut manager, source, 0);
        let mut outbound =
            hold_orf_registration(&mut manager, &tx, target, 7, per_client_best, add_path_max);

        // Replace the same sequence twice. The final grant belongs to this
        // session before its outbound registration has had a turn.
        permit_only(&mut manager, target, 7, WhenToRefresh::Defer, second);
        assert!(manager.peer_orf_pending[&target].contains(&family));
        permit_only(&mut manager, target, 7, WhenToRefresh::Immediate, allowed);
        let filter = &manager.peer_orf_filters[&target][&family];
        assert_eq!(filter.len(), 1);
        assert!(filter.permits(&Prefix::V4(allowed)));
        assert!(!filter.permits(&Prefix::V4(second)));
        assert!(!manager.peer_orf_pending[&target].contains(&family));
        assert!(!manager.outbound_peers.contains_key(&target));
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 0);

        manager.handle_update(super::lifecycle::test_routes_received(
            source,
            vec![
                make_route(allowed, source_addr),
                make_route(second, source_addr),
            ],
        ));
        drain_route_chunks(&mut manager);
        assert!(outbound.try_recv().is_err());
        // Plain refreshes still need a response after IMMEDIATE opened the gate.
        for _ in 0..2 {
            manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer: target,
                session_id: 7,
                afi: family.0,
                safi: family.1,
                queued: Arc::default(),
            });
        }
        manager.retry_deferred_refreshes(std::time::Instant::now());
        manager.advance_pending_initial_registration();

        assert_eq!(
            first_ipv4_inventory(&mut outbound),
            [Prefix::V4(allowed)],
            "per_client_best={per_client_best}, add_path_max={add_path_max}"
        );
        manager.retry_pending_refresh(target);
        assert_ipv4_refresh_response(&mut outbound, Prefix::V4(allowed));
    }
}

#[test]
fn replacement_session_owns_its_deferred_filter_and_gate() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let first = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());

    let mut old = hold_orf_registration(&mut manager, &tx, target, 7, false, 0);
    permit_only(&mut manager, target, 7, WhenToRefresh::Immediate, first);
    let _replacement = hold_orf_registration(&mut manager, &tx, target, 8, false, 0);
    assert!(manager.peer_orf_pending[&target].contains(&family));
    assert!(!manager.peer_orf_filters.contains_key(&target));
    permit_only(&mut manager, target, 8, WhenToRefresh::Defer, second);
    assert!(
        push_session_orf(
            &mut manager,
            target,
            7,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all()]]
        )
        .is_err()
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: target,
        session_id: 7,
    });
    manager.advance_pending_initial_registration();

    assert_eq!(manager.outbound_session_ids.get(&target), Some(&8));
    let filter = &manager.peer_orf_filters[&target][&family];
    assert!(filter.permits(&Prefix::V4(second)));
    assert!(!filter.permits(&Prefix::V4(first)));
    assert!(manager.peer_orf_pending[&target].contains(&family));
    assert!(old.try_recv().is_err());

    // An ordinary refresh of the now-registered session releases its DEFER.
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: target,
        session_id: 8,
        afi: family.0,
        safi: family.1,
        queued: Arc::default(),
    });
    assert!(!manager.peer_orf_pending[&target].contains(&family));
    assert!(manager.peer_orf_filters[&target][&family].permits(&Prefix::V4(second)));
}

#[test]
fn live_collision_survivor_recovers_its_acknowledged_orf_and_first_inventory() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let source_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source = peer_v4(source_addr);
    let first = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, source, 0);
    let mut survivor = hold_orf_registration(&mut manager, &tx, peer, 7, false, 0);
    permit_only(&mut manager, peer, 7, WhenToRefresh::Immediate, first);
    let mut other = hold_orf_registration(&mut manager, &tx, peer, 8, false, 0);
    assert!(manager.peer_orf_pending[&peer].contains(&family));
    assert!(!manager.peer_orf_filters.contains_key(&peer));
    permit_only(&mut manager, peer, 8, WhenToRefresh::Defer, second);
    manager.handle_update(super::lifecycle::test_routes_received(
        source,
        vec![
            make_route(first, source_addr),
            make_route(second, source_addr),
        ],
    ));
    drain_route_chunks(&mut manager);

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 8,
    });
    manager.advance_pending_initial_registration();
    assert_eq!(manager.outbound_session_ids.get(&peer), Some(&7));
    assert!(!manager.peer_orf_pending[&peer].contains(&family));
    let filter = &manager.peer_orf_filters[&peer][&family];
    assert!(filter.permits(&Prefix::V4(first)));
    assert!(!filter.permits(&Prefix::V4(second)));
    assert_eq!(first_ipv4_inventory(&mut survivor), [Prefix::V4(first)]);
    assert!(other.try_recv().is_err());
}

fn assert_ipv4_refresh_response(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    permitted: Prefix,
) {
    let family = (Afi::Ipv4, Safi::Unicast);
    let mut markers = Vec::new();
    let mut response = Vec::new();
    while let Ok(update) = receiver.try_recv().map(delivered) {
        response.extend(update.announce.iter().map(|route| route.prefix));
        markers.extend(update.refresh_markers);
    }
    assert_eq!(response, [permitted]);
    assert_eq!(
        markers,
        [
            (family.0, family.1, RouteRefreshSubtype::BoRR),
            (family.0, family.1, RouteRefreshSubtype::EoRR),
        ]
    );
}

/// Both sessions negotiate ORF. Only A receives a filter, and only the
/// refresh case asks for the IPv4 table before selection releases.
#[tokio::test(start_paused = true)]
async fn live_collision_survivor_keeps_its_orf_deadline_and_held_refresh() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let source_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source = peer_v4(source_addr);
    let source_session = 11;
    let permit = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let deny = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    for refresh in [false, true] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(600),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: source.into(),
                    families: vec![family],
                }],
            });
        let _source_rx = super::selection_deferral_dirty_rtbh::connect_session(
            &mut manager,
            source_addr,
            source_session,
            64,
            true,
            false,
            false,
        );
        manager.handle_update(super::timer_cutoffs::received(
            source_addr,
            source_session,
            vec![
                make_route(permit, source_addr),
                make_route(deny, source_addr),
            ],
        ));
        drain_route_chunks(&mut manager);
        let mut survivor = register_orf_session(&mut manager, peer, 7, false, 0);
        while survivor.try_recv().map(delivered).is_ok() {}
        permit_only(&mut manager, peer, 7, WhenToRefresh::Defer, permit);
        let deadline = tokio::time::Instant::now() + crate::manager::ORF_EOR_HOLD_CAP;
        assert_eq!(manager.orf_eor_hold[&peer], deadline);
        assert!(manager.selection_convergence_held(family));
        if refresh {
            manager.handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer,
                session_id: 7,
                afi: family.0,
                safi: family.1,
            });
            assert!(manager.selection_deferred_refresh[&family].contains(&peer));
        }
        assert!(manager.peer_orf_pending[&peer].contains(&family));
        assert!(survivor.try_recv().is_err());

        let mut other = register_orf_session(&mut manager, peer, 8, false, 0);
        assert!(manager.peer_orf_pending[&peer].contains(&family));
        assert!(
            !manager
                .selection_deferred_refresh
                .values()
                .any(|peers| peers.contains(&peer))
        );
        tokio::time::advance(crate::manager::ORF_EOR_HOLD_CAP).await;
        manager.expire_eor_holds(tokio::time::Instant::now());
        manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: source_session,
            afi: family.0,
            safi: family.1,
        });
        drain_unicast_release(&mut manager);
        assert!(!manager.selection_convergence_held(family));
        while let Ok(update) = other.try_recv().map(delivered) {
            assert!(update.announce.is_empty());
            assert_eq!(update.refresh_markers, []);
        }
        assert!(survivor.try_recv().is_err());

        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 8,
        });
        manager.advance_pending_initial_registration();
        assert_eq!(manager.outbound_session_ids.get(&peer), Some(&7));
        assert!(manager.orf_eor_cap_passed.contains(&peer));
        assert!(!manager.orf_eor_hold.contains_key(&peer));
        let filter = &manager.peer_orf_filters[&peer][&family];
        assert!(filter.permits(&Prefix::V4(permit)));
        assert!(!filter.permits(&Prefix::V4(deny)));
        let initial = first_ipv4_inventory(&mut survivor);
        assert_eq!(manager.peer_orf_pending[&peer].contains(&family), !refresh);
        if refresh {
            assert_eq!(initial, [Prefix::V4(permit)]);
            manager.retry_pending_refresh(peer);
            assert_ipv4_refresh_response(&mut survivor, Prefix::V4(permit));
        } else {
            assert_eq!(initial, []);
        }
    }
}

#[test]
fn reused_session_id_with_new_channel_starts_with_a_fresh_orf_gate() {
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let first = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut old = hold_orf_registration(&mut manager, &tx, target, 7, false, 0);
    permit_only(&mut manager, target, 7, WhenToRefresh::Immediate, first);
    let mut new = hold_orf_registration(&mut manager, &tx, target, 7, false, 0);
    manager.advance_pending_initial_registration();
    assert!(manager.peer_orf_pending[&target].contains(&(Afi::Ipv4, Safi::Unicast)));
    assert!(!manager.peer_orf_filters.contains_key(&target));
    assert_eq!(first_ipv4_inventory(&mut new), []);
    assert!(old.try_recv().is_err());
}

fn orf_remove_all() -> AddressPrefixOrf {
    AddressPrefixOrf {
        action: OrfAction::RemoveAll,
        prefix: None,
        ..orf_permit(0, 0, 0, Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))
    }
}

/// Final IPv4 filter after `groups` arrive as one message, checked against
/// the same groups arriving as one message each.
fn orf_filter_after_one_message(
    when: WhenToRefresh,
    groups: &[Vec<AddressPrefixOrf>],
) -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    Result<(), String>,
) {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let family = (Afi::Ipv4, Safi::Unicast);
    let (mut folded, mut out_rx) = dual_stack_orf_manager(peer);
    while out_rx.try_recv().is_ok() {}
    let result = push_orf_groups(&mut folded, peer, when, groups.to_vec());
    let (mut split, mut split_rx) = dual_stack_orf_manager(peer);
    while split_rx.try_recv().is_ok() {}
    for group in groups {
        let _ = push_orf_groups(&mut split, peer, when, vec![group.clone()]);
        while split_rx.try_recv().is_ok() {}
    }
    let filter = |manager: &RibManager| manager.peer_orf_filters.get(&peer)?.get(&family).cloned();
    assert_eq!(
        filter(&folded),
        filter(&split),
        "one message must install what its groups install one at a time"
    );
    assert_eq!(
        folded.peer_orf_pending.get(&peer),
        split.peer_orf_pending.get(&peer)
    );
    (folded, out_rx, result)
}

/// One IMMEDIATE ORF ROUTE-REFRESH produces one family-scoped refresh response
/// (not a peer-wide forced resync), however many ORF groups the peer splits it
/// into.
#[test]
fn orf_groups_of_one_message_cost_one_refresh_response() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let family = (Afi::Ipv4, Safi::Unicast);
    for groups in [1_u32, 8, 1357] {
        for empty in [true, false] {
            let (mut manager, mut out_rx) = dual_stack_orf_manager(peer);
            while out_rx.try_recv().is_ok() {}
            let before = manager.adj_rib_out_commit_stats.resync_builds;
            push_orf_groups(
                &mut manager,
                peer,
                WhenToRefresh::Immediate,
                (0..groups)
                    .map(|seq| {
                        if empty {
                            vec![]
                        } else {
                            vec![orf_permit(seq, 0, 32, prefix)]
                        }
                    })
                    .collect(),
            )
            .unwrap();
            assert_eq!(
                manager.adj_rib_out_commit_stats.resync_builds - before,
                0,
                "{groups} groups (empty: {empty}) must use the family-scoped refresh answer, not a peer-wide resync"
            );
            let updates: Vec<_> =
                std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
            assert_eq!(
                updates.len(),
                1,
                "{groups} groups (empty: {empty}) must emit exactly one refresh response"
            );
            assert_eq!(
                updates[0].refresh_markers,
                vec![
                    (family.0, family.1, RouteRefreshSubtype::BoRR),
                    (family.0, family.1, RouteRefreshSubtype::EoRR),
                ],
                "{groups} groups (empty: {empty})"
            );
            assert!(
                !manager.peer_orf_pending[&peer].contains(&family),
                "IMMEDIATE lifts the gate"
            );
        }
    }
}

#[test]
fn orf_groups_apply_in_message_order() {
    let ten = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let private = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16);
    let remove = AddressPrefixOrf {
        action: OrfAction::Remove,
        prefix: None,
        ..orf_permit(3, 0, 0, ten)
    };
    let (manager, _out_rx, result) = orf_filter_after_one_message(
        WhenToRefresh::Immediate,
        &[
            vec![orf_permit(1, 0, 32, ten)],
            vec![orf_remove_all()],
            vec![orf_permit(2, 0, 32, private), orf_deny(3, 0, 32, ten)],
            vec![remove],
        ],
    );
    result.unwrap();
    let filter = &manager.peer_orf_filters[&peer_v4(Ipv4Addr::new(10, 0, 0, 2))]
        [&(Afi::Ipv4, Safi::Unicast)];
    assert_eq!(filter.len(), 1);
    assert!(filter.permits(&Prefix::V4(private)));
    assert!(!filter.permits(&Prefix::V4(ten)));
}

#[test]
fn orf_defer_groups_install_without_resync_or_gate_lift() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let (manager, _out_rx, result) = orf_filter_after_one_message(
        WhenToRefresh::Defer,
        &[
            vec![orf_permit(1, 0, 32, prefix)],
            vec![],
            vec![orf_permit(2, 0, 32, prefix)],
        ],
    );
    result.unwrap();
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 0);
    assert_eq!(
        manager.peer_orf_filters[&peer][&(Afi::Ipv4, Safi::Unicast)].len(),
        2
    );
    assert!(manager.peer_orf_pending[&peer].contains(&(Afi::Ipv4, Safi::Unicast)));
}

/// A malformed group resets the list (RFC 5291 §6) and forces the sweep even
/// under DEFER; the groups after it still install.
#[test]
fn orf_malformed_group_resets_and_later_groups_still_apply() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let ten = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let private = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16);
    let (manager, _out_rx, result) = orf_filter_after_one_message(
        WhenToRefresh::Defer,
        &[
            vec![orf_permit(1, 0, 32, ten)],
            // min length above max length.
            vec![orf_permit(2, 24, 16, ten)],
            vec![orf_permit(3, 0, 32, private)],
        ],
    );
    result.unwrap();
    let filter = &manager.peer_orf_filters[&peer][&(Afi::Ipv4, Safi::Unicast)];
    assert_eq!(filter.len(), 1);
    assert!(filter.permits(&Prefix::V4(private)));
    assert!(!filter.permits(&Prefix::V4(ten)));
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 1);
    assert!(
        manager.peer_orf_pending[&peer].contains(&(Afi::Ipv4, Safi::Unicast)),
        "a reset under DEFER leaves the gate up"
    );
}

/// A group over the entry limit is refused whole; the groups around it
/// install. Even with an Err reply, the RIB answers the accepted changes once.
#[test]
fn orf_capacity_rejected_group_keeps_the_other_groups_of_the_message() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let family = (Afi::Ipv4, Safi::Unicast);
    let cap = u32::try_from(crate::orf::MAX_ORF_ENTRIES).unwrap();
    let ten = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let private = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16);
    let (manager, mut out_rx, result) = orf_filter_after_one_message(
        WhenToRefresh::Immediate,
        &[
            vec![orf_permit(cap + 1, 0, 32, ten)],
            (0..=cap).map(|seq| orf_deny(seq, 0, 32, ten)).collect(),
            vec![orf_permit(cap + 2, 0, 32, private)],
        ],
    );
    assert!(result.unwrap_err().contains("installed filter retained"));
    let filter = &manager.peer_orf_filters[&peer][&family];
    assert_eq!(filter.len(), 2);
    assert!(filter.permits(&Prefix::V4(ten)));
    assert!(filter.permits(&Prefix::V4(private)));
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, 0);
    let updates: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
    assert_eq!(updates.len(), 1);
    assert_eq!(
        updates[0].refresh_markers,
        vec![
            (family.0, family.1, RouteRefreshSubtype::BoRR),
            (family.0, family.1, RouteRefreshSubtype::EoRR),
        ]
    );
    assert_eq!(
        counter_metric_value(
            &manager.metrics,
            "bgp_orf_capacity_rejections_total",
            &[("peer", "10.0.0.2"), ("family", "ipv4_unicast")],
        ),
        1.0
    );
}

/// The End-of-RIB a GR restarter is owed behind its gated table follows the
/// table the whole message selects, and is sent once.
#[tokio::test]
async fn gr_restarter_deferred_eor_follows_the_table_of_a_multi_group_orf() {
    let (tx, handle, target, _old_rx) = orf_setup().await;
    let family = (Afi::Ipv4, Safi::Unicast);
    let mut out_rx =
        gr_flap_and_reup(&tx, target, vec![family], ipv4_sendable(), vec![family]).await;
    let ten = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::PeerOrfUpdate {
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: WhenToRefresh::Immediate,
        groups: vec![
            vec![orf_permit(
                1,
                0,
                32,
                Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
            )],
            vec![orf_remove_all()],
            vec![orf_permit(2, 0, 32, ten)],
        ],
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    let updates = drain_until_eor(&mut out_rx, family).await;
    assert_eq!(
        prefixes_announced(&updates),
        vec![Prefix::V4(ten)],
        "only the final list's table precedes the End-of-RIB"
    );
    assert_eq!(
        updates
            .iter()
            .filter(|update| update.end_of_rib.contains(&family))
            .count(),
        1
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
            .await
            .is_err(),
        "nothing follows the one End-of-RIB"
    );
    drop(tx);
    handle.await.unwrap();
}

/// A DEFER filter installs for later announcements without sweeping, so a
/// small announcement queued behind it must be exported under it. Passing
/// the queued filter would export the route under the old one, and nothing
/// would withdraw it. The filter update keeps strict arrival order behind it.
#[tokio::test]
async fn an_update_queued_behind_a_defer_filter_is_exported_under_it() {
    let (tx, handle, target, mut out_rx) = orf_setup().await;
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Immediate,
        vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )],
    )
    .await;
    let _ = collect_announced(&mut out_rx, 2).await;
    let other = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    tx.send(registering_peer_up(other, 0)).await.unwrap();
    // A round trip: everything above is applied before the burst is queued.
    send_peer_orf(
        &tx,
        target,
        WhenToRefresh::Defer,
        vec![orf_permit(
            2,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )],
    )
    .await;

    let routes = |peer: PeerId, announced: Vec<Route>| RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let table = (0..20)
        .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::new(172, 16, n, 0), 24), source))
        .collect();
    let late = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    // Queued together: a table, the DEFER deny-all, then the small UPDATE.
    tx.try_send(routes(peer_v4(source), table)).unwrap();
    tx.try_send(RibUpdate::PeerOrfUpdate {
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        when: WhenToRefresh::Defer,
        groups: vec![vec![
            AddressPrefixOrf {
                action: OrfAction::RemoveAll,
                match_: OrfMatch::Permit,
                sequence: 0,
                min_len: 0,
                max_len: 0,
                prefix: None,
            },
            orf_deny(1, 0, 32, Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
        ]],
        reply: oneshot::channel().0,
    })
    .unwrap();
    tx.try_send(routes(
        other,
        vec![make_route(late, Ipv4Addr::new(10, 0, 0, 3))],
    ))
    .unwrap();
    drop(tx);
    handle.await.unwrap();

    let mut announced = Vec::new();
    while let Ok(update) = out_rx.try_recv().map(delivered) {
        announced.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(
        announced.len(),
        20,
        "the table ahead of the filter is exported"
    );
    assert!(
        !announced.contains(&Prefix::V4(late)),
        "the UPDATE behind the DEFER deny was exported under the old filter"
    );
}

/// The unmatchable warning names at most three entries and counts the rest.
#[tokio::test]
async fn orf_unmatchable_warning_limits_examples_to_three() {
    use std::sync::{Arc as StdArc, Mutex};

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let entries: Vec<AddressPrefixOrf> = (0..5)
        .map(|seq| {
            orf_permit(
                seq,
                0,
                4,
                Ipv4Prefix::new(Ipv4Addr::new(10, u8::try_from(seq).unwrap(), 0, 0), 16),
            )
        })
        .collect();
    let (mut manager, _out_rx) = manager_with_outbound_peer(peer);
    let captured = StdArc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: StdArc::clone(&captured),
    };
    tracing::subscriber::with_default(subscriber, || {
        let (mut warm, _warm_rx) = manager_with_outbound_peer(peer);
        let (warm_reply, _) = oneshot::channel();
        warm.handle_peer_orf_update(
            peer,
            Afi::Ipv4,
            Safi::Unicast,
            WhenToRefresh::Defer,
            std::slice::from_ref(&entries),
            warm_reply,
        );
        tracing::callsite::rebuild_interest_cache();
        captured.lock().unwrap().clear();

        let (reply, _) = oneshot::channel();
        manager.handle_peer_orf_update(
            peer,
            Afi::Ipv4,
            Safi::Unicast,
            WhenToRefresh::Defer,
            std::slice::from_ref(&entries),
            reply,
        );
    });

    let events = captured.lock().unwrap();
    let warned: Vec<&CapturedFields> = events
        .iter()
        .filter(|fields| {
            fields
                .0
                .get("message")
                .is_some_and(|message| message.contains("can never match"))
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "one warning for the whole message: {events:?}"
    );
    let fields = warned[0];
    assert_eq!(
        fields.0["examples"].matches(" min ").count(),
        3,
        "examples are capped at three: {fields:?}"
    );
    assert_eq!(fields.0["omitted"], "2", "{fields:?}");
}

/// The RIB's ORF WARNs follow a per-session power-of-two schedule. The
/// schedule lives in the live session, so an empty-filter reap from a
/// malformed or capacity rejection does not reset it.
#[tokio::test]
async fn orf_rib_warnings_follow_the_session_schedule_across_reaps() {
    use std::sync::{Arc as StdArc, Mutex};

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, _out_rx) = manager_with_outbound_peer(peer);
    manager.live_sessions.insert(
        peer,
        vec![LiveSessionRecord::test_record(65002, mpsc::channel(1).0)],
    );
    let captured = StdArc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureSubscriber {
        level: tracing::Level::WARN,
        events: StdArc::clone(&captured),
    };
    let warning_count = |needle: &str| {
        captured
            .lock()
            .unwrap()
            .iter()
            .filter(|fields| {
                fields
                    .0
                    .get("message")
                    .is_some_and(|message| message.contains(needle))
            })
            .count()
    };
    let capture = subscriber.scoped();
    let send = |manager: &mut RibManager, when: WhenToRefresh, groups: &[Vec<AddressPrefixOrf>]| {
        let (reply, _) = oneshot::channel();
        manager.handle_peer_orf_update(peer, Afi::Ipv4, Safi::Unicast, when, groups, reply);
    };

    let malformed = orf_permit(1, 10, 5, Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
    for _ in 0..3 {
        send(&mut manager, WhenToRefresh::Immediate, &[vec![malformed]]);
    }
    let unmatchable = orf_permit(2, 0, 4, Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
    send(&mut manager, WhenToRefresh::Immediate, &[vec![unmatchable]]);
    let remove_all = AddressPrefixOrf {
        action: OrfAction::RemoveAll,
        match_: OrfMatch::Permit,
        sequence: 0,
        min_len: 0,
        max_len: 0,
        prefix: None,
    };
    for _ in 0..2 {
        send(&mut manager, WhenToRefresh::Immediate, &[vec![remove_all]]);
        send(&mut manager, WhenToRefresh::Immediate, &[vec![unmatchable]]);
    }
    let capacity: Vec<AddressPrefixOrf> = (0..=u32::try_from(crate::orf::MAX_ORF_ENTRIES).unwrap())
        .map(|seq| orf_permit(seq, 0, 32, Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8)))
        .collect();
    // Start each capacity rejection from an empty (reaped) filter.
    send(&mut manager, WhenToRefresh::Immediate, &[vec![remove_all]]);
    for _ in 0..3 {
        send(
            &mut manager,
            WhenToRefresh::Defer,
            std::slice::from_ref(&capacity),
        );
    }
    for _ in 0..3 {
        send(&mut manager, WhenToRefresh::Unknown(7), &[vec![]]);
    }

    // A replacement session starts a fresh record: its first malformed
    // message logs again.
    manager.live_sessions.insert(
        peer,
        vec![LiveSessionRecord::test_record(65002, mpsc::channel(1).0)],
    );
    send(&mut manager, WhenToRefresh::Immediate, &[vec![malformed]]);
    drop(capture);

    assert_eq!(
        warning_count("malformed ORF entry"),
        3,
        "two plus the new session"
    );
    assert_eq!(warning_count("can never match"), 2);
    assert_eq!(warning_count("ORF entry limit exceeded"), 2);
    assert_eq!(warning_count("unknown ORF When-to-refresh"), 2);
    let family = manager
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_orf_capacity_rejections_total")
        .expect("capacity metric");
    let value: f64 = family
        .get_metric()
        .iter()
        .map(|metric| metric.get_counter().get_value())
        .sum();
    assert_eq!(value, 3.0, "metrics count every capacity rejection");
}

/// Helper: register a dual-stack peer with IPv4 ORF negotiated, seeded with
/// IPv4 and IPv6 routes, and drain its initial advertisements.
fn seeded_multi_family_orf_manager(
    peer: PeerId,
    capacity: usize,
) -> (
    RibManager,
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    Ipv4Prefix,
    Ipv4Prefix,
    Ipv6Prefix,
) {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_ip);
    let p1 = Ipv4Prefix::new(Ipv4Addr::new(10, 10, 1, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(10, 10, 2, 0), 24);
    let v6 = Ipv6Prefix::new("2001:db8:200::".parse().unwrap(), 48);
    register_test_peer(&mut manager, source, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(p1, source_ip),
            make_route(p2, source_ip),
            make_v6_route(v6, "2001:db8::1".parse().unwrap()),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    let (out_tx, mut out_rx) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 7,
        peer,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx.clone(),
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_llgr_families: vec![],
    });
    while out_rx.try_recv().is_ok() {}
    // Lift the IPv4 gate with permit-all so both p1 and p2 are advertised.
    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![orf_permit(
            1,
            0,
            32,
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
        )]],
    )
    .unwrap();
    while out_rx.try_recv().is_ok() {}
    (manager, out_tx, out_rx, p1, p2, v6)
}

/// An IMMEDIATE ORF update for IPv4 must answer only IPv4 (BoRR/EoRR, IPv4
/// withdrawals/announcements) and must never re-advertise IPv6.
/// Red proof: routing IMMEDIATE through `distribute_scoped_resync` re-sends
/// IPv6 on the wire and omits BoRR/EoRR.
#[test]
fn immediate_orf_refresh_does_not_resend_other_families() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let (mut manager, _out_tx, mut out_rx, p1, p2, v6) = seeded_multi_family_orf_manager(peer, 16);

    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![
            orf_remove_all(),
            orf_permit(10, 0, 32, p1),
            orf_deny(20, 0, 32, p2),
        ]],
    )
    .unwrap();

    let updates: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
    assert_eq!(updates.len(), 1, "exactly one family-scoped refresh answer");
    let u = &updates[0];
    let announced: Vec<Prefix> = u.announce.iter().map(|r| r.prefix).collect();
    let withdrawn: Vec<Prefix> = u.unicast_withdrawals().map(|(p, _)| *p).collect();
    assert!(
        !announced.contains(&Prefix::V6(v6)),
        "IPv6 must not be re-advertised by an IPv4 IMMEDIATE ORF; announced={announced:?}"
    );
    assert_eq!(announced, vec![Prefix::V4(p1)]);
    assert_eq!(withdrawn, vec![Prefix::V4(p2)]);
    assert_eq!(
        u.refresh_markers,
        vec![
            (v4.0, v4.1, RouteRefreshSubtype::BoRR),
            (v4.0, v4.1, RouteRefreshSubtype::EoRR),
        ]
    );
    assert!(u.end_of_rib.is_empty(), "no trailing legacy EoR");
}

/// Deferred IMMEDIATE ORF answers across every deferral condition (full writer,
/// live whole-table operation, dirty peer, outbound prefix limit, and active
/// selection hold): the new filter takes effect immediately so newly denied
/// routes are never announced in between, and the deferred answer arrives once
/// later with the latest filter.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single test exercises all five deferral conditions for IMMEDIATE ORF"
)]
fn immediate_orf_deferred_answers_apply_filter_immediately_and_answer_once() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_ip);
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let p3 = Ipv4Prefix::new(Ipv4Addr::new(10, 10, 3, 0), 24);
    let v4_markers = vec![
        (v4.0, v4.1, RouteRefreshSubtype::BoRR),
        (v4.0, v4.1, RouteRefreshSubtype::EoRR),
    ];

    // (a) Writer full: filter applies at once, a second IMMEDIATE replaces it
    // while full, a newly denied route arriving in between is never announced,
    // and draining produces one answer with the latest filter.
    {
        let (mut manager, out_tx, mut out_rx, p1, p2, _v6) =
            seeded_multi_family_orf_manager(peer, 4);
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        assert!(manager.pending_refresh[&peer].contains(&v4));
        // Second IMMEDIATE filter while still full: permits only p2, denies p1 and p3.
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p2)]],
        )
        .unwrap();
        // Drain filler envelopes, then ingest p3 (denied by latest filter).
        while out_rx.try_recv().is_ok() {}
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_route(p3, source_ip)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        assert!(
            out_rx.try_recv().is_err(),
            "route denied by already-installed filter must never be announced before deferred refresh"
        );
        manager.retry_deferred_refreshes(std::time::Instant::now());
        let updates: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(updates.len(), 1, "deferred answer sent exactly once");
        assert_eq!(updates[0].refresh_markers, v4_markers);
        assert_eq!(updates[0].end_of_rib, [] as [(Afi, Safi); 0]);
        assert_eq!(
            updates[0]
                .announce
                .iter()
                .map(|r| r.prefix)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p2)]
        );
        assert_eq!(
            updates[0]
                .unicast_withdrawals()
                .map(|(p, _)| *p)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p1)]
        );
        manager.retry_deferred_refreshes(std::time::Instant::now());
        assert!(out_rx.try_recv().is_err(), "no second deferred answer");
    }

    // (b) Whole-table work running (live OutboundOperation latch): IMMEDIATE
    // ORF defers without double-stacking a second whole-table envelope, applies
    // the filter immediately, and answers once once the latch drops.
    {
        let (mut manager, _out_tx, mut out_rx, p1, p2, _v6) =
            seeded_multi_family_orf_manager(peer, 8);
        // Trigger a first whole-table refresh and leave its envelope in out_rx
        // so its latch stays live.
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer,
            session_id: 7,
            afi: v4.0,
            safi: v4.1,
        });
        assert!(manager.outbound_operation_live(peer));
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        assert!(manager.pending_refresh[&peer].contains(&v4));
        // Live route denied by new filter must not be announced while latch is held.
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_route(p3, source_ip)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        // Pop the first refresh envelope (releasing its latch); no p3 envelope exists.
        let first = out_rx.try_recv().map(delivered).unwrap();
        assert_eq!(first.refresh_markers, v4_markers);
        assert!(out_rx.try_recv().is_err());
        assert!(!manager.outbound_operation_live(peer));
        manager.retry_deferred_refreshes(std::time::Instant::now());
        let updates: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].refresh_markers, v4_markers);
        assert_eq!(updates[0].end_of_rib, [] as [(Afi, Safi); 0]);
        assert_eq!(
            updates[0]
                .announce
                .iter()
                .map(|r| r.prefix)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p1)]
        );
        assert_eq!(
            updates[0]
                .unicast_withdrawals()
                .map(|(p, _)| *p)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p2)]
        );
        manager.retry_deferred_refreshes(std::time::Instant::now());
        assert!(out_rx.try_recv().is_err());
    }

    // (c) Dirty peer with full writer: resync respects the new filter (never
    // announces newly denied p3), withdraws p2, and retries the deferred
    // refresh once with BoRR/EoRR.
    {
        let (mut manager, out_tx, mut out_rx, p1, p2, _v6) =
            seeded_multi_family_orf_manager(peer, 4);
        manager.mark_outbound_dirty(peer);
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        assert!(manager.dirty_peers.contains(&peer));
        assert!(manager.pending_refresh[&peer].contains(&v4));
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_route(p3, source_ip)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        while out_rx.try_recv().is_ok() {}

        let mut marker_envelopes = 0usize;
        let mut saw_denied_announce = false;
        let mut saw_p2_withdraw = false;
        let mut saw_p1_announce = false;
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            while let Ok(u) = out_rx.try_recv().map(delivered) {
                if u.announce
                    .iter()
                    .any(|r| r.prefix == Prefix::V4(p2) || r.prefix == Prefix::V4(p3))
                {
                    saw_denied_announce = true;
                }
                if u.unicast_withdrawals().any(|(p, _)| *p == Prefix::V4(p2)) {
                    saw_p2_withdraw = true;
                }
                if u.announce.iter().any(|r| r.prefix == Prefix::V4(p1)) {
                    saw_p1_announce = true;
                }
                if !u.refresh_markers.is_empty() {
                    assert_eq!(u.refresh_markers, v4_markers);
                    assert_eq!(u.end_of_rib, [] as [(Afi, Safi); 0]);
                    marker_envelopes += 1;
                }
            }
        }
        assert!(!saw_denied_announce, "denied p2/p3 must never be announced");
        assert!(saw_p2_withdraw, "denied p2 must be withdrawn");
        assert!(saw_p1_announce, "permitted p1 must be announced");
        assert_eq!(marker_envelopes, 1, "BoRR/EoRR pair emitted exactly once");
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(!manager.pending_refresh.contains_key(&peer));
    }

    // (d) Peer blocked by an outbound prefix limit (limit=1, p1 advertised,
    // p2 blocked): IMMEDIATE ORF denying p1 and permitting p2 withdraws p1 and
    // admits p2 inside one BoRR/EoRR answer; denying p2 keeps p2 unannounced
    // even when the limit is later raised.
    {
        let (mut manager, _out_tx, mut out_rx, p1, p2, _v6) =
            seeded_multi_family_orf_manager(peer, 16);
        // Narrow to p1 alone first so usage=1 fits limit=1, then install limit=1.
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        while out_rx.try_recv().is_ok() {}
        let cfg = super::outbound_prefix_limits::limit_config(&[(peer, Some(1), None)], &[]);
        super::outbound_prefix_limits::prepare(&mut manager, 1, cfg).unwrap();
        super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
        // Permit both -> p2 is blocked by limit=1.
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all()]],
        )
        .unwrap();
        while out_rx.try_recv().is_ok() {}
        assert!(manager.outbound_blocking(peer, Afi::Ipv4));

        // Now deny p1 and permit p2 -> withdrawal frees quota inside the refresh answer.
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p2)]],
        )
        .unwrap();
        let updates: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].refresh_markers, v4_markers);
        assert_eq!(updates[0].end_of_rib, [] as [(Afi, Safi); 0]);
        assert_eq!(
            updates[0]
                .unicast_withdrawals()
                .map(|(p, _)| *p)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p1)]
        );
        assert_eq!(
            updates[0]
                .announce
                .iter()
                .map(|r| r.prefix)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p2)]
        );
    }

    // (e) Selection still deferred: two back-to-back IMMEDIATE ORF updates
    // during a selection hold collapse into one release answer using the latest
    // filter, with no markers before initial EoR and no second EoR.
    {
        let (_tx, rx) = mpsc::channel(16);
        let p1 = Ipv4Prefix::new(Ipv4Addr::new(10, 10, 1, 0), 24);
        let p2 = Ipv4Prefix::new(Ipv4Addr::new(10, 10, 2, 0), 24);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: source.into(),
                    families: vec![v4],
                }],
            });
        let (src_tx, _src_rx) = mpsc::channel(16);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: source,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([v4]),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 1,
            peer: source,
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: src_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: source,
            announced: vec![make_route(p1, source_ip), make_route(p2, source_ip)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        assert!(manager.selection_convergence_held(v4));

        let (out_tx, mut out_rx) = mpsc::channel(16);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 7,
            peer,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![v4],
            negotiated_llgr_families: vec![],
        });
        assert!(out_rx.try_recv().is_err());

        // First IMMEDIATE permits p1, second replaces with p2 while still held.
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p2)]],
        )
        .unwrap();
        assert!(
            out_rx.try_recv().is_err(),
            "nothing sent while selection held"
        );

        manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: 1,
            afi: v4.0,
            safi: v4.1,
        });
        drain_unicast_release(&mut manager);
        drain_resync_ticks(&mut manager);
        assert!(!manager.selection_convergence_held(v4));
        let mut announced = Vec::new();
        let mut eors = Vec::new();
        while let Ok(u) = out_rx.try_recv().map(delivered) {
            assert!(
                u.refresh_markers.is_empty(),
                "no BoRR/EoRR before initial EoR on selection release"
            );
            announced.extend(u.announce.iter().map(|r| r.prefix));
            eors.extend(u.end_of_rib);
        }
        assert_eq!(
            announced,
            vec![Prefix::V4(p2)],
            "only latest filter p2 sent, once"
        );
        assert_eq!(eors, vec![v4], "exactly one initial EoR");
        assert!(!manager.pending_refresh.contains_key(&peer));
    }
}

/// Sequences of IMMEDIATE ORF filters, plain ROUTE-REFRESH in both orders,
/// REMOVE-ALL, and multi-group IMMEDIATE messages each emit clean `BoRR`/`EoRR`
/// brackets with the expected routes and `EoR` suppression semantics.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single test exercises back-to-back IMMEDIATE, plain refresh in both orders, REMOVE-ALL, and multi-group ORF"
)]
fn immediate_orf_combinations_back_to_back_plain_remove_all_multi_group() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v4_markers = vec![
        (v4.0, v4.1, RouteRefreshSubtype::BoRR),
        (v4.0, v4.1, RouteRefreshSubtype::EoRR),
    ];
    let (mut manager, _out_tx, mut out_rx, p1, p2, _v6) = seeded_multi_family_orf_manager(peer, 16);

    // 1. Two IMMEDIATE filters back-to-back (drained between calls).
    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
    )
    .unwrap();
    let u1 = out_rx.try_recv().map(delivered).unwrap();
    assert_eq!(u1.refresh_markers, v4_markers);
    assert_eq!(u1.end_of_rib, [] as [(Afi, Safi); 0]);
    assert_eq!(
        u1.announce.iter().map(|r| r.prefix).collect::<Vec<_>>(),
        vec![Prefix::V4(p1)]
    );
    assert_eq!(
        u1.unicast_withdrawals()
            .map(|(p, _)| *p)
            .collect::<Vec<_>>(),
        vec![Prefix::V4(p2)]
    );

    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p2)]],
    )
    .unwrap();
    let u2 = out_rx.try_recv().map(delivered).unwrap();
    assert_eq!(u2.refresh_markers, v4_markers);
    assert_eq!(u2.end_of_rib, [] as [(Afi, Safi); 0]);
    assert_eq!(
        u2.announce.iter().map(|r| r.prefix).collect::<Vec<_>>(),
        vec![Prefix::V4(p2)]
    );
    assert_eq!(
        u2.unicast_withdrawals()
            .map(|(p, _)| *p)
            .collect::<Vec<_>>(),
        vec![Prefix::V4(p1)]
    );

    // 2. IMMEDIATE followed by plain ROUTE-REFRESH.
    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
    )
    .unwrap();
    let u_imm = out_rx.try_recv().map(delivered).unwrap();
    assert_eq!(u_imm.refresh_markers, v4_markers);
    assert_eq!(u_imm.end_of_rib, [] as [(Afi, Safi); 0]);

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 7,
        afi: v4.0,
        safi: v4.1,
    });
    let u_plain = out_rx.try_recv().map(delivered).unwrap();
    assert_eq!(u_plain.refresh_markers, v4_markers);
    assert_eq!(u_plain.end_of_rib, vec![v4]);
    assert_eq!(
        u_plain
            .announce
            .iter()
            .map(|r| r.prefix)
            .collect::<Vec<_>>(),
        vec![Prefix::V4(p1)]
    );

    // 3. Plain ROUTE-REFRESH followed by IMMEDIATE REMOVE-ALL.
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 7,
        afi: v4.0,
        safi: v4.1,
    });
    let _ = out_rx.try_recv().map(delivered).unwrap();

    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![orf_remove_all()]],
    )
    .unwrap();
    let u_rem = out_rx.try_recv().map(delivered).unwrap();
    assert_eq!(u_rem.refresh_markers, v4_markers);
    assert_eq!(u_rem.end_of_rib, [] as [(Afi, Safi); 0]);
    let mut rem_announced: Vec<Prefix> = u_rem.announce.iter().map(|r| r.prefix).collect();
    rem_announced.sort();
    let mut expected_both = vec![Prefix::V4(p1), Prefix::V4(p2)];
    expected_both.sort();
    assert_eq!(rem_announced, expected_both);

    // 4. Several ORF groups in one IMMEDIATE message -> one BoRR/EoRR pair.
    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![
            vec![orf_permit(10, 0, 32, p1)],
            vec![orf_deny(20, 0, 32, p2)],
        ],
    )
    .unwrap();
    let u_multi = out_rx.try_recv().map(delivered).unwrap();
    assert!(out_rx.try_recv().is_err(), "one message yields one answer");
    assert_eq!(u_multi.refresh_markers, v4_markers);
    assert_eq!(u_multi.end_of_rib, [] as [(Afi, Safi); 0]);
    assert_eq!(
        u_multi
            .announce
            .iter()
            .map(|r| r.prefix)
            .collect::<Vec<_>>(),
        vec![Prefix::V4(p1)]
    );
    assert_eq!(
        u_multi
            .unicast_withdrawals()
            .map(|(p, _)| *p)
            .collect::<Vec<_>>(),
        vec![Prefix::V4(p2)]
    );
}

/// Work per RIB turn: a single-best IMMEDIATE ORF refresh walks only the
/// requested family's Loc-RIB winners (never every source peer's Adj-RIB-In and
/// never unrelated families), staying flat as source-peer count grows 8 -> 32.
/// Red proof: removing the single-best guard around `self.ribs.values()` in
/// `send_route_refresh_response_with_readiness` makes `refresh adj-rib-in slots`
/// grow linearly with `K`.
#[test]
fn immediate_orf_single_best_work_stays_flat_across_source_peers() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v6 = (Afi::Ipv6, Safi::Unicast);
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 200));
    let v4_prefixes: Vec<Ipv4Prefix> = (0_u8..4)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, i * 16), 28))
        .collect();
    let v6_prefixes: Vec<Ipv6Prefix> = (0_u16..4)
        .map(|i| Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0x300 + i, 0, 0, 0, 0, 0), 48))
        .collect();

    let measure = |sources: usize| {
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        for s in 0..sources {
            let ip = Ipv4Addr::new(10, 20, 0, u8::try_from(s + 1).unwrap());
            let peer = peer_v4(ip);
            register_test_peer(&mut manager, peer, 0);
            let mut announced: Vec<_> = v4_prefixes
                .iter()
                .map(|p| make_route(*p, ip))
                .chain(
                    v6_prefixes
                        .iter()
                        .map(|p| make_v6_route(*p, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
                )
                .collect();
            for route in &mut announced {
                set_peer(route, peer);
            }
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            drain_route_chunks(&mut manager);
        }
        let (out_tx, mut out_rx) = mpsc::channel(16);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 7,
            peer: target,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: vec![v4, v6, vpn],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![v4],
            negotiated_llgr_families: vec![],
        });
        while out_rx.try_recv().is_ok() {}
        push_orf_groups(
            &mut manager,
            target,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all()]],
        )
        .unwrap();
        while out_rx.try_recv().is_ok() {}

        let (res, work) = crate::manager::grouped_move_work::measured(|| {
            push_orf_groups(
                &mut manager,
                target,
                WhenToRefresh::Immediate,
                vec![vec![
                    orf_remove_all(),
                    orf_permit(10, 0, 32, v4_prefixes[0]),
                ]],
            )
        });
        res.unwrap();
        let u = out_rx.try_recv().map(delivered).unwrap();
        assert_eq!(u.announce.len(), 1);
        assert_eq!(u.unicast_withdrawals().count(), v4_prefixes.len() - 1);
        (
            work.total("refresh adj-rib-in slots"),
            work.total("best route lookups"),
            work.total("vpn route iter visits"),
        )
    };

    let small = measure(8);
    let large = measure(32);
    assert_eq!(small, (0, v4_prefixes.len(), 0), "K=8: {small:?}");
    assert_eq!(large, small, "K=32 must stay flat vs K=8: {large:?}");
}

/// Before the initial End-of-RIB, an IMMEDIATE ORF during a selection hold
/// keeps the paced release path on a large table (> 2 * 1,024 routes): rows
/// stream across multiple ticks with at most `2 * 1_024` rows per tick, no
/// `BoRR`/`EoRR`, and one initial `EoR` at the end.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "seeds 5,000 routes under selection deferral and checks paced release for both ERR modes"
)]
fn immediate_orf_during_selection_hold_releases_paced() {
    const ROUTES: u32 = 5_000;
    const MAX_PER_TICK: usize = 2 * 1_024;

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_ip);
    let v4 = (Afi::Ipv4, Safi::Unicast);
    for enhanced in [true, false] {
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: source.into(),
                    families: vec![v4],
                }],
            });
        let (src_tx, _src_rx) = mpsc::channel(16);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: source,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([v4]),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 1,
            peer: source,
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: src_tx,
            export_policy: None,
            sendable_families: vec![v4],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: source,
            announced: (0..ROUTES)
                .map(|n| {
                    make_route(
                        Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + n * 256), 24),
                        source_ip,
                    )
                })
                .collect(),
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);

        let (out_tx, mut out_rx) = mpsc::channel(2);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 7,
            peer_restart_state: false,
            peer_gr_helper: false,
            peer_restart_time: 0,
            peer_gr_families: vec![],
            peer_enhanced_refresh: enhanced,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 7,
            peer,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: vec![v4],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![v4],
            negotiated_llgr_families: vec![],
        });
        assert!(out_rx.try_recv().is_err());

        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_permit(
                1,
                0,
                32,
                Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
            )]],
        )
        .unwrap();
        assert!(out_rx.try_recv().is_err());

        manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: 1,
            afi: v4.0,
            safi: v4.1,
        });
        drain_unicast_release(&mut manager);

        let mut ticks_with_rows = 0usize;
        let mut total_rows = 0usize;
        let mut max_rows_in_tick = 0usize;
        let mut eors = Vec::new();
        let drain = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
                     ticks: &mut usize,
                     total: &mut usize,
                     max_tick: &mut usize,
                     eors: &mut Vec<(Afi, Safi)>| {
            let mut tick_rows = 0usize;
            while let Ok(u) = rx.try_recv().map(delivered) {
                assert_eq!(
                    u.refresh_markers,
                    [] as [(Afi, Safi, RouteRefreshSubtype); 0],
                    "no BoRR/EoRR before initial EoR"
                );
                tick_rows += u.announce.len();
                eors.extend(u.end_of_rib);
            }
            if tick_rows > 0 {
                *ticks += 1;
                *total += tick_rows;
                *max_tick = (*max_tick).max(tick_rows);
            }
        };
        drain(
            &mut out_rx,
            &mut ticks_with_rows,
            &mut total_rows,
            &mut max_rows_in_tick,
            &mut eors,
        );
        for _ in 0..32 {
            manager.resync_dirty_peers_bounded();
            drain(
                &mut out_rx,
                &mut ticks_with_rows,
                &mut total_rows,
                &mut max_rows_in_tick,
                &mut eors,
            );
        }
        assert_eq!(
            total_rows, ROUTES as usize,
            "enhanced={enhanced}: all permitted routes delivered"
        );
        assert!(
            max_rows_in_tick <= MAX_PER_TICK,
            "enhanced={enhanced}: release must stay paced: max_rows_in_tick={max_rows_in_tick} > {MAX_PER_TICK}"
        );
        assert!(
            ticks_with_rows >= 3,
            "enhanced={enhanced}: 5,000 routes must span multiple paced ticks, got {ticks_with_rows}"
        );
        assert_eq!(
            eors,
            vec![v4],
            "enhanced={enhanced}: exactly one initial EoR"
        );
    }
}

/// Merging a deferred plain ROUTE-REFRESH and a deferred IMMEDIATE ORF under a
/// full writer preserves the trailing `EoR` for non-ERR peers regardless of
/// arrival order, while keeping `BoRR`/`EoRR` for ERR peers and the latest ORF
/// filter. Two merged IMMEDIATE ORFs without a plain refresh keep `end_of_rib`
/// empty.
#[test]
fn immediate_orf_merged_with_plain_refresh_keeps_trailing_eor_in_both_orders() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v4_markers = vec![
        (v4.0, v4.1, RouteRefreshSubtype::BoRR),
        (v4.0, v4.1, RouteRefreshSubtype::EoRR),
    ];

    for plain_first in [true, false] {
        let (mut manager, out_tx, mut out_rx, p1, p2, _v6) =
            seeded_multi_family_orf_manager(peer, 4);
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        let send_plain = |m: &mut RibManager| {
            m.handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer,
                session_id: 7,
                afi: v4.0,
                safi: v4.1,
            });
        };
        if plain_first {
            send_plain(&mut manager);
        }
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        if !plain_first {
            send_plain(&mut manager);
        }
        assert!(manager.pending_refresh[&peer].contains(&v4));
        assert!(
            !manager.pending_refresh_suppress_eor.contains(&(peer, v4)),
            "plain_first={plain_first}: merged plain refresh must clear EoR suppression"
        );
        while out_rx.try_recv().is_ok() {}

        manager.retry_deferred_refreshes(std::time::Instant::now());
        let updates: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(updates.len(), 1, "plain_first={plain_first}");
        assert_eq!(
            updates[0].refresh_markers, v4_markers,
            "plain_first={plain_first}"
        );
        assert_eq!(
            updates[0].end_of_rib,
            vec![v4],
            "plain_first={plain_first}: merged answer carries trailing EoR for legacy peers"
        );
        assert_eq!(
            updates[0]
                .announce
                .iter()
                .map(|r| r.prefix)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p1)]
        );
        assert_eq!(
            updates[0]
                .unicast_withdrawals()
                .map(|(p, _)| *p)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p2)]
        );
        assert!(!manager.pending_refresh.contains_key(&peer));
        assert!(!manager.pending_refresh_suppress_eor.contains(&(peer, v4)));
    }
}

/// If a plain ROUTE-REFRESH was queued while the writer was full, the writer
/// drains, and an IMMEDIATE ORF arrives before the resync tick (so the
/// IMMEDIATE is answered directly and retires the queued entry), the answer
/// keeps the queued plain refresh's trailing End-of-RIB for non-ERR peers and
/// `BoRR`/`EoRR` for ERR peers. When only an IMMEDIATE was queued and another
/// IMMEDIATE is answered directly, no End-of-RIB is emitted.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers queued plain refresh (ERR and non-ERR) and queued IMMEDIATE followed by direct IMMEDIATE"
)]
fn immediate_orf_answered_directly_after_queued_plain_refresh_keeps_eor() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v4_markers = vec![
        (v4.0, v4.1, RouteRefreshSubtype::BoRR),
        (v4.0, v4.1, RouteRefreshSubtype::EoRR),
    ];

    // (1) Plain refresh queued while writer full -> writer drains -> IMMEDIATE
    // answered directly before resync tick -> carries trailing EoR and BoRR/EoRR.
    for enhanced in [true, false] {
        let (mut manager, out_tx, mut out_rx, p1, p2, _v6) =
            seeded_multi_family_orf_manager(peer, 4);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 7,
            peer_restart_state: false,
            peer_gr_helper: false,
            peer_restart_time: 0,
            peer_gr_families: vec![],
            peer_enhanced_refresh: enhanced,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer,
            session_id: 7,
            afi: v4.0,
            safi: v4.1,
        });
        assert!(manager.pending_refresh[&peer].contains(&v4));
        assert!(!manager.pending_refresh_suppress_eor.contains(&(peer, v4)));

        // Writer drains BEFORE any resync tick runs.
        while out_rx.try_recv().is_ok() {}

        // IMMEDIATE ORF arrives and is answered directly, clearing the queued plain request.
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        let mut updates = Vec::new();
        for _ in 0..4 {
            while let Ok(u) = out_rx.try_recv().map(delivered) {
                updates.push(u);
            }
            manager.resync_dirty_peers_bounded();
        }
        assert_eq!(
            updates.len(),
            1,
            "enhanced={enhanced}: single direct answer"
        );
        assert_eq!(
            updates[0].refresh_markers, v4_markers,
            "enhanced={enhanced}"
        );
        assert_eq!(
            updates[0].end_of_rib,
            vec![v4],
            "enhanced={enhanced}: direct answer keeps queued plain refresh's EoR"
        );
        assert_eq!(
            updates[0]
                .announce
                .iter()
                .map(|r| r.prefix)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p1)]
        );
        assert_eq!(
            updates[0]
                .unicast_withdrawals()
                .map(|(p, _)| *p)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p2)]
        );
        assert!(!manager.pending_refresh.contains_key(&peer));
        assert!(!manager.pending_refresh_suppress_eor.contains(&(peer, v4)));
    }

    // (2) Only an IMMEDIATE queued while writer full -> writer drains -> second
    // IMMEDIATE answered directly before resync tick -> still no trailing EoR.
    {
        let (mut manager, out_tx, mut out_rx, p1, p2, _v6) =
            seeded_multi_family_orf_manager(peer, 4);
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p2)]],
        )
        .unwrap();
        assert!(manager.pending_refresh[&peer].contains(&v4));
        assert!(manager.pending_refresh_suppress_eor.contains(&(peer, v4)));

        while out_rx.try_recv().is_ok() {}

        push_orf_groups(
            &mut manager,
            peer,
            WhenToRefresh::Immediate,
            vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
        )
        .unwrap();
        let mut updates = Vec::new();
        for _ in 0..4 {
            while let Ok(u) = out_rx.try_recv().map(delivered) {
                updates.push(u);
            }
            manager.resync_dirty_peers_bounded();
        }
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].refresh_markers, v4_markers);
        assert_eq!(
            updates[0].end_of_rib,
            [] as [(Afi, Safi); 0],
            "two IMMEDIATE ORFs with no plain refresh must emit no EoR"
        );
        assert_eq!(
            updates[0]
                .announce
                .iter()
                .map(|r| r.prefix)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p1)]
        );
        assert_eq!(
            updates[0]
                .unicast_withdrawals()
                .map(|(p, _)| *p)
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p2)]
        );
        assert!(!manager.pending_refresh.contains_key(&peer));
        assert!(!manager.pending_refresh_suppress_eor.contains(&(peer, v4)));
    }
}

/// After the family's initial End-of-RIB, a malformed `IMMEDIATE` ORF update
/// resets that family's filter and answers only that family with the complete
/// unfiltered table (`BoRR`/`EoRR`, no trailing `EoR`), leaving other families
/// untouched.
#[test]
fn malformed_immediate_orf_after_eor_resets_and_refreshes_single_family() {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v4_markers = vec![
        (v4.0, v4.1, RouteRefreshSubtype::BoRR),
        (v4.0, v4.1, RouteRefreshSubtype::EoRR),
    ];
    let (mut manager, _out_tx, mut out_rx, p1, p2, v6) = seeded_multi_family_orf_manager(peer, 16);

    // Narrow filter to p1 only, drain the answer.
    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![orf_remove_all(), orf_permit(10, 0, 32, p1)]],
    )
    .unwrap();
    while out_rx.try_recv().is_ok() {}
    assert!(manager.peer_orf_filters.contains_key(&peer));

    // Send a malformed IMMEDIATE entry (max_len=40 > 32 for IPv4): resets
    // IPv4's filter and re-advertises the complete IPv4 table with BoRR/EoRR,
    // no trailing EoR, and without touching IPv6.
    let malformed = AddressPrefixOrf {
        action: OrfAction::Add,
        match_: OrfMatch::Permit,
        sequence: 9,
        min_len: 0,
        max_len: 40,
        prefix: Some(Prefix::V4(p1)),
    };
    push_orf_groups(
        &mut manager,
        peer,
        WhenToRefresh::Immediate,
        vec![vec![malformed]],
    )
    .unwrap();
    assert!(!manager.peer_orf_filters.contains_key(&peer));

    let updates: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].refresh_markers, v4_markers);
    assert_eq!(updates[0].end_of_rib, [] as [(Afi, Safi); 0]);
    let mut announced: Vec<_> = updates[0].announce.iter().map(|r| r.prefix).collect();
    announced.sort();
    assert_eq!(
        announced,
        vec![Prefix::V4(p1), Prefix::V4(p2)],
        "malformed IMMEDIATE resets filter and refreshes full IPv4 table only"
    );
    assert!(
        !announced.contains(&Prefix::V6(v6)),
        "IPv6 must not be re-sent by an IPv4 malformed IMMEDIATE ORF"
    );
    assert_eq!(
        updates[0].unicast_withdrawals().count(),
        0,
        "no withdrawals on unfiltered reset"
    );
}

#[derive(Clone, Copy, Debug)]
enum DeferReceiverKind {
    SingleBest,
    AddPath,
    PerClientBest,
    ResolvedOrr,
}

#[derive(Clone, Copy, Debug)]
enum DeferDirection {
    PermitToDeny,
    DenyToPermit,
}

#[derive(Clone, Copy, Debug)]
enum DeferTrigger {
    NonBestCandidateUpdate,
    BestPathChange,
    PlainRouteRefresh,
    ConcludingImmediateOrf,
}

fn add_community_export_chain(community: u32) -> rustbgpd_policy::PolicyChain {
    rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![rustbgpd_policy::PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: rustbgpd_policy::PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: rustbgpd_policy::RouteModifications {
                communities_add: vec![community],
                ..rustbgpd_policy::RouteModifications::default()
            },
        }],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }])
}

fn route_communities(route: &Route) -> Vec<u32> {
    route
        .attributes
        .iter()
        .flat_map(|attr| match attr {
            PathAttribute::Communities(values) => values.clone(),
            _ => Vec::new(),
        })
        .collect()
}

fn defer_route(
    prefix: Ipv4Prefix,
    src: Ipv4Addr,
    nh: Ipv4Addr,
    lp: u32,
    ebgp: bool,
    as_num: u32,
) -> Route {
    let mut route = crate::test_support::make_route_with_lp(prefix, src, lp);
    route.next_hop = IpAddr::V4(nh);
    route.origin_type = if ebgp {
        crate::RouteOrigin::Ebgp
    } else {
        crate::RouteOrigin::Ibgp
    };
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![as_num])],
        }),
        PathAttribute::NextHop(nh),
        PathAttribute::LocalPref(lp),
    ]);
    route
}

#[derive(Default)]
struct DrainedOutbound {
    messages: usize,
    counts: std::collections::BTreeMap<Prefix, (usize, usize)>,
    announced: Vec<(Prefix, u32, Vec<u32>)>,
    saw_v4_eor: bool,
}

impl DrainedOutbound {
    fn count(&self, prefix: Prefix) -> (usize, usize) {
        self.counts.get(&prefix).copied().unwrap_or((0, 0))
    }

    fn is_empty(&self) -> bool {
        self.messages == 0
    }
}

fn drain_outbound(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> DrainedOutbound {
    let mut out = DrainedOutbound::default();
    while let Ok(update) = rx.try_recv().map(delivered) {
        out.messages += 1;
        for route in update.announce.iter() {
            out.counts.entry(route.prefix).or_default().0 += 1;
            out.announced
                .push((route.prefix, route.path_id, route_communities(route)));
        }
        for (prefix, _) in update.unicast_withdrawals() {
            out.counts.entry(*prefix).or_default().1 += 1;
        }
        if update.end_of_rib.contains(&(Afi::Ipv4, Safi::Unicast)) {
            out.saw_v4_eor = true;
        }
    }
    out
}

fn register_defer_source(
    manager: &mut RibManager,
    session_id: u64,
    src: Ipv4Addr,
    ebgp: bool,
    peer_asn: u32,
    families: Vec<(Afi, Safi)>,
) {
    let (stx, _srx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id,
        peer: peer_v4(src),
        peer_asn,
        peer_router_id: src,
        outbound_tx: stx,
        export_policy: None,
        sendable_families: families,
        is_ebgp: ebgp,
        route_reflector_client: !ebgp,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
}

fn send_defer_routes(
    manager: &mut RibManager,
    session_id: u64,
    src: Ipv4Addr,
    announced: Vec<Route>,
    withdrawn: Vec<(Prefix, u32)>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id,
        peer: peer_v4(src),
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn setup_defer_receiver_manager(
    kind: DeferReceiverKind,
    target: PeerId,
    initial_routes: &[(u64, Ipv4Addr, u32, Route)],
) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    use crate::orr::fixtures::{B, X};

    let is_rs_ebgp = matches!(kind, DeferReceiverKind::PerClientBest);
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    manager.test_force_ungrouped = false;

    if matches!(kind, DeferReceiverKind::ResolvedOrr) {
        let bgpls_feed = Ipv4Addr::new(10, 9, 9, 9);
        register_defer_source(
            &mut manager,
            1,
            bgpls_feed,
            false,
            65000,
            vec![(Afi::BgpLs, Safi::BgpLs)],
        );
        manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            session_id: 1,
            peer: peer_v4(bgpls_feed),
            announced: crate::orr::fixtures::square_topology(bgpls_feed),
            withdrawn: vec![],
        });
    }

    let mut seen_sources = std::collections::BTreeSet::new();
    for &(session_id, src, asn, ref route) in initial_routes {
        if seen_sources.insert(src) {
            register_defer_source(
                &mut manager,
                session_id,
                src,
                is_rs_ebgp,
                asn,
                ipv4_sendable(),
            );
        }
        send_defer_routes(&mut manager, session_id, src, vec![route.clone()], vec![]);
    }

    let (out_tx, mut out_rx) = mpsc::channel(64);
    let (per_client_best, orr_vantage, add_path_send_families) = match kind {
        DeferReceiverKind::SingleBest => (false, None, Vec::new()),
        DeferReceiverKind::AddPath => (false, None, vec![((Afi::Ipv4, Safi::Unicast), 2)]),
        DeferReceiverKind::PerClientBest => (true, None, Vec::new()),
        DeferReceiverKind::ResolvedOrr => (
            false,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, B, X))),
            Vec::new(),
        ),
    };
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best,
        interpret_rfc1997: true,
        session_id: 10,
        peer: target,
        peer_asn: if is_rs_ebgp { 65002 } else { 65000 },
        peer_router_id: Ipv4Addr::new(10, 10, 0, 1),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: is_rs_ebgp,
        route_reflector_client: !is_rs_ebgp,
        sole_neighbor: false,
        orr_vantage,
        add_path_send_families,
        negotiated_orf_recv: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_llgr_families: Vec::new(),
    });
    assert!(
        manager.grouped_member_of(target).is_none(),
        "{kind:?}: ORF receiver must stay ungrouped"
    );
    let _ = drain_outbound(&mut out_rx);
    (manager, out_rx)
}

#[test]
fn rfc_rule_removing_last_orf_preserves_local_export_deny() {
    let denied = Ipv4Prefix::new(Ipv4Addr::new(10, 53, 0, 0), 24);
    let control = Ipv4Prefix::new(Ipv4Addr::new(10, 53, 1, 0), 24);
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let target = peer_v4(Ipv4Addr::new(10, 10, 0, 1));
    let routes = [denied, control].map(|prefix| {
        (
            1,
            source,
            65000,
            defer_route(prefix, source, source, 200, false, 65000),
        )
    });

    for removal in [
        AddressPrefixOrf {
            action: OrfAction::Remove,
            ..orf_permit(10, 24, 24, denied)
        },
        orf_remove_all(),
    ] {
        let (mut manager, mut out) =
            setup_defer_receiver_manager(DeferReceiverKind::SingleBest, target, &routes);
        // Only the first prefix passes the peer's ORF. Local policy then
        // withdraws it, so the two filters together permit neither route.
        push_session_orf(
            &mut manager,
            target,
            10,
            WhenToRefresh::Immediate,
            vec![vec![orf_permit(10, 24, 24, denied)]],
        )
        .unwrap();
        let initial = drain_outbound(&mut out);
        assert_eq!(initial.count(Prefix::V4(denied)), (1, 0));
        assert_eq!(initial.count(Prefix::V4(control)), (0, 0));
        manager
            .replace_peer_export_policy_synchronously(
                target,
                Some(deny_prefixes_chain(&[Prefix::V4(denied)])),
            )
            .unwrap();
        assert_eq!(drain_outbound(&mut out).count(Prefix::V4(denied)), (0, 1));

        let action = removal.action;
        push_session_orf(
            &mut manager,
            target,
            10,
            WhenToRefresh::Immediate,
            vec![vec![removal]],
        )
        .unwrap();
        let replay = drain_outbound(&mut out);
        assert_eq!(replay.count(Prefix::V4(control)), (1, 0), "{action:?}");
        assert_eq!(replay.count(Prefix::V4(denied)), (0, 0), "{action:?}");
    }
}

fn installed_orf_permits(manager: &RibManager, peer: PeerId, prefix: &Prefix) -> bool {
    manager
        .peer_orf_filters
        .get(&peer)
        .and_then(|by_fam| by_fam.get(&(Afi::Ipv4, Safi::Unicast)))
        .is_none_or(|filter| filter.permits(prefix))
}

struct DeferCellResult {
    on_defer: DrainedOutbound,
    filter_permits_after_defer: bool,
    on_trigger: DrainedOutbound,
}

fn fire_defer_trigger(
    manager: &mut RibManager,
    target: PeerId,
    is_rs_ebgp: bool,
    trigger: DeferTrigger,
) {
    use crate::orr::fixtures::{A, X};

    let p = Ipv4Prefix::new(Ipv4Addr::new(10, 50, 0, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(10, 50, 1, 0), 24);
    let all_v4 = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let s2 = Ipv4Addr::new(192, 0, 2, 2);
    let nh_x = Ipv4Addr::new(10, 0, X, A);
    match trigger {
        DeferTrigger::NonBestCandidateUpdate => {
            // Change S2's attribute (LP 100 -> 150) while keeping it strictly non-best (< S1 LP 200).
            send_defer_routes(
                manager,
                2,
                s2,
                vec![defer_route(p, s2, nh_x, 150, is_rs_ebgp, 65102)],
                vec![],
            );
        }
        DeferTrigger::BestPathChange => {
            send_defer_routes(
                manager,
                2,
                s2,
                vec![defer_route(p, s2, nh_x, 300, is_rs_ebgp, 65102)],
                vec![],
            );
        }
        DeferTrigger::PlainRouteRefresh => {
            manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer: target,
                session_id: 10,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            });
        }
        DeferTrigger::ConcludingImmediateOrf => {
            // Real concluding IMMEDIATE entry denying p2 (seq 1) plus fallback permit (seq 100),
            // leaving p governed strictly by what DEFER installed (seq 5 deny vs RemoveAll).
            push_session_orf(
                manager,
                target,
                10,
                WhenToRefresh::Immediate,
                vec![vec![
                    orf_deny(1, 24, 24, p2),
                    orf_permit(100, 0, 32, all_v4),
                ]],
            )
            .unwrap();
        }
    }
}

fn run_defer_matrix_cell(
    kind: DeferReceiverKind,
    dir: DeferDirection,
    trigger: DeferTrigger,
) -> DeferCellResult {
    use crate::orr::fixtures::{A, X, Y};

    let is_rs_ebgp = matches!(kind, DeferReceiverKind::PerClientBest);
    let p = Ipv4Prefix::new(Ipv4Addr::new(10, 50, 0, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(10, 50, 1, 0), 24);
    let (p_key, companion_key) = (Prefix::V4(p), Prefix::V4(p2));
    let all_v4 = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let (s1, s2) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let (asn1, asn2) = if is_rs_ebgp {
        (65101, 65102)
    } else {
        (65000, 65000)
    };
    let (nh_y, nh_x) = (Ipv4Addr::new(10, 0, Y, A), Ipv4Addr::new(10, 0, X, A));
    let target = peer_v4(Ipv4Addr::new(10, 10, 0, 1));

    let (mut manager, mut out_rx) = setup_defer_receiver_manager(
        kind,
        target,
        &[
            (
                1,
                s1,
                asn1,
                defer_route(p, s1, nh_y, 200, is_rs_ebgp, 65101),
            ),
            (
                2,
                s2,
                asn2,
                defer_route(p, s2, nh_x, 100, is_rs_ebgp, 65102),
            ),
            (
                1,
                s1,
                asn1,
                defer_route(p2, s1, nh_y, 200, is_rs_ebgp, 65101),
            ),
        ],
    );

    let init_entries = match dir {
        DeferDirection::PermitToDeny => vec![orf_permit(10, 0, 32, all_v4)],
        DeferDirection::DenyToPermit => {
            vec![orf_deny(10, 24, 24, p), orf_permit(20, 0, 32, all_v4)]
        }
    };
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Immediate,
        vec![init_entries],
    )
    .unwrap();
    let expected_paths = if matches!(kind, DeferReceiverKind::AddPath) {
        2
    } else {
        1
    };
    let init = drain_outbound(&mut out_rx);
    assert_eq!(init.count(companion_key), (1, 0));
    match dir {
        DeferDirection::PermitToDeny => assert_eq!(init.count(p_key), (expected_paths, 0)),
        DeferDirection::DenyToPermit => assert_eq!(init.count(p_key), (0, 0)),
    }

    let defer_entries = match dir {
        DeferDirection::PermitToDeny => vec![orf_deny(5, 24, 24, p)],
        DeferDirection::DenyToPermit => vec![orf_remove_all()],
    };
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Defer,
        vec![defer_entries],
    )
    .unwrap();
    let on_defer = drain_outbound(&mut out_rx);
    let filter_permits_after_defer = installed_orf_permits(&manager, target, &p_key);

    fire_defer_trigger(&mut manager, target, is_rs_ebgp, trigger);

    DeferCellResult {
        on_defer,
        filter_permits_after_defer,
        on_trigger: drain_outbound(&mut out_rx),
    }
}

#[test]
fn orf_defer_receiver_matrix_pins_live_update_and_sweep_behavior() {
    let p_key = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 0, 0), 24));
    let companion_key = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, 1, 0), 24));
    let mut failures = Vec::new();
    for dir in [DeferDirection::PermitToDeny, DeferDirection::DenyToPermit] {
        let expected_permit = matches!(dir, DeferDirection::DenyToPermit);
        for kind in [
            DeferReceiverKind::SingleBest,
            DeferReceiverKind::AddPath,
            DeferReceiverKind::PerClientBest,
            DeferReceiverKind::ResolvedOrr,
        ] {
            let paths = if matches!(kind, DeferReceiverKind::AddPath) {
                2
            } else {
                1
            };
            let applied = match dir {
                DeferDirection::PermitToDeny => (0, paths),
                DeferDirection::DenyToPermit => (paths, 0),
            };
            for trigger in [
                DeferTrigger::NonBestCandidateUpdate,
                DeferTrigger::BestPathChange,
                DeferTrigger::PlainRouteRefresh,
                DeferTrigger::ConcludingImmediateOrf,
            ] {
                let res = run_defer_matrix_cell(kind, dir, trigger);
                let mut cell_errs = Vec::new();
                if !res.on_defer.is_empty() {
                    cell_errs.push(format!(
                        "on_defer={} msgs ({:?})",
                        res.on_defer.messages, res.on_defer.counts
                    ));
                }
                if res.filter_permits_after_defer != expected_permit {
                    cell_errs.push(format!(
                        "filter_permits={} (expected {expected_permit})",
                        res.filter_permits_after_defer
                    ));
                }
                let expected_p = if matches!(
                    (kind, trigger),
                    (
                        DeferReceiverKind::SingleBest,
                        DeferTrigger::NonBestCandidateUpdate
                    )
                ) {
                    (0, 0)
                } else {
                    applied
                };
                if res.on_trigger.count(p_key) != expected_p {
                    cell_errs.push(format!(
                        "p={:?} (expected {expected_p:?})",
                        res.on_trigger.count(p_key)
                    ));
                }
                let (expected_c, expected_eor) = match trigger {
                    DeferTrigger::PlainRouteRefresh => ((1, 0), Some(true)),
                    DeferTrigger::ConcludingImmediateOrf => ((0, 1), Some(false)),
                    DeferTrigger::NonBestCandidateUpdate | DeferTrigger::BestPathChange => {
                        ((0, 0), None)
                    }
                };
                if res.on_trigger.count(companion_key) != expected_c {
                    cell_errs.push(format!(
                        "companion={:?} (expected {expected_c:?})",
                        res.on_trigger.count(companion_key)
                    ));
                }
                if expected_eor.is_some_and(|want| res.on_trigger.saw_v4_eor != want) {
                    cell_errs.push(format!("saw_v4_eor={}", res.on_trigger.saw_v4_eor));
                }
                if !cell_errs.is_empty() {
                    failures.push(format!(
                        "{dir:?}/{kind:?}/{trigger:?}: {}",
                        cell_errs.join(", ")
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} matrix cell(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn orf_defer_applies_on_source_withdrawal_and_fallback_selection() {
    let p = Ipv4Prefix::new(Ipv4Addr::new(10, 51, 0, 0), 24);
    let p_key = Prefix::V4(p);
    let all_v4 = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let s1 = Ipv4Addr::new(192, 0, 2, 1);
    let s2 = Ipv4Addr::new(192, 0, 2, 2);
    let target = peer_v4(Ipv4Addr::new(10, 10, 0, 1));

    // Sole advertised path withdrawn while DEFER deny is active: withdrawal still emits.
    let (mut manager, mut out_rx) = setup_defer_receiver_manager(
        DeferReceiverKind::SingleBest,
        target,
        &[(1, s1, 65000, defer_route(p, s1, s1, 200, false, 65100))],
    );
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Immediate,
        vec![vec![orf_permit(10, 0, 32, all_v4)]],
    )
    .unwrap();
    assert_eq!(drain_outbound(&mut out_rx).count(p_key), (1, 0));
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Defer,
        vec![vec![orf_deny(5, 24, 24, p)]],
    )
    .unwrap();
    assert!(drain_outbound(&mut out_rx).is_empty());
    send_defer_routes(&mut manager, 1, s1, vec![], vec![(p_key, 0)]);
    assert_eq!(
        drain_outbound(&mut out_rx).count(p_key),
        (0, 1),
        "withdrawing the sole advertised path after DEFER deny must still withdraw it"
    );

    // Winning path withdrawn leaving fallback candidate S2 under both DEFER directions.
    for dir in [DeferDirection::PermitToDeny, DeferDirection::DenyToPermit] {
        let (mut manager, mut out_rx) = setup_defer_receiver_manager(
            DeferReceiverKind::SingleBest,
            target,
            &[
                (1, s1, 65000, defer_route(p, s1, s1, 200, false, 65100)),
                (2, s2, 65000, defer_route(p, s2, s2, 100, false, 65100)),
            ],
        );
        let init_entries = match dir {
            DeferDirection::PermitToDeny => vec![orf_permit(10, 0, 32, all_v4)],
            DeferDirection::DenyToPermit => {
                vec![orf_deny(10, 24, 24, p), orf_permit(20, 0, 32, all_v4)]
            }
        };
        push_session_orf(
            &mut manager,
            target,
            10,
            WhenToRefresh::Immediate,
            vec![init_entries],
        )
        .unwrap();
        let _ = drain_outbound(&mut out_rx);
        let defer_entries = match dir {
            DeferDirection::PermitToDeny => vec![orf_deny(5, 24, 24, p)],
            DeferDirection::DenyToPermit => vec![orf_remove_all()],
        };
        push_session_orf(
            &mut manager,
            target,
            10,
            WhenToRefresh::Defer,
            vec![defer_entries],
        )
        .unwrap();
        assert!(drain_outbound(&mut out_rx).is_empty());
        send_defer_routes(&mut manager, 1, s1, vec![], vec![(p_key, 0)]);
        let expected = match dir {
            DeferDirection::PermitToDeny => (0, 1),
            DeferDirection::DenyToPermit => (1, 0),
        };
        assert_eq!(
            drain_outbound(&mut out_rx).count(p_key),
            expected,
            "{dir:?}: fallback selection after winning-source withdrawal must use the DEFER filter"
        );
    }
}

#[test]
fn orf_defer_multi_entry_message_applies_on_update_then_refresh() {
    let p1 = Ipv4Prefix::new(Ipv4Addr::new(10, 52, 1, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(10, 52, 2, 0), 24);
    let p1_key = Prefix::V4(p1);
    let p2_key = Prefix::V4(p2);
    let all_v4 = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let s1 = Ipv4Addr::new(192, 0, 2, 1);
    let s2 = Ipv4Addr::new(192, 0, 2, 2);
    let target = peer_v4(Ipv4Addr::new(10, 10, 0, 1));

    let (mut manager, mut out_rx) = setup_defer_receiver_manager(
        DeferReceiverKind::SingleBest,
        target,
        &[
            (1, s1, 65000, defer_route(p1, s1, s1, 200, false, 65100)),
            (1, s1, 65000, defer_route(p2, s1, s1, 200, false, 65100)),
        ],
    );
    register_defer_source(&mut manager, 2, s2, false, 65000, ipv4_sendable());

    // Initial filter: permit p1, deny p2.
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Immediate,
        vec![vec![
            orf_deny(10, 24, 24, p2),
            orf_permit(20, 0, 32, all_v4),
        ]],
    )
    .unwrap();
    let init = drain_outbound(&mut out_rx);
    assert_eq!((init.count(p1_key), init.count(p2_key)), ((1, 0), (0, 0)));

    // Single DEFER message flipping both prefixes: deny p1 (seq 5) and permit p2 (seq 6).
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Defer,
        vec![vec![orf_deny(5, 24, 24, p1), orf_permit(6, 24, 24, p2)]],
    )
    .unwrap();
    assert!(
        drain_outbound(&mut out_rx).is_empty(),
        "multi-entry DEFER must not sweep"
    );

    // Changing best path for p1 applies the deferred deny immediately, leaving p2 unswept.
    send_defer_routes(
        &mut manager,
        2,
        s2,
        vec![defer_route(p1, s2, s2, 300, false, 65100)],
        vec![],
    );
    let after_update = drain_outbound(&mut out_rx);
    assert_eq!(after_update.count(p1_key), (0, 1));
    assert_eq!(after_update.count(p2_key), (0, 0));

    // Plain ROUTE-REFRESH sweeps the remaining deferred permit for p2 and leaves p1 absent.
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: target,
        session_id: 10,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    let after_refresh = drain_outbound(&mut out_rx);
    assert_eq!(after_refresh.count(p1_key), (0, 0));
    assert_eq!(after_refresh.count(p2_key), (1, 0));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers both defer directions for single-best and Add-Path receivers, channel and table"
)]
fn orf_defer_then_policy_change_uses_stored_filter_and_plain_refresh_uses_it() {
    let p = Ipv4Prefix::new(Ipv4Addr::new(10, 53, 0, 0), 24);
    let c = Ipv4Prefix::new(Ipv4Addr::new(10, 53, 1, 0), 24);
    let (p_key, c_key) = (Prefix::V4(p), Prefix::V4(c));
    let all_v4 = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let target = peer_v4(Ipv4Addr::new(10, 10, 0, 1));
    let new_community = 0xFDE8_00C8;
    for kind in [DeferReceiverKind::SingleBest, DeferReceiverKind::AddPath] {
        for dir in [DeferDirection::PermitToDeny, DeferDirection::DenyToPermit] {
            let (mut manager, mut out_rx) = setup_defer_receiver_manager(
                kind,
                target,
                &[
                    (
                        1,
                        source,
                        65000,
                        defer_route(p, source, source, 200, false, 65000),
                    ),
                    (
                        1,
                        source,
                        65000,
                        defer_route(c, source, source, 200, false, 65000),
                    ),
                ],
            );
            let init_entries = match dir {
                DeferDirection::PermitToDeny => vec![orf_permit(10, 0, 32, all_v4)],
                DeferDirection::DenyToPermit => {
                    vec![orf_deny(10, 24, 24, p), orf_permit(20, 0, 32, all_v4)]
                }
            };
            push_session_orf(
                &mut manager,
                target,
                10,
                WhenToRefresh::Immediate,
                vec![init_entries],
            )
            .unwrap();
            let init = drain_outbound(&mut out_rx);
            let expected_init_p = match dir {
                DeferDirection::PermitToDeny => (1, 0),
                DeferDirection::DenyToPermit => (0, 0),
            };
            assert_eq!(
                init.count(p_key),
                expected_init_p,
                "{kind:?}/{dir:?}: initial P"
            );
            assert_eq!(init.count(c_key), (1, 0), "{kind:?}/{dir:?}: initial C");
            let path_id = init
                .announced
                .iter()
                .find(|(prefix, ..)| *prefix == c_key)
                .expect("initial C announcement")
                .1;

            let defer_entries = match dir {
                DeferDirection::PermitToDeny => vec![orf_deny(5, 24, 24, p)],
                DeferDirection::DenyToPermit => vec![orf_remove_all()],
            };
            push_session_orf(
                &mut manager,
                target,
                10,
                WhenToRefresh::Defer,
                vec![defer_entries],
            )
            .unwrap();
            assert!(
                drain_outbound(&mut out_rx).is_empty(),
                "{kind:?}/{dir:?}: DEFER must not sweep"
            );

            manager
                .replace_peer_export_policy_synchronously(
                    target,
                    Some(add_community_export_chain(new_community)),
                )
                .unwrap();
            let changed = drain_outbound(&mut out_rx);
            match dir {
                DeferDirection::PermitToDeny => {
                    assert_eq!(
                        changed.count(p_key),
                        (0, 1),
                        "{kind:?}: stored deny must withdraw P on policy change"
                    );
                    assert_eq!(
                        changed.count(c_key),
                        (1, 0),
                        "{kind:?}: C must be resent with the new attribute"
                    );
                    assert_eq!(
                        changed.announced,
                        vec![(c_key, path_id, vec![new_community])],
                        "{kind:?}: exactly C with the new community"
                    );
                }
                DeferDirection::DenyToPermit => {
                    assert_eq!(
                        changed.count(p_key),
                        (1, 0),
                        "{kind:?}: stored REMOVE-ALL must announce P on policy change"
                    );
                    assert_eq!(
                        changed.count(c_key),
                        (1, 0),
                        "{kind:?}: C must be resent with the new attribute"
                    );
                    let mut announced = changed.announced.clone();
                    announced.sort();
                    let mut expected = vec![
                        (p_key, path_id, vec![new_community]),
                        (c_key, path_id, vec![new_community]),
                    ];
                    expected.sort();
                    assert_eq!(announced, expected, "{kind:?}: exact changed routes");
                }
            }

            let table: Vec<_> = manager.adj_ribs_out[&target]
                .iter()
                .map(|route| (route.prefix, route.path_id, route_communities(route)))
                .collect();
            let mut expected_table = match dir {
                DeferDirection::PermitToDeny => {
                    vec![(c_key, path_id, vec![new_community])]
                }
                DeferDirection::DenyToPermit => vec![
                    (p_key, path_id, vec![new_community]),
                    (c_key, path_id, vec![new_community]),
                ],
            };
            expected_table.sort();
            let mut table = table;
            table.sort();
            assert_eq!(
                table, expected_table,
                "{kind:?}/{dir:?}: advertised table after policy change"
            );

            manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer: target,
                session_id: 10,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            });
            let refreshed = drain_outbound(&mut out_rx);
            match dir {
                DeferDirection::PermitToDeny => {
                    assert_eq!(
                        refreshed.count(p_key),
                        (0, 0),
                        "{kind:?}: plain refresh must never send denied P"
                    );
                    assert_eq!(
                        refreshed.count(c_key),
                        (1, 0),
                        "{kind:?}: plain refresh must resend permitted C once"
                    );
                }
                DeferDirection::DenyToPermit => {
                    assert_eq!(
                        refreshed.count(p_key),
                        (1, 0),
                        "{kind:?}: plain refresh must send permitted P once"
                    );
                    assert_eq!(
                        refreshed.count(c_key),
                        (1, 0),
                        "{kind:?}: plain refresh must resend permitted C once"
                    );
                }
            }
            assert!(
                refreshed
                    .announced
                    .iter()
                    .all(|(_, _, communities)| communities == &vec![new_community]),
                "{kind:?}/{dir:?}: plain refresh announcements must keep the new attribute"
            );
        }
    }
}

#[test]
fn orf_defer_uncommitted_filter_does_not_survive_peer_down_reconnect() {
    let p1 = Ipv4Prefix::new(Ipv4Addr::new(10, 52, 1, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(10, 52, 2, 0), 24);
    let p1_key = Prefix::V4(p1);
    let p2_key = Prefix::V4(p2);
    let all_v4 = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
    let s1 = Ipv4Addr::new(192, 0, 2, 1);
    let target = peer_v4(Ipv4Addr::new(10, 10, 0, 1));

    let (mut manager, mut out_rx) = setup_defer_receiver_manager(
        DeferReceiverKind::SingleBest,
        target,
        &[
            (1, s1, 65000, defer_route(p1, s1, s1, 200, false, 65100)),
            (1, s1, 65000, defer_route(p2, s1, s1, 200, false, 65100)),
        ],
    );
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Immediate,
        vec![vec![orf_permit(10, 0, 32, all_v4)]],
    )
    .unwrap();
    let init = drain_outbound(&mut out_rx);
    assert_eq!((init.count(p1_key), init.count(p2_key)), ((1, 0), (1, 0)));

    // Install a restrictive DEFER filter on session 10 without sweeping: verify
    // it is installed immediately and the old channel stays silent before PeerDown.
    push_session_orf(
        &mut manager,
        target,
        10,
        WhenToRefresh::Defer,
        vec![vec![orf_deny(1, 0, 32, all_v4)]],
    )
    .unwrap();
    assert!(
        !installed_orf_permits(&manager, target, &p1_key)
            && !installed_orf_permits(&manager, target, &p2_key),
        "DEFER deny filter must be installed before PeerDown"
    );
    assert!(
        drain_outbound(&mut out_rx).is_empty(),
        "DEFER must keep the old channel silent before PeerDown"
    );

    manager.handle_update(RibUpdate::PeerDown {
        peer: target,
        session_id: 10,
    });
    assert!(!manager.peer_orf_filters.contains_key(&target));

    let (reconnect_tx, mut reconnect_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 11,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 10, 0, 1),
        outbound_tx: reconnect_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: vec![(Afi::Ipv4, Safi::Unicast)],
        negotiated_llgr_families: Vec::new(),
    });
    let _ = drain_outbound(&mut reconnect_rx);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: target,
        session_id: 11,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    let reconnected = drain_outbound(&mut reconnect_rx);
    assert_eq!(
        (reconnected.count(p1_key), reconnected.count(p2_key)),
        ((1, 0), (1, 0)),
        "reconnect after an uncommitted DEFER filter must start with a clean filter"
    );
}
