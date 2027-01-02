use super::*;
use crate::PeerId;
use crate::test_support::peer_v4;

#[path = "gr_llgr_harness.rs"]
mod harness;

use harness::{RunningManager, TimeMode, direct_manager, spawn_manager};

#[tokio::test]
async fn gr_marks_stale_without_demotion() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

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
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Source sends a route
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let update = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(update.announce.len(), 1);

    // Source enters graceful restart
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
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

    // Route should still be in Loc-RIB (stale but present)
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(best[0].is_stale, "route should be marked stale");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn gr_eor_clears_stale() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let dropped_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);

    // Source sends two routes

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(kept_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(dropped_prefix, Ipv4Addr::new(10, 0, 0, 1)),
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

    // Source enters graceful restart
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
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

    // Verify stale
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 2);
    assert!(best.iter().all(|r| r.is_stale));

    // Only `kept_prefix` is re-advertised before End-of-RIB.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(kept_prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    // RFC 4724 §4.1: a route still marked stale at End-of-RIB was not
    // re-advertised during the restart window and must be removed; the
    // re-advertised route survives with its stale flag cleared.
    let best = query_best_routes(&tx).await;
    assert_eq!(
        best.len(),
        1,
        "the non-readvertised stale route must be removed at End-of-RIB"
    );
    assert_eq!(best[0].prefix, Prefix::V4(kept_prefix));
    assert!(
        !best[0].is_stale,
        "route should no longer be stale after EoR"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A second GR entry while unicast routes are still stale deletes them
/// (RFC 4724 §4.1: no retention across consecutive restarts).
#[tokio::test]
async fn gr_consecutive_restart_deletes_stale_routes() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let gr_entry = || RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    };
    tx.send(gr_entry()).await.unwrap();
    let stale = query_best_routes(&tx).await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].is_stale);

    tx.send(gr_entry()).await.unwrap();
    assert!(
        query_best_routes(&tx).await.is_empty(),
        "a route still stale at the next restart must be deleted, not re-marked"
    );

    drop(tx);
    handle.await.unwrap();
}

/// The RFC 4724 §4.1 End-of-RIB sweep is family-scoped: an (IPv4, Unicast)
/// `EoR` removes only non-readvertised IPv4 stale routes — an IPv6 unicast
/// route from the same peer stays stale, awaiting its own `EoR`.
#[tokio::test]
async fn gr_eor_sweep_scopes_to_family() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    let source = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let mut v6_route = make_v6_route(v6_prefix, "2001:db8::1".parse().unwrap());
    set_peer(&mut v6_route, source);

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1)), v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    let stale = query_best_routes(&tx).await;
    assert_eq!(stale.len(), 2);
    assert!(stale.iter().all(|r| r.is_stale));

    // IPv4 EoR without re-advertisement: the v4 route is removed
    // (RFC 4724 §4.1), the v6 route is untouched and still stale.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1, "only the IPv6 route survives the IPv4 EoR");
    assert_eq!(best[0].prefix, Prefix::V6(v6_prefix));
    assert!(
        best[0].is_stale,
        "the IPv6 route still awaits its own End-of-RIB"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn gr_timer_sweeps_stale_routes() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Source sends a route
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Source enters graceful restart with short timer
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 5,
        stale_routes_time: 10,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Route is stale but still in Loc-RIB
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(best[0].is_stale);

    // Advance past the GR timer (min(5, 10) = 5 seconds)
    tokio::time::advance(Duration::from_secs(6)).await;
    // Yield to let the manager process the expired GR timer
    tokio::task::yield_now().await;

    // Route should have been swept
    let best = query_best_routes(&tx).await;
    assert!(best.is_empty(), "stale routes should be swept after timer");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn gr_peer_up_defers_stale_to_eor() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Source sends a route

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Source enters graceful restart
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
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

    // Verify route is stale
    let best = query_best_routes(&tx).await;
    assert!(best[0].is_stale);

    // Source re-establishes — route should STILL be stale
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: source,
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
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(best[0].is_stale, "route should still be stale after PeerUp");

    // Re-advertise before End-of-RIB: RFC 4724 §4.1 removes any route
    // still marked stale when the EoR arrives, so only a re-advertised
    // route survives GR completion.
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // End-of-RIB clears stale and completes GR
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(
        !best[0].is_stale,
        "route should be non-stale after End-of-RIB"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn gr_peer_up_timer_expires_sweeps_stale() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Source sends a route

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Source enters GR with short restart_time
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 5,
        stale_routes_time: 10,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Advance past restart_time but before stale_routes_time
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    // Source re-establishes — timer resets to stale_routes_time (10s)
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: source,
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
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Route still stale (no EoR yet)
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1);
    assert!(best[0].is_stale);

    // Advance past stale_routes_time — timer should sweep
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert!(best.is_empty(), "stale routes should be swept after timer");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn gr_peer_down_aborts_gr() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Source sends a route
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Source enters graceful restart
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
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

    // Source goes fully down during GR — aborts GR, clears all routes
    tx.send(RibUpdate::PeerDown {
        peer: source,
        session_id: 0,
    })
    .await
    .unwrap();

    // Routes should be gone
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert!(best.is_empty(), "routes cleared after PeerDown aborts GR");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn gr_withdraws_non_gr_family_routes() {
    use rustbgpd_wire::Ipv6Prefix;

    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    let source = PeerId::from_addr("10.0.0.1".parse().unwrap());
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);

    // Source sends both IPv4 and IPv6 routes
    let v6_route = Route {
        prefix: Prefix::V6(v6_prefix),
        next_hop: "2001:db8::1".parse().unwrap(),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: source,
        attributes: AttrSet::new(vec![]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(source.addr()),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1)), v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Verify both routes present
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 2);

    // GR with only IPv4 in GR capability — IPv6 should be withdrawn
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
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

    // IPv4 route should be stale, IPv6 route should be gone
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let best = reply_rx.await.unwrap();
    assert_eq!(best.len(), 1, "only IPv4 route should remain");
    assert!(
        matches!(best[0].prefix, Prefix::V4(_)),
        "remaining route should be IPv4"
    );
    assert!(best[0].is_stale, "IPv4 route should be stale");

    drop(tx);
    handle.await.unwrap();
}

// --- LLGR (RFC 9494) tests ---

#[tokio::test]
async fn llgr_gr_timer_promotes_to_llgr_stale() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Source sends a route
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Source enters GR with LLGR enabled
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 5,
        stale_routes_time: 10,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 7200,
    })
    .await
    .unwrap();

    // Route should be GR-stale
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(best[0].is_stale);
    assert!(!best[0].status.is_llgr_stale());

    // Advance past GR timer — should promote to LLGR-stale
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1, "route should still be present during LLGR");
    assert!(!best[0].is_stale, "GR-stale flag should be cleared");
    assert!(best[0].status.is_llgr_stale(), "route should be LLGR-stale");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn llgr_timer_sweeps_llgr_stale_routes() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // GR with LLGR, short timers for testing
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 10,
        }],
        llgr_stale_time: 10,
    })
    .await
    .unwrap();

    // Ensure manager processes PeerGracefulRestart before advancing time
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(best[0].is_stale);

    // Advance past GR timer → promotes to LLGR
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(best[0].status.is_llgr_stale());

    // Advance past LLGR timer → sweeps routes
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert!(best.is_empty(), "LLGR-stale routes should be swept");

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn llgr_eor_clears_llgr_stale() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let dropped_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);

    tx.send(registering_peer_up(source, 0)).await.unwrap();

    tx.send(super::lifecycle::test_routes_received(
        source,
        vec![
            make_route(kept_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(dropped_prefix, Ipv4Addr::new(10, 0, 0, 1)),
        ],
    ))
    .await
    .unwrap();

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    })
    .await
    .unwrap();

    // Ensure manager processes PeerGracefulRestart
    let best = query_best_routes(&tx).await;
    assert!(best.iter().all(|r| r.is_stale));

    // Advance past GR timer → LLGR phase
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert!(best.iter().all(|r| r.status.is_llgr_stale()));

    // Peer re-establishes during LLGR
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: source,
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
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Only `kept_prefix` is re-advertised before End-of-RIB.
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(kept_prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    // RFC 4724 §4.1 via RFC 9494 §4.2: a route still LLGR-stale at
    // End-of-RIB was not re-advertised during the LLGR window and must be
    // removed; the re-advertised route survives with flags cleared.
    let best = query_best_routes(&tx).await;
    assert_eq!(
        best.len(),
        1,
        "the non-readvertised LLGR-stale route must be removed at End-of-RIB"
    );
    assert_eq!(best[0].prefix, Prefix::V4(kept_prefix));
    assert!(
        !best[0].status.is_llgr_stale(),
        "LLGR-stale should be cleared by EoR"
    );
    assert!(!best[0].is_stale, "GR-stale should also be cleared");

    drop(tx);
    handle.await.unwrap();
}

/// The restarted session registers inside the GR window but its End-of-RIB
/// arrives only after the stale-routes timer promoted the routes to
/// LLGR-stale (RFC 9494 §4.2). That late End-of-RIB is handled in the LLGR phase: the
/// re-advertised route survives with both stale flags cleared, the other is
/// removed, and LLGR completes.
#[tokio::test]
async fn late_end_of_rib_after_llgr_promotion_from_a_registered_session() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let dropped_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);
    let routes = |prefixes: &[Ipv4Prefix]| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: prefixes
            .iter()
            .map(|prefix| make_route(*prefix, Ipv4Addr::new(10, 0, 0, 1)))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(routes(&[kept_prefix, dropped_prefix]))
        .await
        .unwrap();
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    })
    .await
    .unwrap();
    // The restarted session comes up within the GR window.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let best = query_best_routes(&tx).await;
    assert!(best.iter().all(|r| r.is_stale && !r.status.is_llgr_stale()));

    // The PeerUp re-armed the GR deadline at the stale-routes time (5 s). No
    // End-of-RIB arrives before it, so the routes go LLGR-stale.
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 2);
    assert!(
        best.iter().all(|r| r.status.is_llgr_stale()),
        "the routes are promoted to LLGR-stale while the session is registered"
    );

    tx.send(routes(&[kept_prefix])).await.unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1, "the unrefreshed LLGR-stale route is removed");
    assert_eq!(best[0].prefix, Prefix::V4(kept_prefix));
    assert!(!best[0].status.is_llgr_stale() && !best[0].is_stale);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn llgr_peer_down_aborts_llgr() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    })
    .await
    .unwrap();

    // Ensure manager processes PeerGracefulRestart
    let best = query_best_routes(&tx).await;
    assert!(best[0].is_stale);

    // Advance past GR timer → LLGR phase
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert!(best[0].status.is_llgr_stale());

    // PeerDown during LLGR — should clear everything
    tx.send(RibUpdate::PeerDown {
        peer: source,
        session_id: 0,
    })
    .await
    .unwrap();

    let best = query_best_routes(&tx).await;
    assert!(
        best.is_empty(),
        "routes should be cleared on PeerDown during LLGR"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn llgr_without_peer_capability_falls_through_to_sweep() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // GR without LLGR capability — timer expiry should purge
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 3600, // local config, but peer doesn't support
    })
    .await
    .unwrap();

    // Ensure manager processes PeerGracefulRestart
    let best = query_best_routes(&tx).await;
    assert!(best[0].is_stale);

    // Advance past GR timer — should purge (no LLGR promotion)
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert!(
        best.is_empty(),
        "routes should be purged when peer lacks LLGR"
    );

    drop(tx);
    handle.await.unwrap();
}

// --- GR/LLGR expiry session-hygiene tests ---
//
// Direct-manager style: these assert internal per-peer map state across
// the retention-expiry sweeps, which the channel-driven tests above
// cannot observe.

/// `PeerUp` with the boilerplate defaulted; returns the outbound receiver
/// so the channel stays open for the initial dump + `EoR`.
fn establish_peer(manager: &mut RibManager, peer: PeerId) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(1, 1, 1, 1),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    out_rx
}

#[tokio::test]
async fn stale_peer_policy_context_from_superseded_session_is_discarded() {
    let (_tx, mut manager) = direct_manager(None);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));

    let _out_rx = establish_peer(&mut manager, peer);

    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("active".to_string()),
    });
    assert_eq!(
        manager.peer_group.get(&peer).map(String::as_str),
        Some("active")
    );

    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 7,
        peer_group: Some("stale".to_string()),
    });
    assert_eq!(
        manager.peer_group.get(&peer).map(String::as_str),
        Some("active"),
        "stale policy context from a superseded session must not overwrite the active registration"
    );

    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: None,
    });
    assert!(
        !manager.peer_group.contains_key(&peer),
        "matching session id must still be able to clear policy context"
    );
}

#[tokio::test]
async fn llgr_reestablish_uses_captured_stale_routes_time() {
    let (_tx, mut manager) = direct_manager(None);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));

    // GR with LLGR and a non-default stale_routes_time.
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 2,
        stale_routes_time: 77,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    });

    // GR deadline expires → promotion to the LLGR stale phase.
    manager.sweep_gr_stale(peer);
    assert!(manager.llgr_peers.contains_key(&peer));

    // Peer re-establishes during LLGR: the re-armed GR deadline must use
    // the stale_routes_time captured at GR entry, not the 360 s default.
    let _out_rx = establish_peer(&mut manager, peer);
    assert_eq!(
        manager
            .gr_stale_timers
            .get(&peer)
            .map(|timer| timer.seconds),
        Some(77),
        "re-establishment during LLGR must honor the captured stale_routes_time"
    );
}

#[tokio::test]
async fn llgr_expiry_sweep_drops_llgr_peer_config() {
    let (_tx, mut manager) = direct_manager(None);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 10,
        }],
        llgr_stale_time: 10,
    });

    manager.sweep_gr_stale(peer);
    assert!(
        manager.llgr_peer_config.contains_key(&peer),
        "LLGR config must survive GR→LLGR promotion (handle_peer_up reads it)"
    );

    // LLGR expires with the peer still gone — the config must not leak.
    manager.sweep_llgr_stale(peer, &[(Afi::Ipv4, Safi::Unicast)]);
    assert!(
        !manager.llgr_peer_config.contains_key(&peer),
        "LLGR expiry must drop the per-peer LLGR config"
    );
}

#[tokio::test]
async fn gr_expiry_without_reestablish_releases_peer_state() {
    let (_tx, mut manager) = direct_manager(None);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.handle_update(registering_peer_up(peer, 0));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    let _out_rx = establish_peer(&mut manager, peer);
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("edge".to_string()),
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert!(manager.ribs.contains_key(&peer));

    // GR flap without LLGR; the peer never re-establishes, so when the
    // retention expires nothing references its per-peer state anymore.
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    // An empty session-list entry must not keep a departed peer alive.
    manager.live_sessions.insert(peer, Vec::new());
    manager.sweep_gr_stale(peer);
    assert_paced_fallbacks(
        &manager.metrics,
        &[("source_departure", "ineligible_shape", 1.0)],
    );

    assert!(
        !manager.ribs.contains_key(&peer),
        "GR expiry without re-establishment must release the Adj-RIB-In shell"
    );
    assert!(
        !manager.peer_asn.contains_key(&peer),
        "GR expiry without re-establishment must release peer_asn"
    );
    assert!(
        !manager.peer_bgp_id.contains_key(&peer),
        "GR expiry without re-establishment must release peer_bgp_id"
    );
    assert!(
        !manager.peer_group.contains_key(&peer),
        "GR expiry without re-establishment must release peer_group"
    );
}

#[tokio::test]
async fn llgr_expiry_without_reestablish_releases_peer_state() {
    let (_tx, mut manager) = direct_manager(None);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.handle_update(registering_peer_up(peer, 0));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    let _out_rx = establish_peer(&mut manager, peer);
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("edge".to_string()),
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 10,
        }],
        llgr_stale_time: 10,
    });
    manager.sweep_gr_stale(peer);
    assert!(manager.ribs.contains_key(&peer), "LLGR retains the rib");
    assert_paced_fallbacks(&manager.metrics, &[]);

    // LLGR expires with the peer still gone.
    manager.sweep_llgr_stale(peer, &[(Afi::Ipv4, Safi::Unicast)]);
    assert_paced_fallbacks(
        &manager.metrics,
        &[("source_departure", "ineligible_shape", 1.0)],
    );

    assert!(
        !manager.ribs.contains_key(&peer),
        "LLGR expiry without re-establishment must release the Adj-RIB-In shell"
    );
    assert!(
        !manager.peer_asn.contains_key(&peer),
        "LLGR expiry without re-establishment must release peer_asn"
    );
    assert!(
        !manager.peer_bgp_id.contains_key(&peer),
        "LLGR expiry without re-establishment must release peer_bgp_id"
    );
    assert!(
        !manager.peer_group.contains_key(&peer),
        "LLGR expiry without re-establishment must release peer_group"
    );
}

#[tokio::test]
async fn gr_expiry_sweep_spares_reestablished_peer_awaiting_eor() {
    let (_tx, mut manager) = direct_manager(None);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    manager.handle_update(registering_peer_up(peer, 0));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    let _out_rx = establish_peer(&mut manager, peer);
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("edge".to_string()),
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });

    // Peer re-establishes during GR, but its End-of-RIB is late: the
    // stale-time sweep fires while the session is up. Stale routes go,
    // the live session's state must not.
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("edge".to_string()),
    });
    let _out_rx2 = establish_peer(&mut manager, peer);
    manager.sweep_gr_stale(peer);

    assert_eq!(
        manager
            .ribs
            .get(&peer)
            .map(crate::adj_rib_in::AdjRibIn::len),
        Some(0),
        "stale routes are swept but the Adj-RIB-In entry survives"
    );
    assert!(
        manager.peer_asn.contains_key(&peer),
        "identity must survive a sweep that fires before a late EoR"
    );
    assert!(manager.peer_bgp_id.contains_key(&peer));
    assert!(manager.peer_group.contains_key(&peer));
    assert!(
        manager.outbound_peers.contains_key(&peer),
        "outbound registration must survive a sweep that fires before a late EoR"
    );
}

// --- Route Reflector tests ---

fn establish_ibgp_peer(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    route_reflector_client: bool,
    negotiated_llgr_families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families,
    });
    outbound_rx
}

fn make_rr_ibgp_route(prefix: Ipv4Prefix, source: Ipv4Addr) -> Route {
    let mut route = make_route(prefix, source);
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    route
}

async fn drain_unicast_initial_dump(
    outbound_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<Route> {
    let mut announced = Vec::new();
    loop {
        let update = outbound_rx.recv().await.expect("initial dump stays open");
        assert!(
            update.unicast_withdrawals().next().is_none(),
            "an initial dump must not withdraw unicast routes"
        );
        announced.extend(update.announce.iter().cloned());
        if update.end_of_rib.contains(&(Afi::Ipv4, Safi::Unicast)) {
            return announced;
        }
    }
}

#[tokio::test]
async fn grouped_late_join_reflects_gr_retained_rr_client_route() {
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    let (_tx, mut manager) = direct_manager(cluster_id);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

    let mut source_rx = establish_ibgp_peer(&mut manager, source, 11, true, Vec::new());
    drain_eor(&mut source_rx).await;
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 11,
        peer: source,
        announced: vec![make_rr_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 11,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: Vec::new(),
        llgr_stale_time: 0,
    });

    let mut target_rx = establish_ibgp_peer(&mut manager, target, 21, false, Vec::new());
    assert!(
        manager.grouped_member_of(target).is_some(),
        "late join must exercise the grouped initial-dump path"
    );
    let initial = drain_unicast_initial_dump(&mut target_rx).await;
    assert!(
        initial
            .iter()
            .any(|route| route.prefix == Prefix::V4(prefix) && route.is_stale),
        "a non-client must receive an RR-client source's GR-retained route before EoR"
    );

    manager.sweep_gr_stale(source);
    assert!(
        !manager.peer_is_rr_client.contains_key(&source),
        "terminal GR expiry must remove the retained source classification"
    );
}

#[tokio::test]
async fn ungrouped_llgr_promotion_keeps_rr_client_route_advertised() {
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    let (_tx, mut manager) = direct_manager(cluster_id);
    manager.test_force_ungrouped = true;
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let family = (Afi::Ipv4, Safi::Unicast);

    let mut source_rx = establish_ibgp_peer(&mut manager, source, 31, true, vec![family]);
    drain_eor(&mut source_rx).await;
    let mut target_rx = establish_ibgp_peer(&mut manager, target, 41, false, vec![family]);
    drain_eor(&mut target_rx).await;
    assert!(manager.grouped_member_of(target).is_none());

    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 31,
        peer: source,
        announced: vec![make_rr_ibgp_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let initial = target_rx
        .try_recv()
        .expect("target receives reflected route");
    assert!(
        initial
            .announce
            .iter()
            .any(|route| route.prefix == Prefix::V4(prefix))
    );
    assert_eq!(initial.unicast_withdrawals().count(), 0);

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 31,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![family],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: family.0,
            safi: family.1,
            forwarding_preserved: true,
            stale_time: 600,
        }],
        llgr_stale_time: 600,
    });
    while let Ok(update) = target_rx.try_recv() {
        assert!(
            !update
                .unicast_withdrawals()
                .copied()
                .collect::<Vec<_>>()
                .contains(&(Prefix::V4(prefix), 0)),
            "GR entry must not withdraw the reflected route"
        );
    }

    manager.sweep_gr_stale(source);
    while let Ok(update) = target_rx.try_recv() {
        assert!(
            !update
                .unicast_withdrawals()
                .copied()
                .collect::<Vec<_>>()
                .contains(&(Prefix::V4(prefix), 0)),
            "LLGR promotion must not reclassify the retained client route as split-horizon"
        );
    }
    assert!(
        manager.adj_ribs_out[&target]
            .get(&Prefix::V4(prefix), 0)
            .is_some(),
        "the ungrouped target must retain the reflected prefix after LLGR promotion"
    );
    assert_eq!(manager.peer_is_rr_client.get(&source), Some(&true));

    manager.sweep_llgr_stale(source, &[family]);
    assert!(
        !manager.peer_is_rr_client.contains_key(&source),
        "terminal LLGR expiry must remove the retained source classification"
    );
}

/// A retained dynamic neighbor can reconnect under a changed peer-group
/// role. A new non-client must get the same initial dump whether another
/// non-client joined before the reconnect or not.
#[tokio::test(start_paused = true)]
async fn retained_rr_role_change_reaches_existing_groups_before_source_eor() {
    check_retained_reflection(Safi::Unicast);
}

#[tokio::test(start_paused = true)]
async fn retained_rr_role_change_reaches_vpn_groups_before_source_eor() {
    check_retained_reflection(Safi::MplsVpn);
}

#[tokio::test(start_paused = true)]
async fn retained_rr_role_change_reaches_private_families_before_source_eor() {
    for safi in [
        Safi::LabeledUnicast,
        Safi::FlowSpec,
        Safi::BgpLs,
        Safi::RtConstrain,
        Safi::Evpn,
    ] {
        check_retained_reflection(safi);
    }
}

#[tokio::test(start_paused = true)]
async fn retained_rr_role_change_reaches_prepared_table_without_a_receiver() {
    for old in [true, false] {
        check_nonclient_replay(Safi::Unicast, old, !old, Receiver::Prepared);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receiver {
    Cold,
    Live,
    Prepared,
}

fn check_retained_reflection(safi: Safi) {
    for (old, new) in [(true, true), (false, false), (true, false), (false, true)] {
        for receiver in [Receiver::Cold, Receiver::Live] {
            check_nonclient_replay(safi, old, new, receiver);
        }
    }
}

fn reflection_counts(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    family: (Afi, Safi),
    prefix: Prefix,
    vpn_key: &crate::route::VpnRibRouteKey,
) -> (usize, usize, usize) {
    let mut counts = (0, 0, 0);
    while let Ok(update) = rx.try_recv() {
        for (i, route) in update.announce.iter().enumerate() {
            assert_eq!(route.prefix, prefix);
            counts.0 += usize::from(update.announces(i));
        }
        for route in update.vpn_announce.iter() {
            assert_eq!(&route.key(), vpn_key);
            counts.0 += 1;
        }
        for key in update.unicast_withdrawals() {
            assert_eq!(*key, (prefix, 0));
            counts.1 += 1;
        }
        for key in &update.vpn_withdraw {
            assert_eq!(key, vpn_key);
            counts.1 += 1;
        }
        counts.0 += update.labeled_announce.len()
            + update.flowspec_announce.len()
            + update.bgpls_announce.len()
            + update.evpn_announce.len()
            // The reflector's own default is independent of the source role.
            + update.rtc_announce.iter().filter(|route| !route.nlri.is_default()).count();
        counts.1 += update.labeled_withdraw.len()
            + update.flowspec_withdraw.len()
            + update.bgpls_withdraw.len()
            + update.evpn_withdraw.len()
            + update.rtc_withdraw.len();
        counts.2 += usize::from(update.end_of_rib.contains(&family));
    }
    counts
}

fn prepare_nonclient_table(manager: &mut RibManager, peer: PeerId) -> usize {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer,
        export_policy: Some(deny_default_prefix_chain()),
        reply,
    });
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().unwrap();
    let gid = manager.prepared_destination.unwrap();
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 21,
    });
    assert!(manager.outbound_peers.is_empty());
    assert!(manager.group_ribs[&gid].members.is_empty());
    gid
}

fn check_source_dump(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, family: (Afi, Safi)) {
    if family.1 == Safi::RtConstrain {
        let initial = rx.try_recv().unwrap();
        assert_eq!(initial.rtc_announce.len(), 1);
        assert!(initial.rtc_announce[0].nlri.is_default());
    }
    let marker = rx.try_recv().unwrap();
    assert_eq!(marker.end_of_rib, [family]);
    assert!(rx.is_empty());
}

fn check_nonclient_replay(safi: Safi, old: bool, new: bool, receiver: Receiver) {
    let (_tx, mut manager) = direct_manager(Some(Ipv4Addr::new(10, 0, 0, 254)));
    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(addr);
    let earlier = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let late = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let vpn = make_vpn_rib_route(addr, 1, 100, 100);
    let vpn_key = vpn.key();
    let family = match safi {
        Safi::Evpn => (Afi::L2Vpn, safi),
        Safi::BgpLs => (Afi::BgpLs, safi),
        _ => (Afi::Ipv4, safi),
    };
    let up = |manager: &mut RibManager, peer, session_id, supersedes: Option<u64>, client| {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: supersedes.is_some(),
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([family]),
            peer_enhanced_refresh: false,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (tx, rx) = mpsc::channel(16);
        manager.handle_update(RibUpdate::PeerUp {
            peer,
            session_id,
            supersedes: supersedes.and_then(std::num::NonZeroU64::new),
            peer_router_id: if peer == source {
                addr
            } else {
                Ipv4Addr::UNSPECIFIED
            },
            peer_asn: 65000,
            outbound_tx: tx,
            export_policy: (peer == late && receiver == Receiver::Prepared)
                .then(deny_default_prefix_chain),
            sendable_families: vec![family],
            is_ebgp: false,
            route_reflector_client: client,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        rx
    };
    let mut first = up(&mut manager, source, 11, None, old);
    check_source_dump(&mut first, family);
    retain_reflected_route(&mut manager, addr, family, prefix, vpn);
    let drain = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        reflection_counts(rx, family, Prefix::V4(prefix), &vpn_key)
    };
    let mut earlier_rx = (receiver != Receiver::Cold).then(|| {
        let mut rx = up(&mut manager, earlier, 21, None, false);
        assert_eq!(
            drain(&mut rx),
            (usize::from(old), 0, 1),
            "initial: {safi:?}"
        );
        rx
    });
    let prepared = (receiver == Receiver::Prepared).then(|| {
        let gid = prepare_nonclient_table(&mut manager, earlier);
        drop(earlier_rx.take());
        gid
    });
    let mut replacement = up(&mut manager, source, 12, Some(11), new);
    assert_eq!(drain(&mut replacement), (0, 0, 1));
    assert_eq!(manager.peer_is_rr_client[&source], new);
    assert_eq!(manager.peer_retention(source).stale_routes, 1);
    let mut rx = up(&mut manager, late, 31, None, false);
    if let Some(gid) = prepared {
        assert_eq!(manager.grouped_member_of(late), Some(gid));
    } else if matches!(safi, Safi::Unicast | Safi::MplsVpn) {
        assert!(manager.grouped_member_of(late).is_some());
    }
    assert_eq!(
        drain(&mut rx),
        (usize::from(new), 0, 1),
        "join: {safi:?} {old} -> {new}, {receiver:?}"
    );
    if let Some(rx) = &mut earlier_rx {
        assert_eq!(
            manager.grouped_member_of(late),
            manager.grouped_member_of(earlier)
        );
        assert_eq!(
            drain(rx),
            (usize::from(!old && new), usize::from(old && !new), 0),
            "existing: {safi:?} {old} -> {new}"
        );
    }
}

fn retain_reflected_route(
    manager: &mut RibManager,
    addr: Ipv4Addr,
    family: (Afi, Safi),
    prefix: Ipv4Prefix,
    vpn: crate::route::VpnRibRoute,
) {
    let source = peer_v4(addr);
    manager.handle_update(match family.1 {
        Safi::Unicast | Safi::FlowSpec | Safi::Evpn => RibUpdate::RoutesReceived {
            peer: source,
            session_id: 11,
            announced: if family.1 == Safi::Unicast {
                let mut route = make_rr_ibgp_route(prefix, addr);
                route.peer_router_id = addr;
                vec![route]
            } else {
                vec![]
            },
            withdrawn: vec![],
            flowspec_announced: if family.1 == Safi::FlowSpec {
                let mut route = crate::test_support::make_flowspec_route(addr);
                route.origin_type = crate::route::RouteOrigin::Ibgp;
                route.peer_router_id = addr;
                vec![route]
            } else {
                vec![]
            },
            flowspec_withdrawn: vec![],
            evpn_announced: if family.1 == Safi::Evpn {
                vec![make_evpn_imet(addr, 100)]
            } else {
                vec![]
            },
            evpn_withdrawn: vec![],
            validated_with: None,
        },
        Safi::MplsVpn => RibUpdate::VpnRoutesReceived {
            peer: source,
            session_id: 11,
            announced: vec![vpn],
            withdrawn: vec![],
        },
        Safi::LabeledUnicast => RibUpdate::LabeledRoutesReceived {
            peer: source,
            session_id: 11,
            announced: vec![make_labeled_rib_route(addr, 41, 100, 100)],
            withdrawn: vec![],
        },
        Safi::BgpLs => RibUpdate::BgpLsRoutesReceived {
            peer: source,
            session_id: 11,
            announced: vec![make_bgpls_route(addr, 1, 100)],
            withdrawn: vec![],
        },
        Safi::RtConstrain => RibUpdate::RtcRoutesReceived {
            peer: source,
            session_id: 11,
            announced: vec![make_rtc_rib_route(addr, 7, 100)],
            withdrawn: vec![],
        },
        _ => unreachable!(),
    });
    drain_route_chunks(manager);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 11,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![family],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
}

#[tokio::test]
async fn rr_client_role_is_overwritten_when_source_reestablishes_as_nonclient() {
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    let (_tx, mut manager) = direct_manager(cluster_id);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));

    let mut first_rx = establish_ibgp_peer(&mut manager, source, 51, true, Vec::new());
    drain_eor(&mut first_rx).await;
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 51,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: Vec::new(),
        llgr_stale_time: 0,
    });
    assert_eq!(manager.peer_is_rr_client.get(&source), Some(&true));

    let mut replacement_rx = establish_ibgp_peer(&mut manager, source, 52, false, Vec::new());
    drain_eor(&mut replacement_rx).await;
    assert_eq!(
        manager.peer_is_rr_client.get(&source),
        Some(&false),
        "new-session registration must overwrite the retained GR role"
    );
}

// --- Per-family LLGR lifecycle (LAN-282) + LLGR export coupling (LAN-191) ---

/// Re-establish `peer` through the run loop as an iBGP RR client with the
/// given sendable families.
async fn channel_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    sendable: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: sendable,
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    out_rx
}

async fn send_eor(tx: &mpsc::Sender<RibUpdate>, peer: PeerId, afi: Afi, safi: Safi) {
    tx.send(RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi,
        safi,
    })
    .await
    .unwrap();
}

/// RFC 9494 §4.3: the stale time is per AFI/SAFI. Two families with
/// different peer-advertised stale times must be swept on their OWN
/// deadlines — the shorter one first, the longer one retained until its
/// own timer expires (the old peer-wide min purged both at the shorter).
#[tokio::test]
async fn llgr_mixed_stale_times_sweep_per_family() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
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
        session_id: 0,
        peer: source,
        announced: vec![make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    // GR with per-family LLGR stale times: unicast 10 s, VPN 60 s.
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![
            rustbgpd_wire::LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
                stale_time: 10,
            },
            rustbgpd_wire::LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::MplsVpn,
                forwarding_preserved: true,
                stale_time: 60,
            },
        ],
        llgr_stale_time: 3600,
    })
    .await
    .unwrap();
    assert!(query_best_routes(&tx).await[0].is_stale);

    // Past the GR timer: both families promote to LLGR-stale.
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(query_best_routes(&tx).await[0].status.is_llgr_stale());
    assert!(query_vpn_routes(&tx).await[0].status.is_llgr_stale());

    // Past the unicast stale time only: unicast swept, VPN retained.
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    assert!(
        query_best_routes(&tx).await.is_empty(),
        "shorter-stale-time family must be swept on its own deadline"
    );
    let vpn = query_vpn_routes(&tx).await;
    assert_eq!(
        vpn.len(),
        1,
        "longer-stale-time family must survive the shorter family's sweep"
    );
    assert!(vpn[0].status.is_llgr_stale());

    // Past the VPN stale time: the remaining family is swept.
    tokio::time::advance(Duration::from_secs(50)).await;
    tokio::task::yield_now().await;
    assert!(query_vpn_routes(&tx).await.is_empty());

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9494: the ORIGINAL Long-Lived Stale Time bounds total retention.
/// A peer that re-establishes during LLGR and goes down again must not
/// restart the timer — the surviving deadline is re-used, and the
/// LLGR-stale routes are retained (not purged) across the second reset.
#[tokio::test]
async fn llgr_reconnect_and_second_down_preserve_original_deadline() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let family = vec![(Afi::Ipv4, Safi::Unicast)];
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // GR down with a 20 s LLST; promotion happens ~t=3, deadline ~t=23.
    tx.send(gr_with_llgr(source, 2, family.clone(), family.clone(), 20))
        .await
        .unwrap();
    assert!(query_best_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(query_best_routes(&tx).await[0].status.is_llgr_stale());

    // ~t=13: re-establish during LLGR, then drop again WITHOUT refreshing.
    // A restarted timer would push the sweep out to ~t=33.
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::task::yield_now().await;
    let _out_rx = channel_peer_up(&tx, source, ipv4_sendable()).await;
    tx.send(gr_with_llgr(source, 100, family.clone(), family, 20))
        .await
        .unwrap();

    // The LLGR-stale route survives the second reset (RFC 9494 retention —
    // the old purge-on-second-reset would have deleted it here)...
    let best = query_best_routes(&tx).await;
    assert_eq!(
        best.len(),
        1,
        "LLGR-stale route must be retained across consecutive resets"
    );
    assert!(best[0].status.is_llgr_stale());
    assert!(!best[0].is_stale, "must not be demoted back to GR-stale");

    // ...but only until the ORIGINAL deadline (~t=23): at ~t=25 it is gone,
    // long before both the restarted-timer horizon (~t=33) and the second
    // session's GR window (~t=113).
    tokio::time::advance(Duration::from_secs(12)).await;
    tokio::task::yield_now().await;
    assert!(
        query_best_routes(&tx).await.is_empty(),
        "original LLST must bound total retention through reconnects"
    );

    drop(tx);
    handle.await.unwrap();
}

/// LLGR→GR re-establishment carries the `LLGR_STALE` state: routes stay
/// LLGR-stale (flag + community) through the new session until End-of-RIB,
/// which retires both the staleness and the family's surviving original
/// deadline — a refreshed table must NOT be swept at the old LLST horizon.
#[tokio::test]
async fn llgr_reestablish_carries_llgr_stale_until_eor() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let family = vec![(Afi::Ipv4, Safi::Unicast)];

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(gr_with_llgr(source, 2, family.clone(), family, 60))
        .await
        .unwrap();
    assert!(query_best_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    // Re-establish during LLGR: the unrefreshed route keeps its LLGR-stale
    // flag and community while the session waits for End-of-RIB.
    let _out_rx = channel_peer_up(&tx, source, ipv4_sendable()).await;
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(
        best[0].status.is_llgr_stale(),
        "LLGR_STALE state must carry through re-establishment until EoR"
    );
    assert!(
        best[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
    );

    // The peer re-advertises the route and completes with End-of-RIB.
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    send_eor(&tx, source, Afi::Ipv4, Safi::Unicast).await;
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(!best[0].is_stale && !best[0].status.is_llgr_stale());
    assert!(
        !best[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "locally injected LLGR_STALE community must be stripped after EoR"
    );

    // Past the original 60 s LLST: the refreshed route must survive — EoR
    // retired the family's deadline.
    tokio::time::advance(Duration::from_secs(70)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        query_best_routes(&tx).await.len(),
        1,
        "EoR must retire the surviving original deadline for the family"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Re-advertised routes already use canonical fresh attributes. `EoR`
/// removes the unrefreshed route; a later refresh preserves that sharing.
#[tokio::test]
async fn llgr_reconnect_refresh_and_eor_preserve_canonical_fresh_attributes() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let family = vec![(Afi::Ipv4, Safi::Unicast)];
    let _initial_out_rx = channel_peer_up(&tx, source, ipv4_sendable()).await;
    let routes = |count| {
        (1..=count)
            .map(|octet| {
                make_route(
                    Ipv4Prefix::new(Ipv4Addr::new(192, 168, octet, 0), 24),
                    Ipv4Addr::new(10, 0, 0, 1),
                )
            })
            .collect()
    };
    let announce = |announced| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    tx.send(announce(routes(3))).await.unwrap();
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 60))
        .await
        .unwrap();
    assert!(
        query_best_routes(&tx)
            .await
            .iter()
            .all(|route| route.is_stale)
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(
        query_best_routes(&tx)
            .await
            .iter()
            .all(|route| route.status.is_llgr_stale())
    );
    let _out_rx = channel_peer_up(&tx, source, ipv4_sendable()).await;
    tx.send(announce(routes(2))).await.unwrap();
    let refreshed = query_best_routes(&tx).await;
    assert_eq!(refreshed.len(), 3, "the unrefreshed route waits for EoR");
    let fresh: Vec<_> = refreshed
        .iter()
        .filter(|route| !route.status.is_llgr_stale())
        .collect();
    assert_eq!(fresh.len(), 2);
    assert!(Arc::ptr_eq(&fresh[0].attributes, &fresh[1].attributes));
    let canonical = Arc::clone(&fresh[0].attributes);

    send_eor(&tx, source, Afi::Ipv4, Safi::Unicast).await;
    let completed = query_best_routes(&tx).await;
    assert_eq!(completed.len(), 2, "EoR sweeps the unrefreshed route");
    for route in completed {
        assert!(!route.is_stale && !route.status.is_llgr_stale());
        assert!(
            !route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
        assert!(Arc::ptr_eq(&canonical, &route.attributes));
    }
    // Transport admits BoRR for a GR family only after its initial EoR.
    tx.send(RibUpdate::BeginRouteRefresh {
        peer: source,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    tx.send(announce(routes(2))).await.unwrap();
    tx.send(RibUpdate::EndRouteRefresh {
        peer: source,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let after_refresh = query_best_routes(&tx).await;
    assert_eq!(after_refresh.len(), 2);
    for route in after_refresh {
        assert!(Arc::ptr_eq(&canonical, &route.attributes));
    }
    drop(tx);
    handle.await.unwrap();
}

/// Reconnect-before-expiry across every LLGR-capable family on one peer
/// (unicast, VPN, labeled, EVPN, RTC): promotion marks all five families
/// LLGR-stale; the peer re-establishes, re-advertises everything, and
/// sends per-family End-of-RIB — every route survives past the original
/// LLST fresh.
#[expect(
    clippy::too_many_lines,
    reason = "announce + assert across five address families"
)]
#[tokio::test]
async fn llgr_reconnect_before_expiry_across_families() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let src_v4 = Ipv4Addr::new(10, 0, 0, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let families = vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::RtConstrain),
    ];

    let announce_all = |tx: mpsc::Sender<RibUpdate>| async move {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_route(prefix, src_v4)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![make_evpn_imet(src_v4, 100)],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        tx.send(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_vpn_rib_route(src_v4, 31, 100, 100)],
            withdrawn: vec![],
        })
        .await
        .unwrap();
        tx.send(RibUpdate::LabeledRoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_labeled_rib_route(src_v4, 41, 100, 100)],
            withdrawn: vec![],
        })
        .await
        .unwrap();
        tx.send(RibUpdate::RtcRoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_rtc_rib_route(src_v4, 7, 100)],
            withdrawn: vec![],
        })
        .await
        .unwrap();
    };
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    announce_all(tx.clone()).await;

    tx.send(gr_with_llgr(
        source,
        2,
        families.clone(),
        families.clone(),
        30,
    ))
    .await
    .unwrap();
    // Sync: the GR entry must be processed before time advances.
    assert!(query_best_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    assert!(query_best_routes(&tx).await[0].status.is_llgr_stale());
    assert!(query_vpn_routes(&tx).await[0].status.is_llgr_stale());
    assert!(query_labeled_routes(&tx).await[0].is_llgr_stale);
    assert!(query_evpn_routes(&tx).await[0].is_llgr_stale);
    assert!(query_rtc_routes(&tx).await[0].is_llgr_stale);

    // Re-establish before expiry, re-advertise everything, EoR per family.
    let _out_rx = channel_peer_up(&tx, source, families.clone()).await;
    announce_all(tx.clone()).await;
    for &(afi, safi) in &families {
        send_eor(&tx, source, afi, safi).await;
    }

    // Past the original 30 s LLST: every family survived, fresh.
    tokio::time::advance(Duration::from_secs(35)).await;
    tokio::task::yield_now().await;
    let best = query_best_routes(&tx).await;
    assert_eq!(
        best.len(),
        1,
        "unicast must survive reconnect-before-expiry"
    );
    assert!(!best[0].is_stale && !best[0].status.is_llgr_stale());
    let vpn = query_vpn_routes(&tx).await;
    assert_eq!(vpn.len(), 1, "VPN must survive reconnect-before-expiry");
    assert!(!vpn[0].is_stale && !vpn[0].status.is_llgr_stale());
    let labeled = query_labeled_routes(&tx).await;
    assert_eq!(
        labeled.len(),
        1,
        "labeled must survive reconnect-before-expiry"
    );
    assert!(!labeled[0].is_stale && !labeled[0].is_llgr_stale);
    let evpn = query_evpn_routes(&tx).await;
    assert_eq!(evpn.len(), 1, "EVPN must survive reconnect-before-expiry");
    assert!(!evpn[0].is_stale && !evpn[0].is_llgr_stale);
    // The RTC-capable re-establishment also self-originates the default
    // wildcard RTC NLRI — pick out the peer's own route.
    let rtc = query_rtc_routes(&tx).await;
    let peer_rtc: Vec<_> = rtc.iter().filter(|r| r.peer == source).collect();
    assert_eq!(
        peer_rtc.len(),
        1,
        "RTC must survive reconnect-before-expiry"
    );
    assert!(!peer_rtc[0].is_stale && !peer_rtc[0].is_llgr_stale);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-191: EVPN GR-stale routes deliberately continue to be exported
/// during the GR window (RFC 4724 permits advertising stale paths) — the
/// operational tradeoff is documented at the EVPN staging gate. A GR entry
/// must not withdraw the already-advertised EVPN route from other peers.
#[tokio::test]
async fn evpn_gr_stale_routes_keep_exporting_during_gr_window() {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);

    // eBGP target: iBGP targets would be split-horizon-suppressed without
    // an RR cluster-id, and GR-stale export is not eBGP-gated (only
    // LLGR-stale toward a non-LLGR eBGP peer is).
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(&tx, target, evpn_sendable(), true, vec![], None).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let imet = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
    let key = imet.key();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![imet],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let first = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first.evpn_announce.len(), 1);

    // Source enters GR covering EVPN (no LLGR).
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::L2Vpn, Safi::Evpn)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    let evpn = query_evpn_routes(&tx).await;
    assert_eq!(evpn.len(), 1);
    assert!(evpn[0].is_stale, "route must be GR-stale during the window");

    // The stale route stays exported: no withdraw toward the target.
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update.evpn_withdraw.contains(&key),
            "GR-stale EVPN route must keep exporting during the GR window"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

mod deadline_map {

    use std::time::Duration;

    use crate::manager::graceful_restart::DeadlineMap;

    fn at(secs: u64) -> tokio::time::Instant {
        tokio::time::Instant::now() + Duration::from_secs(secs)
    }

    #[tokio::test(start_paused = true)]
    async fn min_tracks_inserts_without_rescanning() {
        let mut map = DeadlineMap::default();
        assert_eq!(map.min(), None);
        map.insert("b", at(30));
        map.insert("a", at(10));
        map.insert("c", at(20));
        assert!(!map.is_stale());
        assert_eq!(map.min(), Some(at(10)));
        assert_eq!(map.len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn removing_the_minimum_invalidates_and_rescans() {
        let mut map = DeadlineMap::default();
        map.insert("a", at(10));
        map.insert("b", at(20));
        map.insert("c", at(30));
        assert_eq!(map.remove("b"), Some(at(20)));
        assert!(
            !map.is_stale(),
            "dropping a non-minimum entry keeps the cache"
        );
        assert_eq!(map.remove("a"), Some(at(10)));
        assert!(map.is_stale());
        assert_eq!(map.min(), Some(at(30)));
        assert!(!map.is_stale());
        assert_eq!(map.remove("missing"), None);
        assert_eq!(map.min(), Some(at(30)));
    }

    #[tokio::test(start_paused = true)]
    async fn removing_one_of_tied_minima_rescans_to_the_survivor() {
        let mut map = DeadlineMap::default();
        map.insert("a", at(10));
        map.insert("b", at(10));
        map.insert("c", at(30));
        assert_eq!(map.min(), Some(at(10)));
        assert_eq!(map.remove("a"), Some(at(10)));
        assert!(
            map.is_stale(),
            "removing a value equal to the cached minimum invalidates it"
        );
        assert_eq!(
            map.min(),
            Some(at(10)),
            "the tied survivor is still the minimum"
        );
        assert!(!map.is_stale());
        assert_eq!(map.remove("b"), Some(at(10)));
        assert_eq!(map.min(), Some(at(30)));
    }

    #[tokio::test(start_paused = true)]
    async fn overwriting_the_minimum_rescans_to_the_new_value() {
        let mut map = DeadlineMap::default();
        map.insert("a", at(10));
        map.insert("b", at(20));
        assert_eq!(map.insert("a", at(40)), Some(at(10)));
        assert_eq!(map.min(), Some(at(20)));
        assert_eq!(map.insert("b", at(5)), Some(at(20)));
        assert_eq!(map.min(), Some(at(5)));
    }

    #[tokio::test(start_paused = true)]
    async fn retain_and_drain_to_empty_report_none() {
        let mut map = DeadlineMap::default();
        map.insert(("p1", 1), at(10));
        map.insert(("p1", 2), at(20));
        map.insert(("p2", 1), at(15));
        map.retain(|&(peer, _)| peer != "p1");
        assert_eq!(map.min(), Some(at(15)));
        assert_eq!(map.len(), 1);
        map.retain(|_| true);
        assert!(!map.is_stale());
        assert_eq!(map.min(), Some(at(15)));
        assert_eq!(map.remove(&("p2", 1)), Some(at(15)));
        assert!(map.is_empty());
        assert!(!map.is_stale());
        assert_eq!(map.min(), None);
        map.insert(("p3", 1), at(7));
        assert_eq!(map.min(), Some(at(7)));
        map.retain(|_| false);
        assert_eq!(map.min(), None);
    }
}

// Build the same busy-actor deferral window as the lifecycle tests, with
// retained FlowSpec and fresh input from the re-established session.
async fn deferred_retention_peer(
    llgr: bool,
) -> (
    mpsc::Sender<RibUpdate>,
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (tx, mut manager) = direct_manager(None);
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(source);
    manager.handle_update(registering_peer_up(peer, 0));
    let _old_rx = establish_peer(&mut manager, peer);
    let mut old_route = make_flowspec_route(source);
    old_route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
    )];
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![old_route],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
        peer_notification_gr: false,
        peer_llgr_capable: llgr,
        peer_llgr_families: if llgr {
            vec![rustbgpd_wire::LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::FlowSpec,
                forwarding_preserved: true,
                stale_time: 10,
            }]
        } else {
            vec![]
        },
        llgr_stale_time: if llgr { 10 } else { 0 },
    });
    manager.initial_dump_defer_min_routes = 0;
    tx.try_send(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 0,
        peer_group: Some("edge".to_string()),
    })
    .unwrap();
    let new_rx = establish_peer(&mut manager, peer);
    // Consume the queued context while leaving the initial registration pending.
    manager.drain_ready_updates().await;
    if llgr {
        // The GR timer can expire before the deferred dump. Promotion is
        // nonterminal; the original LLGR timer then owns terminal cleanup.
        manager.sweep_gr_stale(peer);
        assert!(!manager.gr_peers.contains_key(&peer));
        assert!(manager.llgr_peers.contains_key(&peer));
    }
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![make_flowspec_route(source)],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.flowspec_len(), 2);
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(!manager.outbound_peers.contains_key(&peer));
    assert!(manager.live_sessions.contains_key(&peer));
    (tx, manager, new_rx)
}

#[tokio::test]
async fn retention_expiry_spares_deferred_reestablished_peer() {
    for llgr in [false, true] {
        let (_tx, mut manager, _new_rx) = deferred_retention_peer(llgr).await;
        let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        if llgr {
            manager.sweep_llgr_stale(peer, &[(Afi::Ipv4, Safi::FlowSpec)]);
        } else {
            manager.sweep_gr_stale(peer);
        }
        let fresh_key = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1)).selection_key();
        assert!(
            manager.loc_rib.get_flowspec(&fresh_key).is_some(),
            "retention expiry must preserve fresh FlowSpec from the live deferred session (LLGR={llgr})"
        );
        assert_eq!(manager.loc_rib.flowspec_len(), 1, "stale route must expire");
        assert_eq!(manager.ribs[&peer].flowspec_len(), 1);
        assert!(manager.live_sessions.contains_key(&peer));
        assert!(manager.peer_asn.contains_key(&peer));
        assert!(manager.peer_bgp_id.contains_key(&peer));
        assert_eq!(
            manager.peer_group.get(&peer).map(String::as_str),
            Some("edge")
        );
        assert!(manager.pending_initial_registrations.contains(&peer));
        assert!(!manager.gr_peers.contains_key(&peer));
        assert!(!manager.llgr_peers.contains_key(&peer));
        manager.advance_pending_initial_registration();
        assert!(manager.outbound_peers.contains_key(&peer));
    }
}

#[tokio::test(start_paused = true)]
async fn run_loop_retention_expiry_precedes_deferred_registration() {
    for llgr in [false, true] {
        let (tx, manager, mut new_rx) = deferred_retention_peer(llgr).await;
        let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        // Start the actual actor with a due timer and a pending registration.
        // Virtual time makes the ordering deterministic without a bulk table.
        tokio::time::advance(std::time::Duration::from_secs(10)).await;
        let handle = tokio::spawn(manager.run());
        let dump = tokio::time::timeout(std::time::Duration::from_secs(1), new_rx.recv()).await;
        let best = query_flowspec_routes(&tx).await;
        drop(tx);
        handle.await.unwrap();
        assert_eq!(best.len(), 1, "only the fresh route survives (LLGR={llgr})");
        assert!(!best[0].is_stale && !best[0].is_llgr_stale);
        assert_eq!(best[0].peer, peer);
        let dump = dump
            .expect("deferred registration must complete")
            .expect("the live session's sender must survive expiry");
        assert_ne!(dump.end_of_rib.len(), 0);
    }
}

// --- RFC 9494 §4.2: LLGR families outside the GR capability, and the
// reconnect capability checks (RFC 4724 §4.2 / RFC 9494 §4.2) ---

const V4_UNICAST: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6_UNICAST: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

fn retention_source() -> PeerId {
    peer_v4(Ipv4Addr::new(10, 0, 0, 1))
}

fn retention_v4_prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24))
}

fn retention_v6_prefix() -> Prefix {
    Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32))
}

/// One IPv4 and one IPv6 unicast route from `source` into a direct manager.
fn announce_dual_stack(manager: &mut RibManager, source: PeerId) {
    let mut v6 = make_v6_route(
        Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32),
        "2001:db8::1".parse().unwrap(),
    );
    set_peer(&mut v6, source);

    register_test_peer(manager, source, 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
            v6,
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn adj_route(manager: &RibManager, peer: PeerId, prefix: Prefix) -> Option<Route> {
    manager
        .ribs
        .get(&peer)
        .and_then(|rib| rib.iter().find(|route| route.prefix == prefix).cloned())
}

fn assert_llgr_stale(route: Option<Route>, what: &str) {
    let route = route.unwrap_or_else(|| panic!("{what}: route must be retained"));
    assert!(
        route.status.is_llgr_stale(),
        "{what}: route must be LLGR-stale"
    );
    assert!(!route.is_stale, "{what}: route must not be GR-stale");
    assert!(
        route
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "{what}: route must carry LLGR_STALE"
    );
}

fn family_set(families: &[(Afi, Safi)]) -> HashSet<(Afi, Safi)> {
    families.iter().copied().collect()
}

/// Re-establish `peer` with the new OPEN's GR and LLGR family lists staged
/// the way transport does before `PeerUp`.
fn reconnect_with_capabilities(
    manager: &mut RibManager,
    peer: PeerId,
    gr_families: &[(Afi, Safi)],
    llgr_families: &[(Afi, Safi)],
) -> mpsc::Receiver<OutboundRouteUpdate> {
    reconnect_with_llgr_stale_time(manager, peer, gr_families, llgr_families, 60)
}

/// `reconnect_with_capabilities` with an explicit Long-Lived Stale Time for
/// every family of the new LLGR capability (local `llgr_stale_time` 3600).
fn reconnect_with_llgr_stale_time(
    manager: &mut RibManager,
    peer: PeerId,
    gr_families: &[(Afi, Safi)],
    llgr_families: &[(Afi, Safi)],
    stale_time: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: 0,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(gr_families.to_vec()),
        peer_enhanced_refresh: false,
        peer_llgr_families: llgr_families
            .iter()
            .map(|&(afi, safi)| rustbgpd_wire::LlgrFamily {
                afi,
                safi,
                forwarding_preserved: true,
                stale_time,
            })
            .collect(),
        local_llgr_stale_time: 3600,
    });
    let (out_tx, out_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(1, 1, 1, 1),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: llgr_families.to_vec(),
    });
    out_rx
}

/// LLGR-only peer (GR capability with no families): RFC 9494 §4.1/§4.2
/// deem the Restart Time zero, so the routes are LLGR-stale from session
/// down, least preferred, and swept at the Long-Lived Stale Time.
#[tokio::test(start_paused = true)]
async fn llgr_only_peer_retains_routes_as_llgr_stale_until_llst_expiry() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    // A fresh alternative that loses to the source on router ID alone.
    let alternative = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    manager.handle_update(registering_peer_up(alternative, 0));
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: alternative,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
            Ipv4Addr::new(10, 0, 0, 2),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.loc_rib.get(&retention_v4_prefix()).map(|r| r.peer),
        Some(source)
    );

    manager.handle_update(gr_with_llgr(source, 120, vec![], vec![V4_UNICAST], 30));

    assert_llgr_stale(
        adj_route(&manager, source, retention_v4_prefix()),
        "LLGR-only family",
    );
    assert!(
        adj_route(&manager, source, retention_v6_prefix()).is_none(),
        "a family in neither capability is withdrawn"
    );
    assert_eq!(
        manager.loc_rib.get(&retention_v4_prefix()).map(|r| r.peer),
        Some(alternative),
        "the LLGR-stale route must be least preferred"
    );
    assert!(!manager.gr_peers.contains_key(&source), "no GR phase runs");
    assert_eq!(
        manager.llgr_peers.get(&source),
        Some(&family_set(&[V4_UNICAST]))
    );

    tokio::time::advance(Duration::from_secs(31)).await;
    manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert!(
        adj_route(&manager, source, retention_v4_prefix()).is_none(),
        "the Long-Lived Stale Time bounds retention"
    );
    assert!(!manager.llgr_peers.contains_key(&source));
    assert!(!manager.llgr_peer_config.contains_key(&source));
}

/// Partial GR, GR{v4} + LLGR{v4, v6}: v6 enters LLGR at session down
/// (Restart Time deemed zero) while v4 runs GR first, then joins it.
#[tokio::test(start_paused = true)]
async fn partial_gr_retains_llgr_only_family_and_promotes_gr_family_later() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);

    manager.handle_update(gr_with_llgr(
        source,
        10,
        vec![V4_UNICAST],
        vec![V4_UNICAST, V6_UNICAST],
        60,
    ));

    let v4 = adj_route(&manager, source, retention_v4_prefix()).expect("v4 retained");
    assert!(
        v4.is_stale && !v4.status.is_llgr_stale(),
        "v4 is in the GR phase"
    );
    assert_llgr_stale(
        adj_route(&manager, source, retention_v6_prefix()),
        "v6 absent from the GR capability",
    );
    assert_eq!(
        manager.gr_peers.get(&source),
        Some(&family_set(&[V4_UNICAST]))
    );
    assert_eq!(
        manager.llgr_peers.get(&source),
        Some(&family_set(&[V6_UNICAST]))
    );

    // GR timer expiry promotes v4; v6 stays in the LLGR phase.
    manager.sweep_gr_stale(source);
    assert_llgr_stale(adj_route(&manager, source, retention_v4_prefix()), "v4");
    assert_llgr_stale(adj_route(&manager, source, retention_v6_prefix()), "v6");
    assert_eq!(
        manager.llgr_peers.get(&source),
        Some(&family_set(&[V4_UNICAST, V6_UNICAST])),
        "promotion must not drop the family already in LLGR"
    );
}

/// ADR-0142: the retention query reports the stale routes and the next
/// timer through GR, LLGR promotion and the final sweep.
#[tokio::test(start_paused = true)]
async fn retention_query_follows_gr_then_llgr_to_the_sweep() {
    fn retention(manager: &mut RibManager, peer: PeerId) -> crate::update::PeerRetention {
        manager.peer_retention(peer)
    }
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    assert_eq!(retention(&mut manager, source).stale_routes, 0);

    let start = tokio::time::Instant::now();
    manager.handle_update(gr_with_llgr(
        source,
        10,
        vec![V4_UNICAST],
        vec![V4_UNICAST],
        60,
    ));
    let gr = retention(&mut manager, source);
    assert!(gr.stale_routes > 0);
    assert_eq!(gr.next_deadline, Some(start + Duration::from_secs(10)));

    tokio::time::advance(Duration::from_secs(10)).await;
    manager.sweep_gr_stale(source);
    let llgr = retention(&mut manager, source);
    assert!(llgr.stale_routes > 0, "promoted, still retained");
    assert_eq!(llgr.next_deadline, Some(start + Duration::from_secs(70)));

    tokio::time::advance(Duration::from_secs(61)).await;
    manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(
        retention(&mut manager, source),
        crate::update::PeerRetention {
            stale_routes: 0,
            next_deadline: None
        }
    );
}

/// Partial GR with a reconnect inside the GR window: both phases wait for
/// End-of-RIB together, and End-of-RIB for both ends all retention state.
#[tokio::test(start_paused = true)]
async fn partial_gr_reconnect_waits_for_eor_across_both_phases() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    manager.handle_update(gr_with_llgr(
        source,
        10,
        vec![V4_UNICAST],
        vec![V4_UNICAST, V6_UNICAST],
        60,
    ));

    let _new_rx = reconnect_with_capabilities(
        &mut manager,
        source,
        &[V4_UNICAST],
        &[V4_UNICAST, V6_UNICAST],
    );
    assert_eq!(
        manager.gr_peers.get(&source),
        Some(&family_set(&[V4_UNICAST, V6_UNICAST]))
    );
    assert!(!manager.llgr_peers.contains_key(&source));
    assert!(adj_route(&manager, source, retention_v4_prefix()).is_some());
    assert!(adj_route(&manager, source, retention_v6_prefix()).is_some());

    announce_dual_stack(&mut manager, source);
    for (afi, safi) in [V4_UNICAST, V6_UNICAST] {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: 0,
            afi,
            safi,
        });
    }
    for prefix in [retention_v4_prefix(), retention_v6_prefix()] {
        let route = adj_route(&manager, source, prefix).expect("refreshed route");
        assert!(!route.is_stale && !route.status.is_llgr_stale());
    }
    assert!(!manager.gr_peers.contains_key(&source));
    assert!(!manager.llgr_peers.contains_key(&source));
    assert!(!manager.llgr_peer_config.contains_key(&source));
    assert!(
        !manager
            .llgr_stale_deadlines
            .contains_key(&(source, Afi::Ipv6, Safi::Unicast))
    );
}

/// RFC 9494 §4.2: once the LLGR period has begun, a family the new LLGR
/// capability omits has its stale routes removed at re-establishment, not
/// at End-of-RIB or the Long-Lived Stale Time.
#[tokio::test(start_paused = true)]
async fn reconnect_omitting_family_from_llgr_capability_removes_it_at_peer_up() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    let both = vec![V4_UNICAST, V6_UNICAST];
    manager.handle_update(gr_with_llgr(source, 2, both.clone(), both, 60));
    manager.sweep_gr_stale(source);
    assert_llgr_stale(adj_route(&manager, source, retention_v6_prefix()), "v6");

    let _new_rx = reconnect_with_capabilities(&mut manager, source, &[V4_UNICAST], &[V4_UNICAST]);

    assert!(
        adj_route(&manager, source, retention_v6_prefix()).is_none(),
        "the omitted family's stale routes are removed at PeerUp"
    );
    assert!(
        !manager
            .llgr_stale_deadlines
            .contains_key(&(source, Afi::Ipv6, Safi::Unicast))
    );
    assert_llgr_stale(
        adj_route(&manager, source, retention_v4_prefix()),
        "a family still listed stays stale until End-of-RIB",
    );
    assert_eq!(
        manager.gr_peers.get(&source),
        Some(&family_set(&[V4_UNICAST]))
    );
}

/// RFC 4724 §4.2 and RFC 9494 §4.2: a re-established session with neither
/// capability removes every retained family at once, whichever phase it
/// was in (v4 in GR, v6 in LLGR), and completes the restart.
#[tokio::test(start_paused = true)]
async fn reconnect_without_gr_or_llgr_capability_removes_all_stale_routes_at_peer_up() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    manager.handle_update(gr_with_llgr(
        source,
        120,
        vec![V4_UNICAST],
        vec![V4_UNICAST, V6_UNICAST],
        60,
    ));

    let _new_rx = reconnect_with_capabilities(&mut manager, source, &[], &[]);

    assert!(adj_route(&manager, source, retention_v4_prefix()).is_none());
    assert!(adj_route(&manager, source, retention_v6_prefix()).is_none());
    assert!(manager.loc_rib.get(&retention_v4_prefix()).is_none());
    assert!(!manager.gr_peers.contains_key(&source));
    assert!(!manager.llgr_peers.contains_key(&source));
    assert!(!manager.gr_stale_deadlines.contains_key(&source));
    assert_eq!(manager.llgr_stale_deadlines.for_peer(source), []);
}

/// A GR capability that lists a family twice must not delete that family:
/// marking it stale a second time would read as a consecutive restart.
#[tokio::test(start_paused = true)]
async fn duplicate_gr_family_is_retained_not_deleted() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![V4_UNICAST, V4_UNICAST],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let v4 = adj_route(&manager, source, retention_v4_prefix()).expect("v4 retained");
    assert!(v4.is_stale);
}

pub(super) fn gr_gauges(manager: &RibManager, peer: PeerId) -> (f64, f64) {
    let label = peer.to_string();
    let labels = [("peer", label.as_str())];
    (
        gauge_metric_value(&manager.metrics, "bgp_gr_active_peers", &labels),
        gauge_metric_value(&manager.metrics, "bgp_gr_stale_routes", &labels),
    )
}

/// `bgp_gr_stale_routes` counts every route held for retention, GR-stale or
/// LLGR-stale: an LLGR-only peer reports its retained routes from session
/// down, and the gauges clear at the Long-Lived Stale Time sweep.
#[tokio::test(start_paused = true)]
async fn llgr_only_peer_reports_retained_routes_until_llst_sweep() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);

    manager.handle_update(gr_with_llgr(source, 120, vec![], vec![V4_UNICAST], 30));
    assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));

    tokio::time::advance(Duration::from_secs(31)).await;
    manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
}

/// Partial GR holds GR-stale v4 and LLGR-stale v6 together; the gauge counts
/// both, keeps counting v6 after v4's End-of-RIB, and clears when a
/// reconnect's End-of-RIB or capability check resolves the last family.
#[tokio::test(start_paused = true)]
async fn partial_gr_stale_gauge_counts_both_phases_through_reconnect() {
    for drop_v6_at_peer_up in [false, true] {
        let (_tx, mut manager) = direct_manager(None);
        let source = retention_source();
        let _out_rx = establish_peer(&mut manager, source);
        announce_dual_stack(&mut manager, source);
        manager.handle_update(gr_with_llgr(
            source,
            10,
            vec![V4_UNICAST],
            vec![V4_UNICAST, V6_UNICAST],
            60,
        ));
        assert_eq!(gr_gauges(&manager, source), (1.0, 2.0));

        let llgr_families: &[(Afi, Safi)] = if drop_v6_at_peer_up {
            &[V4_UNICAST]
        } else {
            &[V4_UNICAST, V6_UNICAST]
        };
        let _new_rx =
            reconnect_with_capabilities(&mut manager, source, &[V4_UNICAST], llgr_families);
        manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        if drop_v6_at_peer_up {
            assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
            continue;
        }
        assert_eq!(
            gr_gauges(&manager, source),
            (1.0, 1.0),
            "v6 is still LLGR-stale after v4's End-of-RIB"
        );
        manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: 0,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
    }
}

fn received(source: PeerId, announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

#[tokio::test(start_paused = true)]
async fn gr_entry_counts_a_synchronous_withdrawal_once_per_departure() {
    for paths in [8, 32] {
        let (_tx, mut manager) = direct_manager(None);
        let source = retention_source();
        let _out_rx = establish_peer(&mut manager, source);
        announce_dual_stack(&mut manager, source);
        let original = adj_route(&manager, source, retention_v6_prefix()).unwrap();
        let rows = (0..paths)
            .map(|path_id| {
                let mut route = original.clone();
                route.path_id = path_id;
                route
            })
            .collect();
        manager.handle_update(received(source, rows, vec![]));
        drain_route_chunks(&mut manager);
        assert_eq!(
            manager.ribs[&source].len(),
            usize::try_from(paths).unwrap() + 1
        );
        manager.handle_update(gr_with_llgr(source, 10, vec![V4_UNICAST], vec![], 0));
        assert_eq!(manager.ribs[&source].len(), 1);
        assert!(
            adj_route(&manager, source, retention_v4_prefix())
                .unwrap()
                .is_stale
        );
        assert_paced_fallbacks(
            &manager.metrics,
            &[("source_departure", "ineligible_shape", 1.0)],
        );
        manager.sweep_gr_stale(source);
        assert!(adj_route(&manager, source, retention_v4_prefix()).is_none());
        assert_paced_fallbacks(
            &manager.metrics,
            &[("source_departure", "ineligible_shape", 2.0)],
        );
    }
}

/// GR expiry promotes the LLGR families and purges the rest; the gauge must
/// drop the purged routes at that promotion, not keep its GR-entry value.
#[tokio::test(start_paused = true)]
async fn gr_stale_gauge_drops_routes_purged_at_llgr_promotion() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    manager.handle_update(gr_with_llgr(
        source,
        10,
        vec![V4_UNICAST, V6_UNICAST],
        vec![V4_UNICAST],
        60,
    ));
    assert_eq!(gr_gauges(&manager, source), (1.0, 2.0));

    assert_paced_fallbacks(&manager.metrics, &[]);
    manager.sweep_gr_stale(source);
    assert_paced_fallbacks(
        &manager.metrics,
        &[("source_departure", "ineligible_shape", 1.0)],
    );
    assert_llgr_stale(
        adj_route(&manager, source, retention_v4_prefix()),
        "v4 promoted",
    );
    assert!(adj_route(&manager, source, retention_v6_prefix()).is_none());
    assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));
}

/// While a reconnected peer re-advertises before End-of-RIB,
/// `bgp_gr_stale_routes` and the retention row follow the maintained
/// counters: a re-advertised stale route stops counting, and so does a
/// withdrawn one. A gauge set only at retention transitions keeps reading 2
/// until End-of-RIB.
#[tokio::test(start_paused = true)]
async fn gr_stale_gauge_falls_as_routes_are_readvertised_before_eor() {
    let stale_rows = |manager: &RibManager, peer| -> Vec<u64> {
        manager
            .gr_retention_snapshot(peer)
            .iter()
            .map(|row| row.stale_routes)
            .collect()
    };
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    manager.handle_update(gr_with_llgr(
        source,
        120,
        vec![V4_UNICAST, V6_UNICAST],
        vec![],
        0,
    ));
    assert_eq!(gr_gauges(&manager, source), (1.0, 2.0));
    let _new_rx = reconnect_with_capabilities(&mut manager, source, &[V4_UNICAST, V6_UNICAST], &[]);
    assert_eq!(gr_gauges(&manager, source), (1.0, 2.0));
    assert_eq!(stale_rows(&manager, source), vec![1, 1]);

    manager.handle_update(received(
        source,
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
            Ipv4Addr::new(10, 0, 0, 1),
        )],
        vec![],
    ));
    drain_route_chunks(&mut manager);
    assert!(
        !adj_route(&manager, source, retention_v4_prefix())
            .unwrap()
            .is_stale
    );
    assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));
    assert_eq!(stale_rows(&manager, source), vec![0, 1]);

    manager.handle_update(received(source, vec![], vec![(retention_v6_prefix(), 0)]));
    drain_route_chunks(&mut manager);
    assert_eq!(gr_gauges(&manager, source), (1.0, 0.0));
    assert_eq!(stale_rows(&manager, source), vec![0, 0]);

    for safi_family in [V4_UNICAST, V6_UNICAST] {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: 0,
            afi: safi_family.0,
            safi: safi_family.1,
        });
    }
    assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
}

/// A second restart can leave GR and LLGR paths under the same prefix.
/// End-of-RIB must remove both kinds by path ID while retaining the refreshed
/// path, resolving only its family, and distributing the lost prefixes.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one lifecycle fixture pins mixed stale path identities and downstream cleanup"
)]
async fn gr_eor_after_llgr_reconnect_resolves_mixed_paths() {
    let (_tx, mut manager) = direct_manager(None);
    let source_addr = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_addr);
    let other_addr = Ipv4Addr::new(10, 0, 0, 2);
    let other = peer_v4(other_addr);
    let receiver = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let dual = [V4_UNICAST, V6_UNICAST];
    let mut out_rx = reconnect_with_capabilities(&mut manager, receiver, &dual, &dual);
    let source_rx = establish_peer(&mut manager, source);
    let shared = retention_v4_prefix();
    let lost = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let fallback = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    let announce = |manager: &mut RibManager, peer, announced| {
        register_test_peer(manager, peer, 0);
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
        drain_route_chunks(manager);
    };
    let route = |prefix, path_id| {
        let mut route = eor_oracle_route(prefix, source_addr, vec![65_010], Some(path_id));
        route.path_id = path_id;
        // This community came from upstream and must survive EoR.
        if path_id == 23 {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_LLGR_STALE,
                ]));
            });
        }
        route
    };
    announce(
        &mut manager,
        source,
        vec![
            route(shared, 0),
            route(shared, 7),
            route(shared, 23),
            route(lost, 101),
            route(fallback, 103),
            route(retention_v6_prefix(), 107),
        ],
    );
    announce(
        &mut manager,
        other,
        vec![eor_oracle_route(
            fallback,
            other_addr,
            vec![65_020, 65_021],
            None,
        )],
    );
    manager.handle_update(gr_with_llgr(source, 10, dual.to_vec(), dual.to_vec(), 60));
    manager.sweep_gr_stale(source);
    assert!(manager.llgr_peers.contains_key(&source));
    let first_rx = reconnect_with_capabilities(&mut manager, source, &dual, &dual);
    announce(
        &mut manager,
        source,
        vec![route(shared, 0), route(shared, 23)],
    );

    // Restart again before EoR: path 0 becomes GR-stale, path 7 is still
    // LLGR-stale. Only path 23 is refreshed on the next session.
    manager.handle_update(gr_with_llgr(source, 10, dual.to_vec(), dual.to_vec(), 60));
    let _second_rx = reconnect_with_capabilities(&mut manager, source, &dual, &dual);
    announce(&mut manager, source, vec![route(shared, 23)]);
    assert!(manager.ribs[&source].get(&shared, 0).unwrap().is_stale);
    assert!(
        manager.ribs[&source]
            .get(&shared, 7)
            .unwrap()
            .status
            .is_llgr_stale()
    );
    assert_eq!(
        manager.ribs[&source]
            .iter()
            .filter(|route| route.is_stale || route.status.is_llgr_stale())
            .count(),
        5,
    );
    let old_lost_attrs = Arc::downgrade(&manager.ribs[&source].get(&lost, 101).unwrap().attributes);
    while out_rx.try_recv().is_ok() {}
    // Close inactive session receivers so their queued route clones do not
    // artificially keep attributes alive after the EoR garbage collection.
    drop((source_rx, first_rx));
    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert!(manager.ribs[&source].get(&shared, 0).is_none());
    assert!(manager.ribs[&source].get(&shared, 7).is_none());
    let retained = manager.ribs[&source].get(&shared, 23).unwrap();
    assert!(!retained.is_stale && !retained.status.is_llgr_stale());
    assert!(
        retained
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
    );
    assert_eq!(manager.loc_rib.get(&shared).unwrap().path_id, 23);
    assert!(manager.loc_rib.get(&lost).is_none());
    assert_eq!(manager.loc_rib.get(&fallback).unwrap().peer, other);
    assert_llgr_stale(
        adj_route(&manager, source, retention_v6_prefix()),
        "other family",
    );
    assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));
    assert!(
        !manager
            .llgr_stale_deadlines
            .contains_key(&(source, Afi::Ipv4, Safi::Unicast))
    );
    assert!(
        manager
            .llgr_stale_deadlines
            .contains_key(&(source, Afi::Ipv6, Safi::Unicast))
    );
    let updates: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok()).collect();
    assert!(
        updates.iter().any(|update| update
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>()
            .contains(&(lost, 0))),
        "the downstream peer must withdraw the unrefreshed prefix"
    );
    drop(updates);
    assert!(
        old_lost_attrs.upgrade().is_none(),
        "EoR GC must follow removal from Adj-RIB-In, Loc-RIB and Adj-RIB-Out"
    );

    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: 0,
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
    assert!(!manager.gr_peers.contains_key(&source));
    assert!(!manager.llgr_peers.contains_key(&source));
    assert_eq!(manager.llgr_stale_deadlines.for_peer(source), []);
    assert!(manager.loc_rib.get(&retention_v6_prefix()).is_none());
}

/// A typed-family receipt republishes `bgp_gr_stale_routes` as it clears a
/// stale mark, whether the message arrives bare or as a session sends it,
/// charged to its ingest budget.
#[tokio::test(start_paused = true)]
async fn typed_family_readvertisement_moves_the_stale_gauge_bare_or_metered() {
    const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
    for depth in 0..=2 {
        let (_tx, mut manager) = direct_manager(None);
        let source = retention_source();
        let _out_rx = establish_peer(&mut manager, source);
        let readvertised = || RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100)],
            withdrawn: vec![],
        };
        manager.handle_update(readvertised());
        manager.handle_update(gr_with_llgr(source, 120, vec![VPN], vec![VPN], 30));
        assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));
        let _new_rx = reconnect_with_capabilities(&mut manager, source, &[VPN], &[VPN]);
        assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));

        let budget = crate::ingest_budget::IngestBudget::new();
        let update = (0..depth).fold(readvertised(), |routes, _| RibUpdate::SessionRoutes {
            permit: budget.charge(1),
            routes: Box::new(routes),
        });
        assert_eq!(budget.unfinished(), depth);
        manager.handle_update(update);
        assert_eq!(
            gr_gauges(&manager, source),
            (1.0, 0.0),
            "envelope depth {depth}: the re-advertised route is no longer stale"
        );
    }
}

/// Partial GR: the LLGR-only family's Long-Lived Stale Time can expire while
/// the GR family is still in its GR phase; the gauge keeps counting the
/// GR-stale routes.
#[tokio::test(start_paused = true)]
async fn partial_gr_llst_sweep_keeps_counting_gr_phase_routes() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    manager.handle_update(gr_with_llgr(
        source,
        120,
        vec![V4_UNICAST],
        vec![V4_UNICAST, V6_UNICAST],
        5,
    ));

    tokio::time::advance(Duration::from_secs(6)).await;
    manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert!(adj_route(&manager, source, retention_v6_prefix()).is_none());
    assert!(adj_route(&manager, source, retention_v4_prefix()).is_some_and(|r| r.is_stale));
    assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));
}

/// A full teardown (`PeerDown`, as a reload that rebuilds the session sends)
/// during LLGR-only retention ends it the same way as for a GR+LLGR peer
/// already promoted to LLGR: routes, retention state, deadlines and gauges
/// all go.
#[tokio::test(start_paused = true)]
async fn peer_down_during_llgr_only_retention_clears_all_state() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    manager.handle_update(gr_with_llgr(source, 120, vec![], vec![V4_UNICAST], 30));

    manager.handle_update(RibUpdate::PeerDown {
        peer: source,
        session_id: 0,
    });
    assert!(adj_route(&manager, source, retention_v4_prefix()).is_none());
    assert!(!manager.llgr_peers.contains_key(&source));
    assert!(!manager.llgr_peer_config.contains_key(&source));
    assert_eq!(manager.llgr_stale_deadlines.for_peer(source), []);
    assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
}

/// A family outside the GR capability whose Long-Lived Stale Time is zero has
/// neither period (RFC 9494 §4.2): it is withdrawn at session down, not
/// promoted to LLGR-stale and swept a moment later.
#[tokio::test(start_paused = true)]
async fn llgr_only_family_with_zero_stale_time_is_withdrawn_at_session_down() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    let llgr_family = |(afi, safi): (Afi, Safi), stale_time| rustbgpd_wire::LlgrFamily {
        afi,
        safi,
        forwarding_preserved: true,
        stale_time,
    };
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![V4_UNICAST],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![llgr_family(V4_UNICAST, 60), llgr_family(V6_UNICAST, 0)],
        llgr_stale_time: 3600,
    });

    assert!(adj_route(&manager, source, retention_v4_prefix()).is_some_and(|r| r.is_stale));
    assert!(
        adj_route(&manager, source, retention_v6_prefix()).is_none(),
        "zero Restart Time and zero LLST: base BGP withdrawal"
    );
    assert!(!manager.llgr_peers.contains_key(&source));
}

/// Late End-of-RIB after a reconnect: the GR timer promotes by the NEW OPEN's
/// LLGR capability, not the dying session's. Covers LLGR dropped, LLGR added,
/// and a changed Long-Lived Stale Time.
#[tokio::test(start_paused = true)]
async fn reconnect_rederives_llgr_promotion_from_the_new_open() {
    // (old session has LLGR, new OPEN's LLGR families, new LLST, expect promotion)
    for (old_llgr, new_llgr, new_stale_time, promoted) in [
        (true, false, 60, false),
        (false, true, 60, true),
        (true, true, 0, false),
        (true, true, 45, true),
    ] {
        let (_tx, mut manager) = direct_manager(None);
        let source = retention_source();
        let _out_rx = establish_peer(&mut manager, source);
        announce_dual_stack(&mut manager, source);
        let old_llgr_families = if old_llgr { vec![V4_UNICAST] } else { vec![] };
        let mut down = gr_with_llgr(source, 10, vec![V4_UNICAST], old_llgr_families, 600);
        if !old_llgr
            && let RibUpdate::PeerGracefulRestart {
                peer_llgr_capable, ..
            } = &mut down
        {
            *peer_llgr_capable = false;
        }
        manager.handle_update(down);

        let new_llgr_families: &[(Afi, Safi)] = if new_llgr { &[V4_UNICAST] } else { &[] };
        let _new_rx = reconnect_with_llgr_stale_time(
            &mut manager,
            source,
            &[V4_UNICAST],
            new_llgr_families,
            new_stale_time,
        );
        // End-of-RIB never arrives: the GR timer fires.
        manager.sweep_gr_stale(source);

        let case = format!("old_llgr={old_llgr} new_llgr={new_llgr} llst={new_stale_time}");
        let v4 = adj_route(&manager, source, retention_v4_prefix());
        if promoted {
            assert_llgr_stale(v4, &case);
            let deadline = manager
                .llgr_stale_deadlines
                .get(&(source, Afi::Ipv4, Safi::Unicast))
                .copied()
                .unwrap_or_else(|| panic!("{case}: LLST deadline"));
            assert_eq!(
                deadline - tokio::time::Instant::now(),
                Duration::from_secs(u64::from(new_stale_time)),
                "{case}: the new OPEN's LLST bounds retention"
            );
        } else {
            assert!(v4.is_none(), "{case}: GR expiry must purge, not promote");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn zero_llst_ends_retention_when_the_last_gr_family_expires() {
    for families in [vec![V4_UNICAST], vec![V4_UNICAST, V6_UNICAST]] {
        let (_tx, mut manager) = direct_manager(None);
        let source = retention_source();
        let _rx = reconnect_with_llgr_stale_time(&mut manager, source, &families, &families, 0);
        announce_dual_stack(&mut manager, source);
        let expected = if families.contains(&V6_UNICAST) {
            2.0
        } else {
            1.0
        };
        let mut down = gr_with_llgr(source, 120, families.clone(), families, 3600);
        // LLGR is enabled locally, but the peer offers no additional time.
        if let RibUpdate::PeerGracefulRestart {
            peer_llgr_families, ..
        } = &mut down
        {
            for family in peer_llgr_families {
                family.stale_time = 0;
            }
        }
        manager.handle_update(down);
        assert_eq!(gr_gauges(&manager, source), (1.0, expected));
        tokio::time::advance(Duration::from_secs(120)).await;
        manager.advance_stale_expiry(crate::manager::graceful_restart::StaleExpiry::Gr(
            tokio::time::Instant::now(),
        ));
        assert!(adj_route(&manager, source, retention_v4_prefix()).is_none());
        assert!(adj_route(&manager, source, retention_v6_prefix()).is_none());
        assert!(!manager.llgr_peers.contains_key(&source));
        assert_eq!(manager.peer_retention(source).next_deadline, None);
        assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
        assert!(!manager.in_graceful_restart(source));
    }
}

#[tokio::test(start_paused = true)]
async fn all_zero_rejoin_gr_expiry_keeps_only_the_original_llgr_deadline() {
    use crate::manager::graceful_restart::StaleExpiry;

    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    // IPv4 starts in GR, IPv6 goes straight to LLGR.
    let both = [V4_UNICAST, V6_UNICAST];
    manager.handle_update(gr_with_llgr(
        source,
        10,
        vec![V4_UNICAST],
        both.to_vec(),
        600,
    ));
    let original = manager.next_llgr_deadline().unwrap();
    let _new_rx = reconnect_with_llgr_stale_time(&mut manager, source, &[V4_UNICAST], &both, 0);
    assert!(
        adj_route(&manager, source, retention_v4_prefix())
            .unwrap()
            .is_stale
    );
    assert_llgr_stale(
        adj_route(&manager, source, retention_v6_prefix()),
        "on rejoin",
    );

    // No End-of-RIB: the new OPEN offers neither family a new LLGR period.
    let gr = manager.next_gr_deadline().unwrap();
    assert!(gr < original);
    tokio::time::advance(gr - tokio::time::Instant::now()).await;
    manager.advance_stale_expiry(StaleExpiry::Gr(gr));
    assert!(adj_route(&manager, source, retention_v4_prefix()).is_none());
    assert_llgr_stale(
        adj_route(&manager, source, retention_v6_prefix()),
        "after GR",
    );
    assert_eq!(manager.next_llgr_deadline(), Some(original));
    assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));

    tokio::time::advance(original - gr).await;
    manager.advance_stale_expiry(StaleExpiry::Llgr(original));
    assert!(adj_route(&manager, source, retention_v6_prefix()).is_none());
    assert_eq!(manager.next_llgr_deadline(), None);
    assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
}

#[tokio::test(start_paused = true)]
async fn zero_llst_on_reconnect_preserves_the_running_deadline() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    let v4 = vec![V4_UNICAST];
    manager.handle_update(gr_with_llgr(source, 10, v4.clone(), v4.clone(), 600));
    manager.sweep_gr_stale(source);
    let deadline = manager.next_llgr_deadline().unwrap();

    let _rx = reconnect_with_llgr_stale_time(&mut manager, source, &v4, &v4, 0);
    manager.sweep_gr_stale(source);
    assert_eq!(manager.next_llgr_deadline(), Some(deadline));
    assert_llgr_stale(adj_route(&manager, source, retention_v4_prefix()), "v4");
    assert_eq!(gr_gauges(&manager, source), (1.0, 1.0));

    manager.sweep_expired_llgr_stale(deadline);
    assert!(adj_route(&manager, source, retention_v4_prefix()).is_none());
    assert_eq!(gr_gauges(&manager, source), (0.0, 0.0));
}

/// A family in both capabilities whose Long-Lived Stale Time is zero ends
/// with the GR phase: purged at GR expiry, not promoted.
#[tokio::test(start_paused = true)]
async fn gr_family_with_zero_llst_is_purged_at_gr_expiry() {
    let (_tx, mut manager) = direct_manager(None);
    let source = retention_source();
    let _out_rx = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    let llgr_family = |(afi, safi): (Afi, Safi), stale_time| rustbgpd_wire::LlgrFamily {
        afi,
        safi,
        forwarding_preserved: true,
        stale_time,
    };
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 10,
        stale_routes_time: 360,
        gr_families: vec![V4_UNICAST, V6_UNICAST],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![llgr_family(V4_UNICAST, 60), llgr_family(V6_UNICAST, 0)],
        llgr_stale_time: 3600,
    });

    manager.sweep_gr_stale(source);
    assert_llgr_stale(adj_route(&manager, source, retention_v4_prefix()), "v4");
    assert!(
        adj_route(&manager, source, retention_v6_prefix()).is_none(),
        "zero LLST: purged at the end of the GR phase"
    );
    assert!(
        !manager
            .llgr_stale_deadlines
            .contains_key(&(source, Afi::Ipv6, Safi::Unicast))
    );
}

fn eor_oracle_route(prefix: Prefix, source: Ipv4Addr, asns: Vec<u32>, med: Option<u32>) -> Route {
    let mut route =
        make_route_with_as_path(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0), source, asns);
    route.prefix = prefix;
    if let Prefix::V6(_) = prefix {
        route.next_hop = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1));
    }
    if let Some(med) = med {
        route.attributes = AttrSet::new(
            route
                .attributes
                .iter()
                .cloned()
                .chain([PathAttribute::Med(med)])
                .collect(),
        );
    }
    route
}

/// After each End-of-RIB, a full recompute and distribution over every
/// unicast prefix must find nothing left to change: the family-scoped pass
/// did all the work the whole-peer pass used to do. Covers a GR peer with
/// IPv4, IPv6 and a route-less `VPNv4` family (a swept and a MED-changed
/// route in each unicast family) and an LLGR peer, against plain,
/// per-client-best (grouped and ungrouped) and Add-Path receivers.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one oracle scenario keeps both GR arms and every receiver kind together"
)]
async fn end_of_rib_family_scope_leaves_nothing_for_a_full_pass() {
    let (_tx, mut manager) = direct_manager(None);
    let dual = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let mut receivers = Vec::new();
    // (per-client-best, Add-Path send, also negotiates VPNv4). The two
    // unicast-only per-client-best peers form a per-client-best group; the
    // VPNv4 one stays on the ungrouped per-client-best path.
    for (index, (per_client_best, add_path, vpn)) in [
        (false, false, false),
        (false, false, false),
        (true, false, false),
        (true, false, false),
        (true, false, true),
        (false, true, false),
    ]
    .into_iter()
    .enumerate()
    {
        let (out_tx, out_rx) = mpsc::channel(256);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best,
            interpret_rfc1997: true,
            session_id: 0,
            peer: peer_v4(Ipv4Addr::new(10, 9, 0, u8::try_from(index).unwrap() + 1)),
            peer_asn: 65_200 + u32::try_from(index).unwrap(),
            peer_router_id: Ipv4Addr::new(10, 9, 0, u8::try_from(index).unwrap() + 1),
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: if vpn {
                [dual.as_slice(), &[(Afi::Ipv4, Safi::MplsVpn)]].concat()
            } else {
                dual.clone()
            },
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: if add_path {
                add_path_limits(dual.clone(), 2)
            } else {
                vec![]
            },
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        receivers.push(out_rx);
    }
    let drain = |receivers: &mut Vec<mpsc::Receiver<OutboundRouteUpdate>>| {
        receivers
            .iter_mut()
            .map(|receiver| std::iter::from_fn(|| receiver.try_recv().ok()).count())
            .sum::<usize>()
    };

    let gr = Ipv4Addr::new(10, 0, 0, 1);
    let llgr = Ipv4Addr::new(10, 0, 0, 2);
    let other = Ipv4Addr::new(10, 0, 0, 3);
    let v4 = |i: u8| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, i * 8), 29));
    let v6 = |i: u16| {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0),
            48,
        ))
    };
    let announce = |manager: &mut RibManager, source: Ipv4Addr, routes: Vec<Route>| {
        register_test_peer(manager, peer_v4(source), 0);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: routes,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while manager.process_next_route_chunk() {}
    };
    let gr_table =
        |med: bool| -> Vec<Route> {
            (0..6)
                .map(|i| eor_oracle_route(v4(i), gr, vec![65_001], (med && i == 4).then_some(7)))
                .chain((0..4).map(|i| {
                    eor_oracle_route(v6(i), gr, vec![65_001], (med && i == 1).then_some(9))
                }))
                .collect()
        };
    announce(&mut manager, gr, gr_table(false));
    announce(
        &mut manager,
        other,
        vec![
            eor_oracle_route(v4(0), other, vec![65_003, 65_004], None),
            eor_oracle_route(v4(5), other, vec![65_003, 65_004], None),
            eor_oracle_route(v6(0), other, vec![65_003], None),
            eor_oracle_route(v6(3), other, vec![65_003, 65_004], None),
        ],
    );
    announce(
        &mut manager,
        llgr,
        (6..9)
            .map(|i| eor_oracle_route(v4(i), llgr, vec![65_002], None))
            .collect(),
    );
    drain(&mut receivers);

    let assert_nothing_left = |manager: &mut RibManager,
                               receivers: &mut Vec<mpsc::Receiver<OutboundRouteUpdate>>,
                               step: &str| {
        let all: HashSet<Prefix> = manager
            .loc_rib
            .iter()
            .map(|route| route.prefix)
            .chain(
                manager
                    .ribs
                    .values()
                    .flat_map(|rib| rib.iter().map(|r| r.prefix)),
            )
            .collect();
        let changed = manager.recompute_best(&all);
        assert!(
            changed.is_empty(),
            "{step}: full recompute changed {changed:?}"
        );
        manager.distribute_changes(&changed, &all);
        assert_eq!(
            drain(receivers),
            0,
            "{step}: full distribution emitted updates"
        );
    };

    // GR arm: IPv4 + IPv6 + a route-less VPNv4 family. Re-advertise all but
    // one prefix per family, and one route per unicast family with a new MED.
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(gr),
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
        ],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    manager.handle_update(registering_peer_up(peer_v4(gr), 0));
    announce(
        &mut manager,
        gr,
        gr_table(true)
            .into_iter()
            .filter(|route| route.prefix != v4(5) && route.prefix != v6(3))
            .collect(),
    );
    drain(&mut receivers);
    for (afi, safi) in [
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv6, Safi::Unicast),
    ] {
        manager.handle_update(RibUpdate::EndOfRib {
            session_id: 0,
            peer: peer_v4(gr),
            afi,
            safi,
        });
        drain(&mut receivers);
        assert_nothing_left(
            &mut manager,
            &mut receivers,
            &format!("GR {afi:?}/{safi:?}"),
        );
    }
    assert!(!manager.gr_peers.contains_key(&peer_v4(gr)), "GR completed");
    assert_eq!(manager.loc_rib.get(&v4(5)).unwrap().peer, peer_v4(other));
    assert_eq!(manager.loc_rib.get(&v6(3)).unwrap().peer, peer_v4(other));

    // LLGR arm: promote to LLGR-stale (LLGR_STALE community added), then
    // re-advertise one route and resolve the family with End-of-RIB.
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(llgr),
        restart_time: 2,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    });
    manager.handle_update(registering_peer_up(peer_v4(llgr), 0));
    manager.sweep_gr_stale(peer_v4(llgr));
    assert!(manager.llgr_peers.contains_key(&peer_v4(llgr)));
    announce(
        &mut manager,
        llgr,
        vec![eor_oracle_route(v4(6), llgr, vec![65_002], None)],
    );
    drain(&mut receivers);
    manager.handle_update(RibUpdate::EndOfRib {
        session_id: 0,
        peer: peer_v4(llgr),
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    drain(&mut receivers);
    assert_nothing_left(&mut manager, &mut receivers, "LLGR Ipv4/Unicast");
    assert!(
        !manager.llgr_peers.contains_key(&peer_v4(llgr)),
        "LLGR completed"
    );
    assert!(
        manager.loc_rib.get(&v4(7)).is_none(),
        "unrefreshed LLGR route swept"
    );
}

async fn gr_retention_rows(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> Vec<crate::update::GrRetentionFamilyState> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![peer],
        comparison: None,
        reply,
        include_retained: crate::RetainedRows::None,
    })
    .await
    .unwrap();
    let mut response = response.await.unwrap();
    assert_eq!(response.snapshots.len(), 1);
    response.snapshots.remove(0).gr_retention
}

fn assert_retention(
    rows: &[crate::update::GrRetentionFamilyState],
    phase: crate::update::GrRetentionPhase,
    remaining_secs: u64,
) {
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0].afi, rows[0].safi), (Afi::Ipv4, Safi::Unicast));
    assert_eq!(rows[0].phase, phase, "{rows:?}");
    assert_eq!(rows[0].remaining_secs, Some(remaining_secs), "{rows:?}");
    assert_eq!(rows[0].stale_routes, 2);
}

/// The neighbor snapshot's retention row follows the RIB's own deadlines
/// through GR entry, reconnect without End-of-RIB, and LLGR promotion, and
/// is absent before and after retention. Reading no deadline leaves
/// `remaining_secs` empty and fails every phase assertion.
#[tokio::test]
async fn neighbor_snapshot_reports_gr_retention_phase_and_remaining_time() {
    use crate::update::GrRetentionPhase::{GrAwaitingEor, GrRestart, Llgr};

    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let family = vec![(Afi::Ipv4, Safi::Unicast)];
    let _out_rx = channel_peer_up(&tx, source, ipv4_sendable()).await;
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24),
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
    assert_eq!(gr_retention_rows(&tx, source).await, Vec::new());

    // Session down: the 120 s restart timer runs.
    tx.send(gr_with_llgr(source, 120, family.clone(), family, 3_600))
        .await
        .unwrap();
    assert_retention(&gr_retention_rows(&tx, source).await, GrRestart, 120);
    // A list read (neighbor list, doctor) carries the same row, counts
    // included: they come from maintained counters, not a scan.
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![source, peer_v4(Ipv4Addr::new(10, 0, 0, 2))],
        comparison: None,
        reply,
        include_retained: crate::RetainedRows::None,
    })
    .await
    .unwrap();
    let listed = response.await.unwrap().snapshots;
    assert_eq!(listed[0].gr_retention.len(), 1);
    assert_eq!(listed[0].gr_retention[0].phase, GrRestart);
    assert_eq!(listed[0].gr_retention[0].remaining_secs, Some(120));
    assert_eq!(listed[0].gr_retention[0].stale_routes, 2);
    assert_eq!(listed[1].gr_retention, Vec::new());
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_retention(&gr_retention_rows(&tx, source).await, GrRestart, 90);

    // Reconnect without End-of-RIB: the 360 s stale-routes time runs.
    let _out_rx = channel_peer_up(&tx, source, ipv4_sendable()).await;
    assert_retention(&gr_retention_rows(&tx, source).await, GrAwaitingEor, 360);
    tokio::time::advance(Duration::from_secs(100)).await;
    tokio::task::yield_now().await;
    assert_retention(&gr_retention_rows(&tx, source).await, GrAwaitingEor, 260);

    // GR timer expiry promotes to LLGR with its 3600 s stale time. Tokio
    // rounds timer deadlines up to the next millisecond, so step past them.
    tokio::time::advance(Duration::from_secs(261)).await;
    tokio::task::yield_now().await;
    assert_retention(&gr_retention_rows(&tx, source).await, Llgr, 3_600);
    tokio::time::advance(Duration::from_secs(600)).await;
    tokio::task::yield_now().await;
    assert_retention(&gr_retention_rows(&tx, source).await, Llgr, 3_000);

    // LLGR sweep: nothing retained, so no row.
    tokio::time::advance(Duration::from_secs(3_001)).await;
    tokio::task::yield_now().await;
    assert_eq!(gr_retention_rows(&tx, source).await, Vec::new());

    drop(tx);
    handle.await.unwrap();
}

async fn retained_query(
    tx: &mpsc::Sender<RibUpdate>,
    peers: Vec<PeerId>,
    include_retained: crate::RetainedRows,
) -> crate::update::NeighborRibSnapshotResponse {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryNeighborRibSnapshots {
        peers,
        comparison: None,
        reply,
        include_retained,
    })
    .await
    .unwrap();
    response.await.unwrap()
}

/// A down dynamic neighbor has left the neighbor inventory, so a list read
/// names only the inventory's peers. `include_retained` adds a row for every
/// other peer whose routes the RIB still retains, with its recorded ASN,
/// never one the request named, and none once the sweep ends retention.
/// Dropping the retained roster loses the row.
#[tokio::test]
async fn include_retained_reports_unlisted_peer_until_sweep() {
    use crate::update::GrRetentionPhase::GrRestart;

    let RunningManager { tx, handle } = spawn_manager(TimeMode::Paused);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let listed = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _source_rx = channel_peer_up(&tx, source, ipv4_sendable()).await;
    let _listed_rx = channel_peer_up(&tx, listed, ipv4_sendable()).await;
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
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
    assert_eq!(
        retained_query(&tx, vec![listed], crate::RetainedRows::All)
            .await
            .retained,
        Vec::new()
    );

    tx.send(gr_with_llgr(source, 120, ipv4_sendable(), vec![], 0))
        .await
        .unwrap();
    let response = retained_query(&tx, vec![listed], crate::RetainedRows::All).await;
    assert_eq!(response.snapshots.len(), 1);
    assert_eq!(response.snapshots[0].peer, listed);
    assert_eq!(response.retained.len(), 1, "{:?}", response.retained);
    let row = &response.retained[0];
    assert_eq!(row.peer, source);
    assert_eq!(row.remote_asn, Some(65000));
    assert_eq!(row.gr_retention.len(), 1);
    assert_eq!(row.gr_retention[0].phase, GrRestart);
    assert_eq!(row.gr_retention[0].remaining_secs, Some(120));
    assert_eq!(row.gr_retention[0].stale_routes, 1);
    // The address went to another speaker: only its own row is left.
    let endpoint = crate::PeerEndpoint::new(source.addr(), None, None);
    let replaced = PeerId::allocate(endpoint.clone());
    let speaker = PeerId::allocate(endpoint);
    for peer in [replaced, speaker] {
        tx.send(gr_with_llgr(peer, 120, ipv4_sendable(), vec![], 0))
            .await
            .unwrap();
    }
    replaced.supersede();
    let rows = retained_query(&tx, vec![source, listed], crate::RetainedRows::All)
        .await
        .retained;
    assert_eq!(
        rows.iter().map(|row| row.peer).collect::<Vec<_>>(),
        [speaker]
    );
    for peer in [replaced, speaker] {
        tx.send(RibUpdate::PeerDeleted {
            peer,
            label: None,
            keep_series: false,
        })
        .await
        .unwrap();
    }
    // A requested peer is never repeated as a retained row.
    let response = retained_query(&tx, vec![source, listed], crate::RetainedRows::All).await;
    assert_eq!(response.snapshots[0].gr_retention.len(), 1);
    assert_eq!(response.retained, Vec::new());
    // Without the flag the roster is not read.
    assert_eq!(
        retained_query(&tx, vec![listed], crate::RetainedRows::None)
            .await
            .retained,
        Vec::new()
    );

    // GR expiry without LLGR sweeps the routes, ending retention.
    tokio::time::advance(Duration::from_secs(121)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        retained_query(&tx, vec![listed], crate::RetainedRows::All)
            .await
            .retained,
        Vec::new()
    );

    drop(tx);
    handle.await.unwrap();
}

/// A read for one kept neighbor builds that neighbor's row only, so reading
/// each of them once costs as many rows as there are neighbors.
#[test]
fn reading_each_kept_neighbor_builds_one_row_each() {
    for kept in [8u8, 32] {
        let (_tx, mut manager) = direct_manager(None);
        let peers = (1..=kept).map(|i| peer_v4(Ipv4Addr::new(10, 0, 0, i)));
        for peer in peers.clone() {
            manager
                .gr_peers
                .insert(peer, ipv4_sendable().into_iter().collect());
        }
        let (rows, work) = crate::manager::grouped_move_work::measured(|| {
            peers
                .clone()
                .flat_map(|peer| {
                    let (reply, mut response) = oneshot::channel();
                    manager.handle_update(RibUpdate::QueryNeighborRibSnapshots {
                        peers: Vec::new(),
                        comparison: None,
                        reply,
                        include_retained: crate::RetainedRows::At(peer.addr()),
                    });
                    response.try_recv().unwrap().retained
                })
                .map(|row| row.peer)
                .collect::<Vec<_>>()
        });
        assert_eq!(work.total("neighbor rows built"), usize::from(kept));
        assert_eq!(rows, peers.collect::<Vec<_>>());
    }
}

/// A peer whose session is down has no outbound registration, so the frozen
/// replacement view must capture it from the retention maps. Dropping the
/// retention chain from the capture serves the unknown-peer fallback row,
/// which carries no retention.
#[tokio::test(start_paused = true)]
async fn replacement_summary_view_keeps_down_peer_retention_row() {
    let (_tx, manager) = direct_manager(None);
    let (summary_tx, summary_rx) = mpsc::channel(4);
    let mut manager = manager.with_summary_queries(summary_rx);
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(source);
    manager.handle_update(registering_peer_up(peer, 0));
    let _out_rx = establish_peer(&mut manager, peer);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24),
            source,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    manager.handle_update(gr_with_llgr(peer, 120, ipv4_sendable(), vec![], 0));
    let expected = manager.neighbor_rib_snapshot(peer);
    assert_eq!(expected.gr_retention.len(), 1);
    assert_eq!(
        expected.gr_retention[0].phase,
        crate::update::GrRetentionPhase::GrRestart
    );

    manager.with_replacement_summary_reads("apply", |manager| {
        let (reply, mut response) = oneshot::channel();
        summary_tx
            .try_send(crate::update::RibSummaryQuery::NeighborRibSnapshots {
                peers: vec![peer],
                comparison: None,
                reply,
                include_retained: crate::RetainedRows::None,
            })
            .unwrap();
        manager.replacement_checkpoint(true);
        assert_eq!(
            response.try_recv().unwrap().snapshots,
            vec![expected.clone()]
        );
        // The frozen view also serves the retained roster for a list read
        // that does not name the down peer.
        let (reply, mut response) = oneshot::channel();
        summary_tx
            .try_send(crate::update::RibSummaryQuery::NeighborRibSnapshots {
                peers: Vec::new(),
                comparison: None,
                reply,
                include_retained: crate::RetainedRows::All,
            })
            .unwrap();
        manager.replacement_checkpoint(true);
        assert_eq!(response.try_recv().unwrap().retained, vec![expected]);
    });
}

/// An LLGR deadline that outlived both family maps still reports its row,
/// found by keyed lookup; another peer's deadline never leaks into it.
/// Dropping the configured-family probe loses the orphaned row.
#[tokio::test(start_paused = true)]
async fn retention_row_reports_llgr_deadline_outside_family_maps() {
    let (_tx, mut manager) = direct_manager(None);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let other = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let now = tokio::time::Instant::now();
    manager.llgr_stale_deadlines.insert(
        (peer, Afi::Ipv6, Safi::Unicast),
        now + Duration::from_secs(100),
    );
    manager.llgr_stale_deadlines.insert(
        (other, Afi::Ipv4, Safi::Unicast),
        now + Duration::from_secs(50),
    );
    let rows = manager.gr_retention_snapshot(peer);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0].afi, rows[0].safi), (Afi::Ipv6, Safi::Unicast));
    assert_eq!(rows[0].phase, crate::update::GrRetentionPhase::Llgr);
    assert_eq!(rows[0].remaining_secs, Some(100));
    assert_eq!(
        manager.gr_retention_snapshot(peer_v4(Ipv4Addr::new(10, 0, 0, 3))),
        Vec::new()
    );
}

/// A mass disconnect queues one `PeerGracefulRestart` per peer, and the actor
/// applies them back to back inside one task poll, up to Tokio's cooperative
/// budget. A readiness reply sent mid-burst wakes the probe's task into this
/// worker's LIFO slot, which no other worker can steal, so without a yield the
/// answered probe waits for the rest of that poll (about 200 ms at 200 peers).
/// The hook holds every later GR entry until the answered probe has run:
/// a stranded probe cannot run, the hold times out and the test fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "the regression drives a real 200-peer GR-entry burst through the run loop with a handshake"
)]
async fn readiness_probe_runs_during_mass_graceful_restart_entry() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const PEERS: u8 = 200;
    let (tx, rx) = mpsc::channel(usize::from(PEERS) * 2);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_readiness_queries(readiness_rx);

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (ran_tx, ran_rx) = std::sync::mpsc::channel::<()>();
    let probe_ran = Arc::new(AtomicBool::new(false));
    let stranded = Arc::new(AtomicBool::new(false));
    let gr_entries = Arc::new(AtomicUsize::new(0));
    manager.test_primary_update_hook = Some(Arc::new({
        let entered_tx = Mutex::new(entered_tx);
        let release_rx = Mutex::new(release_rx);
        let ran_rx = Mutex::new(ran_rx);
        let probe_ran = Arc::clone(&probe_ran);
        let stranded = Arc::clone(&stranded);
        let gr_entries = Arc::clone(&gr_entries);
        let readiness_tx = readiness_tx.clone();
        move |update| {
            if !matches!(update, RibUpdate::PeerGracefulRestart { .. }) {
                return;
            }
            if gr_entries.fetch_add(1, Ordering::SeqCst) == 0 {
                // Hold the first GR entry inside the actor's poll until the
                // probe is queued behind the rest of the burst.
                entered_tx.lock().unwrap().send(()).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .expect("test releases the first GR entry");
                return;
            }
            // The readiness lane has capacity 1, so a free slot means the
            // actor has dequeued the probe and, in the same arm, replied.
            let answered = readiness_tx.capacity() == readiness_tx.max_capacity();
            if answered && !probe_ran.load(Ordering::SeqCst) && !stranded.load(Ordering::SeqCst) {
                // Bounded so the unfixed actor fails instead of hanging.
                if ran_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(1))
                    .is_err()
                {
                    stranded.store(true, Ordering::SeqCst);
                }
            }
        }
    }));

    let peers: Vec<PeerId> = (1..=PEERS)
        .map(|index| peer_v4(Ipv4Addr::new(10, 57, 0, index)))
        .collect();
    let mut outbound = Vec::new();
    for &peer in &peers {
        let (outbound_tx, outbound_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 1,
            peer,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        outbound.push(outbound_rx);
    }
    let handle = tokio::spawn(manager.run());
    for outbound_rx in &mut outbound {
        drain_eor(outbound_rx).await;
    }

    for &peer in &peers {
        tx.send(RibUpdate::PeerGracefulRestart {
            session_id: 1,
            peer,
            restart_time: 180,
            stale_routes_time: 360,
            gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        })
        .await
        .unwrap();
    }
    tokio::task::spawn_blocking(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("actor enters the GR burst");
    })
    .await
    .unwrap();

    let (armed_tx, armed_rx) = oneshot::channel::<()>();
    let probe = tokio::spawn({
        let probe_ran = Arc::clone(&probe_ran);
        async move {
            let (reply, mut response) = oneshot::channel();
            let started = Instant::now();
            readiness_tx
                .send(RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: started,
                })
                .await
                .unwrap();
            // Signal only once the reply waker is registered, so the actor's
            // reply has to wake this task rather than find it already ready.
            let mut armed = Some(armed_tx);
            let result = std::future::poll_fn(|cx| {
                let poll = std::future::Future::poll(std::pin::Pin::new(&mut response), cx);
                if poll.is_pending()
                    && let Some(armed) = armed.take()
                {
                    armed.send(()).unwrap();
                }
                poll
            })
            .await;
            let elapsed = started.elapsed();
            probe_ran.store(true, Ordering::SeqCst);
            let _ = ran_tx.send(());
            (result, elapsed)
        }
    });
    armed_rx.await.unwrap();
    release_tx.send(()).unwrap();

    let (result, elapsed) = probe.await.unwrap();
    assert_eq!(result.unwrap(), Ok(0));
    assert!(
        !stranded.load(Ordering::SeqCst),
        "the answered readiness probe stayed parked on the actor's worker behind queued GR entries"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "readiness probe took {elapsed:?} during the GR-entry burst"
    );

    // Every peer really entered GR: each outbound registration was cleared.
    for outbound_rx in &mut outbound {
        assert!(
            tokio::time::timeout(Duration::from_secs(5), outbound_rx.recv())
                .await
                .expect("GR entry clears the outbound registration")
                .is_none()
        );
    }
    assert_eq!(gr_entries.load(Ordering::SeqCst), usize::from(PEERS));
    drop(tx);
    handle.await.unwrap();
}

/// Session 1 registers, advertises one route and enters Graceful Restart;
/// then the peer's End-of-RIB for IPv4 unicast arrives stamped `eor_session`,
/// after a `PeerUp` for it only when `register` is set. Returns the routes
/// left in the Loc-RIB.
async fn gr_retained_routes_after_end_of_rib(eor_session: u64, register: bool) -> Vec<Route> {
    let RunningManager { tx, handle } = spawn_manager(TimeMode::Realtime);
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    tx.send(registering_peer_up(source, 1)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 1,
        peer: source,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 1,
        peer: source,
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
    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert!(best[0].is_stale, "the route is retained stale under GR");

    if register {
        tx.send(registering_peer_up(source, eor_session))
            .await
            .unwrap();
    }
    tx.send(RibUpdate::EndOfRib {
        session_id: eor_session,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let best = query_best_routes(&tx).await;

    drop(tx);
    handle.await.unwrap();
    best
}

/// An End-of-RIB from a session that never registered (one that sent it
/// before Established) must not complete the Graceful Restart sweep of the
/// routes the RIB retains for the peer.
#[tokio::test]
async fn end_of_rib_from_an_unregistered_session_keeps_gr_retained_routes() {
    let best = gr_retained_routes_after_end_of_rib(2, false).await;
    assert_eq!(best.len(), 1, "the retained route was swept");
    assert!(best[0].is_stale, "the retained route stays stale");
}

/// Control: the restarted session's own End-of-RIB, after its `PeerUp`,
/// completes the sweep of the route it did not re-advertise.
#[tokio::test]
async fn end_of_rib_from_the_registered_restarted_session_sweeps_stale_routes() {
    assert!(
        gr_retained_routes_after_end_of_rib(2, true)
            .await
            .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn gr_stale_gauge_sums_evpn_and_unicast_through_receipts_and_sweeps() {
    use crate::manager::graceful_restart::StaleExpiry;

    const FAMILY: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
    let families = [V4_UNICAST, FAMILY];
    let ip = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(ip);
    let (_tx, mut manager) = direct_manager(None);
    let _out = establish_peer(&mut manager, source);
    announce_dual_stack(&mut manager, source);
    let refreshed = make_evpn_imet(ip, 100);
    let withdrawn = make_evpn_imet(ip, 200);
    let withdrawn_key = withdrawn.key();
    manager.handle_update(super::evpn::evpn_update(
        ip,
        vec![refreshed.clone(), withdrawn, make_evpn_imet(ip, 300)],
        vec![],
    ));
    drain_route_chunks(&mut manager);
    manager.handle_update(gr_with_llgr(
        source,
        5,
        families.to_vec(),
        families.to_vec(),
        60,
    ));
    assert_eq!(gr_gauges(&manager, source), (1.0, 4.0));
    tokio::time::advance(Duration::from_secs(6)).await;
    manager.advance_stale_expiry(StaleExpiry::Gr(tokio::time::Instant::now()));
    assert_eq!(gr_gauges(&manager, source), (1.0, 4.0));

    let _new_out = reconnect_with_capabilities(&mut manager, source, &families, &families);
    manager.handle_update(super::evpn::evpn_update(ip, vec![refreshed], vec![]));
    drain_route_chunks(&mut manager);
    assert_eq!(gr_gauges(&manager, source), (1.0, 3.0));
    manager.handle_update(super::evpn::evpn_update(ip, vec![], vec![withdrawn_key]));
    drain_route_chunks(&mut manager);
    assert_eq!(gr_gauges(&manager, source), (1.0, 2.0));
    for ((afi, safi), expected) in [(FAMILY, (1.0, 1.0)), (V4_UNICAST, (0.0, 0.0))] {
        manager.handle_update(RibUpdate::EndOfRib {
            session_id: 0,
            peer: source,
            afi,
            safi,
        });
        assert_eq!(gr_gauges(&manager, source), expected);
    }
}

/// The last sweep of a replaced peer handle does not write over the gauges
/// that its successor owns, and leaves no state behind.
#[tokio::test(start_paused = true)]
async fn an_expiry_of_a_replaced_handle_leaves_its_successors_gauges_alone() {
    let source_ip = Ipv4Addr::new(10, 0, 0, 62);
    let endpoint = crate::PeerEndpoint::new(IpAddr::V4(source_ip), None, None);
    let peer = PeerId::allocate(endpoint.clone());
    let _successor = PeerId::allocate(endpoint);
    let (_tx, mut manager) = direct_manager(None);
    let _out = establish_peer(&mut manager, peer);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 62, 0), 24);
    let mut unicast = make_route(prefix, source_ip);
    unicast.peer = peer;
    let mut evpn = make_evpn_imet(source_ip, 620);
    evpn.peer = peer;
    let mut update = super::lifecycle::test_session_routes_received(peer, 0, vec![unicast]);
    if let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update {
        evpn_announced.push(evpn);
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)];
    let llgr = families
        .iter()
        .map(|&(afi, safi)| rustbgpd_wire::LlgrFamily {
            afi,
            safi,
            forwarding_preserved: true,
            stale_time: 10,
        });
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: families.clone(),
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: llgr.collect(),
        llgr_stale_time: 10,
    });
    peer.supersede();
    manager.sweep_gr_stale(peer);
    assert_eq!(gr_gauges(&manager, peer), (1.0, 2.0));
    manager.sweep_llgr_stale(peer, &families);
    assert_eq!(gr_gauges(&manager, peer), (1.0, 2.0));
    assert!(!manager.llgr_peer_config.contains_key(&peer));
    assert!(!manager.ribs.contains_key(&peer));
}
