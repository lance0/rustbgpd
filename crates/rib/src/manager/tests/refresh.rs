use super::*;
use crate::test_support::peer_v4;

fn assert_route_refresh_actor_samples(metrics: &BgpMetrics, begin: u64, eorr: u64, timeout: u64) {
    assert_eq!(
        histogram_sample_counts_by_label(
            metrics,
            "bgp_rib_route_refresh_actor_duration_seconds",
            "operation",
        ),
        BTreeMap::from([
            ("begin".to_owned(), begin),
            ("eorr".to_owned(), eorr),
            ("timeout".to_owned(), timeout),
        ])
    );
}

#[test]
fn route_refresh_actor_duration_counts_only_accepted_active_refresh_work() {
    // Destructive breaks: each assertion follows one marker, so omitting a
    // legitimate observation or moving one across the session/active gate
    // changes that marker's own delta and cannot be hidden by a later sample.
    let (_tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 2,
        peer,
        peer_asn: 65000,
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

    let begin = || RibUpdate::BeginRouteRefresh {
        session_id: 2,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    };
    let eorr = || RibUpdate::EndRouteRefresh {
        session_id: 2,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    };

    // Normal accepted BoRR/EoRR records one snapshot and one complete finisher.
    manager.handle_update(begin());
    assert_route_refresh_actor_samples(&metrics, 1, 0, 0);
    manager.handle_update(eorr());
    assert_route_refresh_actor_samples(&metrics, 1, 1, 0);

    // A timeout is an active finisher and gets its distinct operation label.
    manager.handle_update(begin());
    assert_route_refresh_actor_samples(&metrics, 2, 1, 0);
    manager.handle_update(RibUpdate::RouteRefreshTimeout {
        session_id: 2,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_route_refresh_actor_samples(&metrics, 2, 1, 1);

    // A duplicate BoRR rebuilds the snapshot, so both accepted snapshots count.
    manager.handle_update(begin());
    assert_route_refresh_actor_samples(&metrics, 3, 1, 1);
    manager.handle_update(begin());
    assert_route_refresh_actor_samples(&metrics, 4, 1, 1);
    manager.handle_update(eorr());
    assert_route_refresh_actor_samples(&metrics, 4, 2, 1);

    // Inactive finishers have no synchronous actor work to observe.
    manager.handle_update(eorr());
    assert_route_refresh_actor_samples(&metrics, 4, 2, 1);
    manager.handle_update(RibUpdate::RouteRefreshTimeout {
        session_id: 2,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_route_refresh_actor_samples(&metrics, 4, 2, 1);

    // A superseded session's markers must be discarded before observation.
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 1,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_route_refresh_actor_samples(&metrics, 4, 2, 1);
    manager.handle_update(RibUpdate::EndRouteRefresh {
        session_id: 1,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_route_refresh_actor_samples(&metrics, 4, 2, 1);
    manager.handle_update(RibUpdate::RouteRefreshTimeout {
        session_id: 1,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_route_refresh_actor_samples(&metrics, 4, 2, 1);
}

#[tokio::test]
async fn route_refresh_bgpls_re_advertises_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 34, 100);
    let key = route.key();

    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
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
        sendable_families: bgpls_sendable(),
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

    let _initial = fixture_update(out_rx.recv()).await;
    let _eor = fixture_update(out_rx.recv()).await;

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert!(update.announce.is_empty());
    assert_eq!(update.unicast_withdrawals().count(), 0);
    assert_eq!(update.bgpls_announce.len(), 1);
    assert_eq!(update.bgpls_announce[0].key(), key);
    assert_eq!(update.bgpls_withdraw.len(), 0);
    assert_eq!(update.end_of_rib, vec![(Afi::BgpLs, Safi::BgpLs)]);
    assert_eq!(
        update.refresh_markers,
        vec![
            (
                Afi::BgpLs,
                Safi::BgpLs,
                rustbgpd_wire::RouteRefreshSubtype::BoRR
            ),
            (
                Afi::BgpLs,
                Safi::BgpLs,
                rustbgpd_wire::RouteRefreshSubtype::EoRR
            ),
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_replacement_preserves_refreshed_route() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();
    reply_rx.await.unwrap();
    tokio::task::yield_now().await;

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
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

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix, Prefix::V4(prefix));

    let received = query_received_routes(&tx, peer).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_eorr_sweeps_unreplaced_route() {
    let (tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix1 = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let prefix2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let route1 = make_route(prefix1, Ipv4Addr::new(10, 0, 0, 1));
    let route2 = make_route(prefix2, Ipv4Addr::new(10, 0, 0, 1));

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1.clone(), route2],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();
    reply_rx.await.unwrap();
    assert_refresh_metrics(&metrics, "10.0.0.1", "ipv4_unicast", 1.0, 2.0);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();
    reply_rx.await.unwrap();
    assert_refresh_metrics(&metrics, "10.0.0.1", "ipv4_unicast", 1.0, 1.0);

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix, Prefix::V4(prefix1));

    let received = query_received_routes(&tx, peer).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].prefix, Prefix::V4(prefix1));
    assert_refresh_metrics(&metrics, "10.0.0.1", "ipv4_unicast", 0.0, 0.0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_duplicate_borr_rebuilds_snapshot_safely() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    for _ in 0..2 {
        tx.send(RibUpdate::BeginRouteRefresh {
            session_id: 0,
            peer,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .await
        .unwrap();
    }

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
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

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_eorr_without_active_state_is_ignored() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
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

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_timeout_sweeps_unreplaced_routes() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix1 = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let prefix2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let route1 = make_route(prefix1, Ipv4Addr::new(10, 0, 0, 1));
    let route2 = make_route(prefix2, Ipv4Addr::new(10, 0, 0, 1));

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1.clone(), route2],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();
    let _ = reply_rx.await.unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tokio::time::advance(ERR_REFRESH_TIMEOUT + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix, Prefix::V4(prefix1));

    let received = query_received_routes(&tx, peer).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].prefix, Prefix::V4(prefix1));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_timeout_is_family_isolated() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let v6_prefix = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64);

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer,
        announced: vec![
            make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_v6_route(v6_prefix, Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1)),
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

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();
    let _ = reply_rx.await.unwrap();

    tokio::time::advance(ERR_REFRESH_TIMEOUT + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let best = query_best_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].prefix, Prefix::V6(v6_prefix));

    let received = query_received_routes(&tx, peer).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].prefix, Prefix::V6(v6_prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_bgpls_eorr_sweeps_unreplaced_route() {
    let (tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    let route1 = make_bgpls_route(peer_addr, 21, 100);
    let route2 = make_bgpls_route(peer_addr, 22, 100);
    let key1 = route1.key();

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1.clone(), route2],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    })
    .await
    .unwrap();
    let before_refresh = query_bgpls_routes(&tx).await;
    assert_eq!(before_refresh.len(), 2);
    assert_refresh_metrics(&metrics, "10.0.0.1", "linkstate", 1.0, 2.0);

    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let during_refresh = query_bgpls_routes(&tx).await;
    assert_eq!(during_refresh.len(), 2);
    assert_refresh_metrics(&metrics, "10.0.0.1", "linkstate", 1.0, 1.0);

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    })
    .await
    .unwrap();

    let after_refresh = query_bgpls_routes(&tx).await;
    assert_eq!(after_refresh.len(), 1);
    assert_eq!(after_refresh[0].key(), key1);
    assert_refresh_metrics(&metrics, "10.0.0.1", "linkstate", 0.0, 0.0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_bgpls_withdraw_clears_stale_marker() {
    let (tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    let route = make_bgpls_route(peer_addr, 23, 100);
    let key = route.key();

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    })
    .await
    .unwrap();
    let before_withdraw = query_bgpls_routes(&tx).await;
    assert_eq!(before_withdraw.len(), 1);
    assert_refresh_metrics(&metrics, "10.0.0.1", "linkstate", 1.0, 1.0);

    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: vec![key],
    })
    .await
    .unwrap();
    let after_withdraw = query_bgpls_routes(&tx).await;
    assert!(after_withdraw.is_empty());
    assert_refresh_metrics(&metrics, "10.0.0.1", "linkstate", 1.0, 0.0);

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    })
    .await
    .unwrap();

    let after_refresh = query_bgpls_routes(&tx).await;
    assert!(after_refresh.is_empty());
    assert_refresh_metrics(&metrics, "10.0.0.1", "linkstate", 0.0, 0.0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_vpn_eorr_sweeps_unreplaced_route() {
    let (tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    let route1 = make_vpn_rib_route(peer_addr, 21, 100, 100);
    let route2 = make_vpn_rib_route(peer_addr, 22, 100, 100);
    let key1 = route1.key();

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1.clone(), route2],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();
    let before_refresh = query_vpn_routes(&tx).await;
    assert_eq!(before_refresh.len(), 2);
    assert_refresh_metrics(&metrics, "10.0.0.1", "l3vpn_ipv4_unicast", 1.0, 2.0);

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route1],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let during_refresh = query_vpn_routes(&tx).await;
    assert_eq!(during_refresh.len(), 2);
    assert_refresh_metrics(&metrics, "10.0.0.1", "l3vpn_ipv4_unicast", 1.0, 1.0);

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();

    let after_refresh = query_vpn_routes(&tx).await;
    assert_eq!(after_refresh.len(), 1);
    assert_eq!(after_refresh[0].key(), key1);
    assert_refresh_metrics(&metrics, "10.0.0.1", "l3vpn_ipv4_unicast", 0.0, 0.0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn enhanced_route_refresh_vpn_withdraw_clears_stale_marker() {
    let (tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);
    let route = make_vpn_rib_route(peer_addr, 23, 100, 100);
    let key = route.key();

    tx.send(registering_peer_up(peer, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();
    let before_withdraw = query_vpn_routes(&tx).await;
    assert_eq!(before_withdraw.len(), 1);
    assert_refresh_metrics(&metrics, "10.0.0.1", "l3vpn_ipv4_unicast", 1.0, 1.0);

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![],
        withdrawn: vec![key],
    })
    .await
    .unwrap();
    let after_withdraw = query_vpn_routes(&tx).await;
    assert!(after_withdraw.is_empty());
    assert_refresh_metrics(&metrics, "10.0.0.1", "l3vpn_ipv4_unicast", 1.0, 0.0);

    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();

    let after_refresh = query_vpn_routes(&tx).await;
    assert!(after_refresh.is_empty());
    assert_refresh_metrics(&metrics, "10.0.0.1", "l3vpn_ipv4_unicast", 0.0, 0.0);

    drop(tx);
    handle.await.unwrap();
}

/// The `EoRR` sweep of an unrefreshed VPN route must flow through the Loc-RIB
/// recompute and surface as a reflected withdrawal to other eligible peers,
/// not just vanish from the sweeping peer's Adj-RIB-In.
#[tokio::test]
async fn enhanced_route_refresh_vpn_eorr_reflects_withdrawal_to_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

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
        sendable_families: vpn_sendable(),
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

    let source_addr = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_addr);
    let survivor = make_vpn_rib_route(source_addr, 24, 100, 100);
    let omitted = make_vpn_rib_route(source_addr, 25, 100, 100);
    let omitted_key = omitted.key();

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![survivor.clone(), omitted],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announce = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(announce.vpn_announce.len(), 2);

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();
    // Reannounce only the survivor; the omitted route stays stale.
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![survivor],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();

    let swept = out_rx.recv().await.map(delivered).unwrap();
    assert!(swept.vpn_announce.is_empty());
    assert_eq!(swept.vpn_withdraw, vec![omitted_key]);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-187: an enhanced-refresh window completing while the peer is inside
/// its GR window (re-established, End-of-RIB pending) must not purge the
/// GR-stale routes RFC 4724 §4.1 retains until End-of-RIB — the restarting
/// peer's replay is not authoritative while it is still converging.
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end GR + refresh-window walk: down, re-establish, BoRR..EoRR, End-of-RIB"
)]
#[tokio::test]
async fn eorr_preserves_gr_stale_routes_awaiting_eor() {
    let (tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let retained_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);

    tx.send(registering_peer_up(source, 0)).await.unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(kept_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(retained_prefix, Ipv4Addr::new(10, 0, 0, 1)),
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

    // Peer re-establishes — still awaiting End-of-RIB, routes GR-stale.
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

    // A refresh window opens mid-GR: GR-stale routes are owned by the GR
    // machinery and must not enter the refresh snapshot.
    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply: reply_tx })
        .await
        .unwrap();
    reply_rx.await.unwrap();
    assert_refresh_metrics(&metrics, "10.0.0.1", "ipv4_unicast", 1.0, 0.0);

    // Only `kept_prefix` is re-advertised inside the window.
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
    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    // EoRR must NOT purge the GR-stale route: End-of-RIB (or the GR
    // timer) resolves it, not the refresh sweep.
    let mut received = query_received_routes(&tx, source).await;
    received.sort_by_key(|r| r.prefix.to_string());
    assert_eq!(
        received.len(),
        2,
        "GR-stale route must survive the EoRR sweep until End-of-RIB"
    );
    assert!(!received[0].is_stale, "re-advertised route is fresh");
    assert!(
        received[1].is_stale,
        "non-readvertised route stays GR-stale after EoRR"
    );

    // End-of-RIB then performs the RFC 4724 §4.1 removal as usual.
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let received = query_received_routes(&tx, source).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].prefix, Prefix::V4(kept_prefix));
    assert!(!received[0].is_stale);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-187 (LLGR arm): a route promoted to LLGR-stale (RFC 9494) whose peer
/// re-established during the LLGR phase must equally survive an `EoRR` sweep
/// — RFC 9494 §4.2 retains it until re-advertisement, End-of-RIB, or the
/// LLGR timer.
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end LLGR + refresh-window walk: down, GR expiry, re-establish, BoRR..EoRR, End-of-RIB"
)]
#[tokio::test]
async fn eorr_preserves_llgr_stale_routes_awaiting_eor() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let retained_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);

    tx.send(registering_peer_up(source, 0)).await.unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(kept_prefix, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(retained_prefix, Ipv4Addr::new(10, 0, 0, 1)),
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

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 3600,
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
    let best = query_best_routes(&tx).await;
    assert!(best.iter().all(|r| r.is_stale));

    // GR timer expires → LLGR promotion.
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let best = query_best_routes(&tx).await;
    assert!(best.iter().all(|r| r.status.is_llgr_stale()));

    // Peer re-establishes during LLGR (moves back to the GR wait-for-EoR
    // phase, routes keep their LLGR-stale flag).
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

    tx.send(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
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
    tx.send(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();

    let mut received = query_received_routes(&tx, source).await;
    received.sort_by_key(|r| r.prefix.to_string());
    assert_eq!(
        received.len(),
        2,
        "LLGR-stale route must survive the EoRR sweep until End-of-RIB"
    );
    assert!(
        !received[0].status.is_llgr_stale(),
        "re-advertised route is fresh"
    );
    assert!(
        received[1].status.is_llgr_stale(),
        "non-readvertised route stays LLGR-stale after EoRR"
    );

    // End-of-RIB then removes it (RFC 4724 §4.1 via RFC 9494 §4.2).
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let received = query_received_routes(&tx, source).await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].prefix, Prefix::V4(kept_prefix));
    assert!(!received[0].status.is_llgr_stale());

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn peer_down_mid_refresh_zeroes_refresh_gauges() {
    // A session that ends while an enhanced route refresh is in progress
    // must leave `bgp_route_refresh_in_progress` and
    // `bgp_route_refresh_stale_entries` at zero; nothing else runs for
    // the peer until it re-establishes.
    let (_tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 2,
        peer,
        peer_asn: 65000,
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

    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 2,
        peer,
        announced: vec![
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
            make_route(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
                Ipv4Addr::new(10, 0, 0, 1),
            ),
        ],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 2,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_refresh_metrics(&metrics, "10.0.0.1", "ipv4_unicast", 1.0, 2.0);

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    });
    assert_refresh_metrics(&metrics, "10.0.0.1", "ipv4_unicast", 0.0, 0.0);
}

#[test]
fn evpn_route_refresh_updates_stale_entries_metric() {
    let (_tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        metrics.clone(),
    );
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 3,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
        outbound_tx,
        export_policy: None,
        sendable_families: evpn_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    let route = super::evpn::make_evpn_macip(
        Ipv4Addr::new(10, 0, 0, 1),
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        None,
        false,
    );
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 3,
        peer,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![route],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 3,
        peer,
        afi: Afi::L2Vpn,
        safi: Safi::Evpn,
    });
    assert_refresh_metrics(&metrics, "10.0.0.1", "l2vpn_evpn", 1.0, 1.0);

    manager.handle_update(RibUpdate::EndRouteRefresh {
        session_id: 3,
        peer,
        afi: Afi::L2Vpn,
        safi: Safi::Evpn,
    });
    assert_refresh_metrics(&metrics, "10.0.0.1", "l2vpn_evpn", 0.0, 0.0);
}

/// The EVPN stale-entry gauge counts each row awaiting replacement, falls as
/// rows are re-advertised or withdrawn, and clears when the peer goes down
/// mid-refresh.
#[test]
fn evpn_route_refresh_stale_entries_track_each_row_and_clear_on_peer_down() {
    let (_tx, rx) = mpsc::channel(8);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        metrics.clone(),
    );
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 3,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
        outbound_tx,
        export_policy: None,
        sendable_families: evpn_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    let routes: Vec<_> = [100, 200, 300]
        .into_iter()
        .map(|tag| make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), tag))
        .collect();
    let keys: Vec<_> = routes.iter().map(crate::route::EvpnRibRoute::key).collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 3,
        peer,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: routes.clone(),
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 3,
        peer,
        afi: Afi::L2Vpn,
        safi: Safi::Evpn,
    });
    assert_refresh_metrics(&metrics, "10.0.0.1", "l2vpn_evpn", 1.0, 3.0);

    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 3,
        peer,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![routes[0].clone()],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_refresh_metrics(&metrics, "10.0.0.1", "l2vpn_evpn", 1.0, 2.0);

    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 3,
        peer,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![keys[1]],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_refresh_metrics(&metrics, "10.0.0.1", "l2vpn_evpn", 1.0, 1.0);

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 3,
    });
    assert_refresh_metrics(&metrics, "10.0.0.1", "l2vpn_evpn", 0.0, 0.0);
}

/// The RIB releases a request's coalescing flag when it dequeues it, before
/// the replay, so the session queues a fresh request for any refresh that
/// arrives afterwards. Stale-session requests release it too; otherwise a
/// flag could stay set with nothing queued to clear it.
#[test]
fn route_refresh_request_releases_its_queued_flag_on_dequeue() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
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
    while outbound_rx.try_recv().map(delivered).is_ok() {}

    for (session_id, replays) in [(0, 1), (1, 0)] {
        let queued = Arc::new(std::sync::atomic::AtomicBool::new(true));
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::clone(&queued),
        });
        assert!(
            !queued.load(std::sync::atomic::Ordering::Acquire),
            "session {session_id}: dequeue must release the flag"
        );
        let mut eors = 0;
        while let Ok(update) = outbound_rx.try_recv().map(delivered) {
            eors += usize::from(update.end_of_rib.contains(&(Afi::Ipv4, Safi::Unicast)));
        }
        assert_eq!(eors, replays, "session {session_id}");
    }
}

#[test]
fn route_refresh_during_initial_registration_survives_retry_and_follows_initial_eor() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.first_group_build_min_routes = 1;
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    register_test_peer(&mut manager, peer_v4(source), 0);
    manager.handle_update(test_routes_received(
        peer_v4(source),
        vec![make_route(prefix, source)],
    ));
    drain_route_chunks(&mut manager);

    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let (sender, mut output) = mpsc::channel(8);
    manager.handle_update(test_peer_up(peer, 7, sender));
    assert!(manager.first_group_build.is_some());
    assert!(!manager.outbound_peers.contains_key(&peer));
    let family = (Afi::Ipv4, Safi::Unicast);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: family.0,
        safi: family.1,
        queued: Arc::default(),
    });
    // Another peer can wake the resync timer during the build. Its sweep
    // must leave this accepted request parked until registration publishes.
    manager.resync_dirty_peers_bounded();
    assert!(manager.pending_refresh[&peer].contains(&family));
    assert!(!manager.deferred_refresh_pending());
    assert!(output.is_empty());

    manager.advance_pending_initial_registration();
    let initial = delivered(output.try_recv().expect("initial table"));
    assert_eq!(initial.refresh_markers, []);
    assert_eq!(initial.announce.len(), 1);
    assert_eq!(initial.announce[0].prefix, Prefix::V4(prefix));
    let eor = delivered(output.try_recv().expect("initial EoR"));
    assert_eq!(eor.end_of_rib, [family]);
    assert_eq!(eor.refresh_markers, []);

    assert!(manager.deferred_refresh_pending());
    manager.resync_dirty_peers_bounded();
    let replay = delivered(output.try_recv().expect("requested refresh"));
    assert_eq!(
        replay.refresh_markers,
        [(family.0, family.1, BoRR), (family.0, family.1, EoRR)]
    );
    assert_eq!(replay.announce.len(), 1);
    assert_eq!(replay.announce[0].prefix, Prefix::V4(prefix));
    assert_eq!(replay.end_of_rib, [family]);
    assert!(!manager.pending_refresh.contains_key(&peer));
    assert!(output.is_empty());
}

/// One family's route, its announcement and withdrawal from `source`, and
/// the receiver's view of an envelope (`Debug` keys, announced and withdrawn).
struct OwedFamily {
    sendable: Vec<(Afi, Safi)>,
    family: (Afi, Safi),
    update: Box<dyn Fn(bool) -> RibUpdate>,
    /// A route of a sibling family the receiver also holds, which the
    /// family's answer must leave alone.
    sibling: Option<RibUpdate>,
    key: String,
    view: fn(&OutboundRouteUpdate) -> (Vec<String>, Vec<String>),
}

fn debug_keys<K: std::fmt::Debug>(keys: impl Iterator<Item = K>) -> Vec<String> {
    keys.map(|key| format!("{key:?}")).collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "one fixture row per family keeps the five shapes side by side"
)]
fn owed_families(source: Ipv4Addr) -> Vec<OwedFamily> {
    let peer = peer_v4(source);
    let flowspec = crate::test_support::make_flowspec_route(source);
    let bgpls = make_bgpls_route(source, 0x31, 100);
    let vpn = make_vpn_rib_route(source, 31, 1031, 100);
    let labeled = make_labeled_rib_route(source, 32, 1032, 100);
    let rtc = make_rtc_rib_route(source, 33, 100);
    let mut flowspec_v6 = flowspec.clone();
    flowspec_v6.afi = Afi::Ipv6;
    flowspec_v6.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
            prefix: Ipv6Prefix::new("2001:db8:70::".parse().unwrap(), 48),
            offset: 0,
        }),
    )];
    let mut bgpls_vpn = make_bgpls_route(source, 0x32, 100);
    bgpls_vpn.family = BgpLsFamily::LinkStateVpn;
    bgpls_vpn.nlri.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
    let mut vpn_v6 = make_vpn_rib_route(source, 34, 1034, 100);
    vpn_v6.nlri.prefix = VpnPrefix::v6("2001:db8:71::".parse().unwrap(), 48).unwrap();
    let mut labeled_v6 = make_labeled_rib_route(source, 35, 1035, 100);
    labeled_v6.nlri.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:72::".parse().unwrap(), 48));
    vec![
        OwedFamily {
            sendable: vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)],
            family: (Afi::Ipv4, Safi::FlowSpec),
            sibling: Some(RibUpdate::RoutesReceived {
                peer,
                session_id: 0,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: vec![flowspec_v6],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            }),
            key: format!("{:?}", flowspec.selection_key()),
            update: Box::new(move |announce| RibUpdate::RoutesReceived {
                peer,
                session_id: 0,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: if announce {
                    vec![flowspec.clone()]
                } else {
                    vec![]
                },
                flowspec_withdrawn: if announce {
                    vec![]
                } else {
                    vec![flowspec.selection_key()]
                },
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            }),
            view: |update| {
                (
                    debug_keys(
                        update
                            .flowspec_announce
                            .iter()
                            .map(FlowSpecRoute::selection_key),
                    ),
                    debug_keys(update.flowspec_withdraw.iter()),
                )
            },
        },
        OwedFamily {
            sendable: vec![(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)],
            family: (Afi::BgpLs, Safi::BgpLs),
            sibling: Some(RibUpdate::BgpLsRoutesReceived {
                peer,
                session_id: 0,
                announced: vec![bgpls_vpn],
                withdrawn: vec![],
            }),
            key: format!("{:?}", bgpls.key()),
            update: Box::new(move |announce| RibUpdate::BgpLsRoutesReceived {
                peer,
                session_id: 0,
                announced: if announce {
                    vec![bgpls.clone()]
                } else {
                    vec![]
                },
                withdrawn: if announce { vec![] } else { vec![bgpls.key()] },
            }),
            view: |update| {
                (
                    debug_keys(update.bgpls_announce.iter().map(BgpLsRibRoute::key)),
                    debug_keys(update.bgpls_withdraw.iter()),
                )
            },
        },
        OwedFamily {
            sendable: vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)],
            family: (Afi::Ipv4, Safi::MplsVpn),
            sibling: Some(RibUpdate::VpnRoutesReceived {
                peer,
                session_id: 0,
                announced: vec![vpn_v6],
                withdrawn: vec![],
            }),
            key: format!("{:?}", vpn.key()),
            update: Box::new(move |announce| RibUpdate::VpnRoutesReceived {
                peer,
                session_id: 0,
                announced: if announce { vec![vpn.clone()] } else { vec![] },
                withdrawn: if announce { vec![] } else { vec![vpn.key()] },
            }),
            view: |update| {
                (
                    debug_keys(update.vpn_announce.iter().map(VpnRibRoute::key)),
                    debug_keys(update.vpn_withdraw.iter()),
                )
            },
        },
        OwedFamily {
            sendable: vec![
                (Afi::Ipv4, Safi::LabeledUnicast),
                (Afi::Ipv6, Safi::LabeledUnicast),
            ],
            family: (Afi::Ipv4, Safi::LabeledUnicast),
            sibling: Some(RibUpdate::LabeledRoutesReceived {
                peer,
                session_id: 0,
                announced: vec![labeled_v6],
                withdrawn: vec![],
            }),
            key: format!("{:?}", labeled.key()),
            update: Box::new(move |announce| RibUpdate::LabeledRoutesReceived {
                peer,
                session_id: 0,
                announced: if announce {
                    vec![labeled.clone()]
                } else {
                    vec![]
                },
                withdrawn: if announce {
                    vec![]
                } else {
                    vec![labeled.key()]
                },
            }),
            view: |update| {
                (
                    debug_keys(
                        update
                            .labeled_announce
                            .iter()
                            .map(crate::route::LabeledRibRoute::key),
                    ),
                    debug_keys(update.labeled_withdraw.iter()),
                )
            },
        },
        OwedFamily {
            sendable: rtc_sendable(),
            family: (Afi::Ipv4, Safi::RtConstrain),
            sibling: None,
            key: format!("{:?}", rtc.key()),
            update: Box::new(move |announce| RibUpdate::RtcRoutesReceived {
                peer,
                session_id: 0,
                announced: if announce { vec![rtc.clone()] } else { vec![] },
                withdrawn: if announce { vec![] } else { vec![rtc.key()] },
            }),
            view: |update| {
                (
                    debug_keys(
                        update
                            .rtc_announce
                            .iter()
                            .map(crate::route::RtcRibRoute::key),
                    ),
                    debug_keys(update.rtc_withdraw.iter()),
                )
            },
        },
    ]
}

/// For each family whose refresh answer is staged against an empty view
/// (`FlowSpec`, BGP-LS, VPN, labeled unicast, RT-Constrain): a receiver whose
/// channel is full when a route is withdrawn goes dirty owing that
/// withdrawal, drains, and refreshes the family before the resync tick. The
/// answer must withdraw the route inside `BoRR`/`EoRR`, and the resync must
/// not withdraw it again. Red proof: without the answer's sweep for a
/// family, its answer omits the withdrawal and the resync sends it after
/// the `EoRR`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript per family and grouping, from refusal to resync"
)]
fn refresh_answer_settles_owed_withdrawals_of_every_family() {
    let source = Ipv4Addr::new(192, 0, 2, 70);
    for (grouped, mut case) in [false, true].into_iter().flat_map(|grouped| {
        owed_families(source)
            .into_iter()
            .map(move |case| (grouped, case))
    }) {
        let (_tx, rx) = mpsc::channel(4);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(192, 0, 2, 254)),
            BgpMetrics::new(),
        );
        manager.test_force_ungrouped = !grouped;
        register_test_peer(&mut manager, peer_v4(source), 0);
        let receiver = peer_v4(Ipv4Addr::new(192, 0, 2, 71));
        // `grouped` adds a sibling with the same configuration, so the
        // receiver shares an update group where its families allow one.
        let mut receivers = Vec::new();
        let held_rows = 1 + usize::from(case.sibling.is_some());
        let private_family = !grouped || case.family.1 != Safi::MplsVpn;
        let capacity = held_rows + usize::from(private_family);
        for (address, capacity) in [(71, capacity), (72, 64)]
            .into_iter()
            .take(1 + usize::from(grouped))
        {
            let (outbound_tx, mut outbound_rx) = mpsc::channel(capacity);
            manager.handle_update(RibUpdate::PeerUp {
                supersedes: None,
                per_client_best: false,
                interpret_rfc1997: true,
                session_id: 0,
                peer: peer_v4(Ipv4Addr::new(192, 0, 2, address)),
                peer_asn: 65_000,
                peer_router_id: Ipv4Addr::new(192, 0, 2, address),
                outbound_tx,
                export_policy: None,
                sendable_families: case.sendable.clone(),
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: None,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            });
            while outbound_rx.try_recv().is_ok() {}
            receivers.push(outbound_rx);
        }
        let mut receiver_rx = receivers.remove(0);
        if grouped && case.family.1 == Safi::MplsVpn {
            assert!(manager.vpn_grouped_member_of(receiver).is_some());
        }
        let views = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
            let mut announced = Vec::new();
            let mut withdrawn = Vec::new();
            while let Ok(update) = rx.try_recv() {
                let (a, w) = (case.view)(&update);
                announced.extend(a);
                withdrawn.extend(w);
            }
            (announced, withdrawn)
        };

        if let Some(sibling) = case.sibling.take() {
            manager.handle_update(sibling);
            while manager.process_next_route_chunk() {}
        }
        manager.handle_update((case.update)(true));
        while manager.process_next_route_chunk() {}
        let fill = if private_family {
            // Refuse after preflight so this remains a dirty refresh-sweep
            // control; a channel already full would only record owed keys.
            assert_eq!(manager.outbound_peers[&receiver].capacity(), 1);
            let fill = FillChannelOnSnapshot::install(&mut manager, receiver);
            fill.arm();
            Some(fill)
        } else {
            assert!(manager.outbound_channel_full(receiver));
            None
        };
        manager.handle_update((case.update)(false));
        while manager.process_next_route_chunk() {}
        if let Some(fill) = &fill {
            fill.assert_full();
        }
        assert!(
            manager.dirty_peers.contains(&receiver),
            "{:?} grouped={grouped}",
            case.family
        );
        if grouped && case.family.1 == Safi::MplsVpn {
            assert!(manager.pending_group_admitted.contains_key(&receiver));
        }
        if let Some(fill) = &fill {
            fill.release();
        }
        let (announced, _) = views(&mut receiver_rx);
        assert_eq!(
            announced.len(),
            held_rows,
            "{:?} grouped={grouped}: {announced:?}",
            case.family
        );
        assert!(announced.contains(&case.key), "{:?}", case.family);

        let observed = owned_checkpoints(&mut manager, |manager| {
            manager.handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer: receiver,
                session_id: 0,
                afi: case.family.0,
                safi: case.family.1,
            });
        });
        let (_, answer) = views(&mut receiver_rx);
        assert_eq!(
            answer,
            vec![case.key.clone()],
            "{:?} grouped={grouped}",
            case.family
        );
        manager.resync_dirty_peers_bounded();
        let (_, resync) = views(&mut receiver_rx);
        assert!(
            resync.is_empty(),
            "{:?} grouped={grouped}: {resync:?}",
            case.family
        );
        // The sweep services readiness on every row it scans, including the
        // sibling family's rows it filters out.
        let swept = observed
            .iter()
            .filter(|(stage, _)| *stage == "refresh_owed_sweep")
            .count();
        if case.family.1 != Safi::RtConstrain {
            assert!(
                swept >= held_rows,
                "{:?} grouped={grouped}: {swept} sweep checkpoints",
                case.family
            );
        }
        assert!(!manager.dirty_peers.contains(&receiver));
    }
}

#[test]
fn selection_ending_before_registration_preserves_plain_unicast_refresh() {
    use super::lifecycle::{test_peer_up, test_session_routes_received};
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let family = (Afi::Ipv4, Safi::Unicast);
    let source_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source = peer_v4(source_addr);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: source.into(),
                families: vec![family],
            }],
        });
    let _source_rx =
        super::selection_deferral_dirty_rtbh::connect(&mut manager, source_addr, 8, true, false);
    manager.handle_update(test_session_routes_received(
        source,
        1,
        vec![make_route(prefix, source_addr)],
    ));
    drain_route_chunks(&mut manager);

    let request = || RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: family.0,
        safi: family.1,
        queued: Arc::default(),
    };
    tx.try_send(request()).unwrap();
    tx.try_send(RibUpdate::EndOfRib {
        peer: source,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    })
    .unwrap();

    // Pending primary messages defer an expensive registration. Lower only the
    // route threshold so one prefix exercises the same production scheduling.
    manager.initial_dump_defer_min_routes = 0;
    let (sender, mut output) = mpsc::channel(8);
    manager.handle_update(test_peer_up(peer, 7, sender));
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(manager.selection_peer_convergence_held(peer, family));
    for _ in 0..2 {
        let next = manager.rx.try_recv().unwrap();
        manager.handle_update(next);
    }
    drain_unicast_release(&mut manager);
    assert!(!manager.selection_peer_convergence_held(peer, family));
    assert!(!manager.outbound_peers.contains_key(&peer));

    manager.advance_pending_initial_registration();
    let initial = delivered(output.try_recv().expect("initial table"));
    assert_eq!(initial.refresh_markers, []);
    assert_eq!(initial.announce.len(), 1);
    assert_eq!(initial.announce[0].prefix, Prefix::V4(prefix));
    let initial_eor = delivered(output.try_recv().expect("initial EoR"));
    assert_eq!(initial_eor.end_of_rib, [family]);
    assert_eq!(initial_eor.refresh_markers, []);

    let mut responses = || {
        let mut count = 0;
        while let Ok(response) = output.try_recv().map(delivered) {
            assert_eq!(
                response.refresh_markers,
                [(family.0, family.1, BoRR), (family.0, family.1, EoRR)]
            );
            assert_eq!(response.announce.len(), 1);
            assert_eq!(response.announce[0].prefix, Prefix::V4(prefix));
            assert_eq!(response.end_of_rib, [family]);
            count += 1;
        }
        count
    };
    manager.resync_dirty_peers_bounded();
    let queued = responses();
    manager.handle_update(request());
    let subsequent = responses();
    assert_eq!(
        (queued, subsequent),
        (1, 1),
        "queued and subsequent refresh answers"
    );
}

/// A plain unicast refresh queued during deferred registration comes due
/// after the initial End-of-RIB. If the peer by then owes a group withdrawal
/// without a proof, that answer and a second request the deferral holds
/// beside it wait for the resync: one withdrawal, then one `BoRR`/table/
/// `EoRR`, and nothing more on later ticks. Red proof: without the deferral
/// the second request is answered at once and the resync then withdraws a
/// purged route.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript defers registration, refuses a withdrawal, then answers"
)]
fn registration_refresh_behind_group_withdrawal_is_answered_once_in_order() {
    use super::lifecycle::{test_peer_up, test_session_routes_received};
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let family = (Afi::Ipv4, Safi::Unicast);
    let source_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source = peer_v4(source_addr);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let kept = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let owed = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32);
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: source.into(),
                families: vec![family],
            }],
        });
    let _source_rx =
        super::selection_deferral_dirty_rtbh::connect(&mut manager, source_addr, 8, true, false);
    manager.handle_update(test_session_routes_received(
        source,
        1,
        vec![make_route(kept, source_addr), make_route(owed, source_addr)],
    ));
    drain_route_chunks(&mut manager);
    tx.try_send(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: family.0,
        safi: family.1,
        queued: Arc::default(),
    })
    .unwrap();
    tx.try_send(RibUpdate::EndOfRib {
        peer: source,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    })
    .unwrap();
    manager.initial_dump_defer_min_routes = 0;
    let (sender, mut output) = mpsc::channel(8);
    let writer = sender.clone();
    manager.handle_update(test_peer_up(peer, 7, sender));
    assert!(manager.pending_initial_registrations.contains(&peer));
    for _ in 0..2 {
        let next = manager.rx.try_recv().unwrap();
        manager.handle_update(next);
    }
    drain_unicast_release(&mut manager);
    manager.advance_pending_initial_registration();
    assert!(manager.grouped_member_of(peer).is_some());
    let mut held = BTreeMap::new();
    let mut order = Vec::new();
    let mut apply = |output: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        while let Ok(update) = output.try_recv().map(delivered) {
            if update.refresh_markers.contains(&(family.0, family.1, BoRR)) {
                order.push("BoRR");
                for stale in held.values_mut() {
                    *stale = true;
                }
            }
            for key in update.unicast_withdrawals() {
                assert!(held.remove(key).is_some(), "withdrawal of a purged route");
                order.push("W");
            }
            for route in update.announce.iter() {
                held.insert((route.prefix, route.path_id), false);
            }
            if update.refresh_markers.contains(&(family.0, family.1, EoRR)) {
                order.push("EoRR");
                held.retain(|_, stale| !*stale);
            }
        }
        (order.clone(), held.keys().copied().collect::<Vec<_>>())
    };
    let (markers, routes) = apply(&mut output);
    assert_eq!(markers, [""; 0], "the queued answer waits for the tick");
    assert_eq!(routes.len(), 2);
    assert!(manager.pending_refresh[&peer].contains(&family));

    // Before the tick answers, a full writer refuses a withdrawal and its proof.
    let permits = writer.try_reserve_many(writer.capacity()).unwrap();
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 1,
        peer: source,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(owed), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert!(manager.dirty_peers.contains(&peer));
    assert!(manager.pending_group_admitted.get(&peer).is_none());
    drop(permits);
    // A second request reaches the answer path directly; the group
    // withdrawal defers it beside the queued one.
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: family.0,
        safi: family.1,
        queued: Arc::default(),
    });
    assert_eq!(
        apply(&mut output).0,
        [""; 0],
        "answered ahead of the resync"
    );
    assert!(manager.pending_refresh[&peer].contains(&family));

    drain_resync_ticks(&mut manager);
    let (markers, routes) = apply(&mut output);
    assert_eq!(markers, ["W", "BoRR", "EoRR"]);
    assert_eq!(routes, [(Prefix::V4(kept), 0)]);
    assert!(!manager.pending_refresh.contains_key(&peer));
    manager.resync_dirty_peers_bounded();
    assert_eq!(
        apply(&mut output).0,
        ["W", "BoRR", "EoRR"],
        "answered twice"
    );
}

/// One kind of client whose routes come from one dataset-reading policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientShape {
    Plain,
    AddPath,
    PerClientBest,
    ReflectedByVantage,
    OutboundFilter,
    Grouped,
    GroupedPerClientBest,
}

/// The keys a client holds, from the envelopes it was sent alone.
struct ClientKeys {
    held: BTreeSet<String>,
    /// RFC 7313: the client drops at `EoRR` what the answer left out.
    enhanced: bool,
    view: fn(&OutboundRouteUpdate) -> (Vec<String>, Vec<String>),
}

impl ClientKeys {
    fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
        while let Ok(update) = rx.try_recv() {
            let has = |kind| update.refresh_markers.iter().any(|marker| marker.2 == kind);
            assert_eq!(has(BoRR), has(EoRR), "these tables fit one envelope");
            let (announced, withdrawn) = (self.view)(&update);
            for key in &withdrawn {
                assert!(self.held.remove(key), "withdrew {key}, which was not held");
            }
            if self.enhanced && has(EoRR) {
                self.held.clear();
            }
            self.held.extend(announced);
        }
    }
}

fn unicast_view(update: &OutboundRouteUpdate) -> (Vec<String>, Vec<String>) {
    (
        debug_keys(update.announce.iter().map(|route| route.prefix)),
        debug_keys(update.unicast_withdrawals().map(|(prefix, _)| *prefix)),
    )
}

/// Give the routes of `update` that a group can share an AS path.
fn add_origin(update: &mut RibUpdate, origin: u32) {
    let add = |attributes: &mut Arc<AttrSet>| {
        AttrSet::edit(attributes, |attrs| {
            attrs.push(PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![origin])],
            }));
        });
    };
    match update {
        RibUpdate::RoutesReceived { announced, .. } => {
            for route in announced {
                add(&mut route.attributes);
            }
        }
        RibUpdate::VpnRoutesReceived { announced, .. } => {
            for route in announced {
                add(&mut route.attributes);
            }
        }
        _ => {}
    }
}

/// Every family, with the client shapes that stage its refresh answer
/// differently.
fn refreshed_families(source: Ipv4Addr) -> Vec<(OwedFamily, Vec<ClientShape>)> {
    use super::lifecycle::test_routes_received;
    use ClientShape::{
        AddPath, Grouped, GroupedPerClientBest, OutboundFilter, PerClientBest, Plain,
        ReflectedByVantage,
    };

    let peer = peer_v4(source);
    let mut unicast = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24), source);
    unicast.origin_type = crate::route::RouteOrigin::Ibgp;
    let evpn = make_evpn_imet(source, 100);
    let mut cases = vec![
        (
            OwedFamily {
                sendable: ipv4_sendable(),
                family: (Afi::Ipv4, Safi::Unicast),
                sibling: None,
                key: format!("{:?}", unicast.prefix),
                update: Box::new(move |_| test_routes_received(peer, vec![unicast.clone()])),
                view: unicast_view,
            },
            vec![
                Plain,
                AddPath,
                PerClientBest,
                ReflectedByVantage,
                OutboundFilter,
                Grouped,
                GroupedPerClientBest,
            ],
        ),
        (
            OwedFamily {
                sendable: vec![(Afi::L2Vpn, Safi::Evpn)],
                family: (Afi::L2Vpn, Safi::Evpn),
                sibling: None,
                key: format!("{:?}", evpn.key()),
                update: Box::new(move |_| RibUpdate::RoutesReceived {
                    peer,
                    session_id: 0,
                    announced: vec![],
                    withdrawn: vec![],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![evpn.clone()],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                }),
                view: |update| {
                    (
                        debug_keys(update.evpn_announce.iter().map(EvpnRibRoute::key)),
                        debug_keys(update.evpn_withdraw.iter()),
                    )
                },
            },
            vec![Plain],
        ),
    ];
    cases.extend(owed_families(source).into_iter().map(|case| {
        let shapes = match case.family.1 {
            Safi::MplsVpn => vec![Plain, AddPath, Grouped],
            Safi::LabeledUnicast => vec![Plain, AddPath],
            _ => vec![Plain],
        };
        (case, shapes)
    }));
    cases
}

/// The AS of a [`DatasetClient`], and the origin of its grouped routes.
const CLIENT_AS: u32 = 65_000;
const ORIGIN_AS: u32 = 65_010;

fn only(asn: u32) -> rustbgpd_policy::datasets::DatasetData {
    rustbgpd_policy::datasets::DatasetData::Asn(rustbgpd_policy::sets::AsnSet::new([asn]))
}

/// A dataset, the AS that permits the client's routes while it is a member,
/// and the policy that reads it. A policy that reads the client's own AS
/// keeps the client out of an update group.
fn dataset_policy(
    grouped: bool,
) -> (
    Arc<rustbgpd_policy::datasets::DatasetHandle>,
    u32,
    rustbgpd_policy::PolicyChain,
) {
    use rustbgpd_policy::datasets::{DatasetBindings, DatasetHandle, DatasetKind};

    let (tested, permitted) = if grouped {
        ("route.origin-as", ORIGIN_AS)
    } else {
        ("peer.asn", CLIENT_AS)
    };
    let dataset = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Asn,
        only(permitted),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&dataset));
    let policy = super::cursor_presize::rpol_chain(
        &format!(
            "dataset asn-set allowed\n\
             policy p {{ term pass {{ if {tested} in allowed {{ accept }} reject }} }}"
        ),
        &bindings,
    );
    (dataset, permitted, policy)
}

/// Lift the gate of a client that negotiated an outbound route filter, with
/// a filter that permits every IPv4 prefix.
fn request_every_prefix(manager: &mut RibManager, client: PeerId, family: (Afi, Safi)) {
    let (reply, mut done) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        session_id: 0,
        peer: client,
        afi: family.0,
        safi: family.1,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 1,
            min_len: 0,
            max_len: 32,
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
        }]],
        reply,
    });
    done.try_recv().unwrap().unwrap();
}

/// A client whose export policy reads a dataset, holding its routes.
struct DatasetClient {
    manager: RibManager,
    client: PeerId,
    dataset: Arc<rustbgpd_policy::datasets::DatasetHandle>,
    /// The AS whose membership permits the client's routes.
    permitted: u32,
    family: (Afi, Safi),
    keys: ClientKeys,
    output: mpsc::Receiver<OutboundRouteUpdate>,
}

impl DatasetClient {
    fn with_routes(case: &OwedFamily, shape: ClientShape, capacity: usize) -> Self {
        let source = Ipv4Addr::new(192, 0, 2, 70);
        let client = peer_v4(Ipv4Addr::new(192, 0, 2, 71));
        let grouped = matches!(
            shape,
            ClientShape::Grouped | ClientShape::GroupedPerClientBest
        );
        let (dataset, permitted, policy) = dataset_policy(grouped);
        let (_tx, rx) = mpsc::channel(4);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(192, 0, 2, 254)),
            BgpMetrics::new(),
        );
        register_test_peer(&mut manager, peer_v4(source), 0);
        let mut orr_vantage = None;
        if shape == ClientShape::ReflectedByVantage {
            let feed = Ipv4Addr::new(192, 0, 2, 60);
            register_test_peer(&mut manager, peer_v4(feed), 0);
            manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                peer: peer_v4(feed),
                session_id: 0,
                announced: crate::orr::fixtures::square_topology(feed),
                withdrawn: vec![],
            });
            orr_vantage = Some(vantage_at_node_a());
        }
        let (outbound_tx, output) = mpsc::channel(capacity);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: matches!(
                shape,
                ClientShape::PerClientBest | ClientShape::GroupedPerClientBest
            ),
            interpret_rfc1997: true,
            session_id: 0,
            peer: client,
            peer_asn: CLIENT_AS,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 71),
            outbound_tx,
            export_policy: Some(policy),
            sendable_families: case.sendable.clone(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage,
            add_path_send_families: (shape == ClientShape::AddPath)
                .then_some((case.family, 4))
                .into_iter()
                .collect(),
            negotiated_orf_recv: if shape == ClientShape::OutboundFilter {
                vec![case.family]
            } else {
                vec![]
            },
            negotiated_llgr_families: vec![],
        });
        if shape == ClientShape::OutboundFilter {
            request_every_prefix(&mut manager, client, case.family);
            assert!(manager.peer_orf_filters.contains_key(&client));
        }
        if let Some(vantage) = orr_vantage {
            assert!(manager.orr.spf.contains_key(&vantage));
        }
        let member = if case.family.1 == Safi::MplsVpn {
            manager.vpn_grouped_member_of(client)
        } else {
            manager.grouped_member_of(client)
        };
        assert_eq!(member.is_some(), grouped, "{:?} {shape:?}", case.family);
        let keys = ClientKeys {
            held: BTreeSet::new(),
            enhanced: true,
            view: case.view,
        };
        let mut this = Self {
            manager,
            client,
            dataset,
            permitted,
            family: case.family,
            keys,
            output,
        };
        this.read();
        let mut update = (case.update)(true);
        add_origin(&mut update, ORIGIN_AS);
        this.manager.handle_update(update);
        drain_route_chunks(&mut this.manager);
        this.read();
        assert!(!this.keys.held.is_empty(), "{:?} {shape:?}", case.family);
        this
    }

    /// Change the dataset alone. The RIB has not heard of it yet.
    fn publish(&self, permit: bool) {
        let asn = if permit { self.permitted } else { 1 };
        self.dataset.refresh(only(asn)).unwrap();
    }

    fn evaluate(&mut self) {
        let (reply, mut done) = oneshot::channel();
        self.manager
            .handle_reevaluate_peer_export_policies(&[self.client], None, reply);
        done.try_recv().unwrap().unwrap();
    }

    fn refresh(&mut self) {
        self.manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: self.client,
            session_id: 0,
            afi: self.family.0,
            safi: self.family.1,
        });
    }

    fn read(&mut self) {
        self.keys.read(&mut self.output);
    }

    /// Rows of the client's own Adj-RIB-Out.
    fn recorded(&self) -> u64 {
        let counts = self.manager.adj_ribs_out[&self.client].maintained_family_counts();
        counts.iter().map(|(_, count)| *count).sum()
    }
}

/// A dataset denies the client's routes and the client's refresh is answered
/// before the RIB evaluates its exports again. Then the dataset permits the
/// routes again, as when a reload is undone. The answer must leave the RIB's
/// record of what it sent equal to what the client holds, so that the last
/// evaluation sends the routes. Red proof: an answer staged against an empty
/// record leaves the denied routes out without withdrawing them. The record
/// then keeps routes the client dropped at `EoRR` and nothing sends them.
#[test]
fn refresh_before_a_dataset_evaluation_leaves_every_record_true() {
    let mut wrong = Vec::new();
    for (case, shapes) in refreshed_families(Ipv4Addr::new(192, 0, 2, 70)) {
        for (shape, enhanced) in shapes
            .into_iter()
            .flat_map(|shape| [(shape, true), (shape, false)])
        {
            let mut client = DatasetClient::with_routes(&case, shape, 64);
            client.keys.enhanced = enhanced;
            let sent = client.keys.held.clone();
            let mut fault = |text: String| {
                wrong.push(format!(
                    "{:?} {shape:?} enhanced={enhanced}: {text}",
                    case.family
                ));
            };

            client.publish(false);
            client.refresh();
            client.read();
            if matches!(
                shape,
                ClientShape::Grouped | ClientShape::GroupedPerClientBest
            ) {
                // A member's answer repeats its group's table, which the
                // dataset has not changed yet.
                if client.keys.held != sent {
                    fault("the answer differs from the group's table".to_string());
                }
            } else if client.recorded() != client.keys.held.len() as u64 {
                fault(format!(
                    "{} recorded, {} held after the answer",
                    client.recorded(),
                    client.keys.held.len()
                ));
            }

            client.publish(true);
            client.evaluate();
            drain_resync_ticks(&mut client.manager);
            client.read();
            if client.keys.held != sent {
                fault("the client lost its routes".to_string());
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The same loss without an undone reload. The answer fills the client's
/// channel, so the evaluation the first reload asks for cannot send its
/// withdrawal, and the next reload permits the route before the resync.
#[test]
fn refresh_between_two_dataset_reloads_keeps_the_route() {
    let (case, _) = refreshed_families(Ipv4Addr::new(192, 0, 2, 70)).remove(0);
    let mut client = DatasetClient::with_routes(&case, ClientShape::Plain, 1);
    let sent = client.keys.held.clone();
    client.publish(false);
    client.refresh();
    assert!(client.manager.outbound_channel_full(client.client));
    client.evaluate();
    client.publish(true);
    client.evaluate();
    client.read();
    drain_resync_ticks(&mut client.manager);
    client.read();
    assert_eq!(client.keys.held, sent);
}

/// The answer of a client that owes nothing reads each best route once. It
/// must not walk the client's Adj-RIB-Out as well.
#[test]
fn refresh_of_a_current_client_reads_the_table_once() {
    use super::lifecycle::test_routes_received;
    use super::work_scaling::checkpoints_in;

    let source = Ipv4Addr::new(192, 0, 2, 70);
    let (mut case, _) = refreshed_families(source).remove(0);
    for routes in [1_024_usize, 4_096] {
        case.update = Box::new(move |_| {
            let announced = (0x0a00_0000..)
                .take(routes)
                .map(|address: u32| {
                    let prefix = Ipv4Prefix::new(Ipv4Addr::from(address), 32);
                    let mut route = make_route(prefix, source);
                    route.origin_type = crate::route::RouteOrigin::Ibgp;
                    route
                })
                .collect();
            test_routes_received(peer_v4(source), announced)
        });
        let mut client = DatasetClient::with_routes(&case, ClientShape::Plain, 64);
        assert_eq!(client.recorded(), routes as u64);
        let request = RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: client.client,
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        };
        let work = checkpoints_in(|| client.manager.handle_update(request));
        client.read();
        assert_eq!(client.keys.held.len(), routes);
        assert_eq!(work.get("refresh"), Some(&routes));
        assert_eq!(work.get("refresh_owed_sweep"), None);
    }
}

/// A refresh with a prefix filter that arrives before the session's first
/// table is answered after it, between its own markers.
#[test]
fn a_filter_refresh_before_the_first_table_is_answered_after_it() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.initial_dump_defer_min_routes = 0;
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let routes = vec![make_route(prefix, source)];
    manager.handle_update(test_routes_received(peer_v4(source), routes));
    drain_route_chunks(&mut manager);

    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
    let (sender, mut output) = mpsc::channel(8);
    let mut up = test_peer_up(peer, 7, sender);
    if let RibUpdate::PeerUp {
        negotiated_orf_recv,
        ..
    } = &mut up
    {
        negotiated_orf_recv.push((afi, safi));
    }
    // Waiting work defers the first table.
    let reply = oneshot::channel().0;
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    manager.handle_update(up);
    assert!(manager.pending_initial_registrations.contains(&peer));
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi,
        safi,
        queued: Arc::default(),
    });
    assert!(output.is_empty());

    manager.advance_pending_initial_registration();
    let initial = delivered(output.try_recv().expect("initial table"));
    assert_eq!(initial.announce.len(), 1);
    let eor = delivered(output.try_recv().expect("initial End-of-RIB"));
    assert_eq!(eor.end_of_rib, [(afi, safi)]);

    manager.resync_dirty_peers_bounded();
    let answer = delivered(output.try_recv().expect("requested refresh"));
    let markers = [(afi, safi, BoRR), (afi, safi, EoRR)];
    assert_eq!(answer.refresh_markers, markers);
    assert_eq!(answer.announce.len(), 1);
    assert!(!manager.pending_refresh.contains_key(&peer));
}

/// A refresh behind a full queue stays owed until it can be answered.
#[test]
fn a_refresh_behind_a_full_queue_stays_owed() {
    use rustbgpd_wire::RouteRefreshSubtype::BoRR;

    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let (out_tx, mut out_rx) = mpsc::channel(8);
    manager.handle_update(super::lifecycle::test_peer_up(peer, 0, out_tx));
    while out_rx.try_recv().is_ok() {}

    let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
    let writer = manager.outbound_peers[&peer].clone();
    let permits = writer.try_reserve_many(writer.capacity()).unwrap();
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 0,
        afi,
        safi,
        queued: Arc::default(),
    });
    manager.retry_pending_refresh(peer);
    assert!(manager.pending_refresh[&peer].contains(&(afi, safi)));

    drop(permits);
    manager.retry_pending_refresh(peer);
    assert!(!manager.pending_refresh.contains_key(&peer));
    let mut sent = std::iter::from_fn(|| out_rx.try_recv().ok()).map(delivered);
    assert!(sent.any(|update| update.refresh_markers.contains(&(afi, safi, BoRR))));
}

/// `rbgp neighbor ADDRESS refresh-out`.
fn command_refresh(manager: &mut RibManager, peer: PeerId) {
    let (reply, mut accepted) = oneshot::channel();
    manager.handle_update(RibUpdate::OperatorRefreshOutbound { peer, reply });
    accepted.try_recv().unwrap().unwrap();
}

/// The OPEN context of a session with Enhanced Route Refresh.
fn enhanced_open(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: false,
        peer_restart_time: 0,
        peer_gr_families: vec![],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    }
}

/// An operator's command is the request the peer could have sent for each
/// negotiated family: empty ones, and one that we withhold, get their markers
/// too. A repeated command that meets the first one adds nothing.
#[test]
fn an_operator_refresh_brackets_every_negotiated_family() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let routes = vec![make_route(prefix, source)];
    manager.handle_update(test_routes_received(peer_v4(source), routes));
    drain_route_chunks(&mut manager);

    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let withheld = (Afi::Ipv6, Safi::Unicast);
    let mut families = vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::BgpLs, Safi::BgpLs),
        (Afi::BgpLs, Safi::BgpLsVpn),
        (Afi::Ipv4, Safi::RtConstrain),
    ];
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for safi in [
            Safi::LabeledUnicast,
            Safi::MplsVpn,
            Safi::FlowSpec,
            Safi::FlowSpecVpn,
        ] {
            families.push((afi, safi));
        }
    }
    let (sender, mut output) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 7, sender);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        sendable_families.clone_from(&families);
    }
    families.push(withheld);
    manager.handle_update(enhanced_open(peer, 7));
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer,
        session_id: 7,
        families: vec![(
            withheld,
            crate::update::ExactExportErrorCode::MissingIpv6NextHop,
        )],
    });
    manager.handle_update(up);
    // Its membership is complete, so no End-of-RIB waits.
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 7,
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    });
    let mut ended: Vec<_> = std::iter::from_fn(|| output.try_recv().ok())
        .flat_map(|update| update.end_of_rib)
        .collect();
    let order = |family: &(Afi, Safi)| (family.0 as u16, family.1 as u8);
    ended.sort_unstable_by_key(order);
    families.sort_unstable_by_key(order);
    assert_eq!(ended, families);

    let latch = Arc::clone(&manager.outbound_latch_released);
    // Consume any permit left by the initial dump.
    let _ = std::pin::pin!(latch.notified()).enable();
    command_refresh(&mut manager, peer);
    assert!(
        std::pin::pin!(latch.notified()).enable(),
        "wake the resync tick"
    );
    command_refresh(&mut manager, peer);
    let mut markers = Vec::new();
    let mut announced = Vec::new();
    let mut ended = Vec::new();
    while manager.deferred_refresh_pending() {
        manager.resync_dirty_peers_bounded();
        while let Ok(update) = output.try_recv() {
            announced.extend(update.announce.iter().map(|route| route.prefix));
            markers.extend(update.refresh_markers);
            ended.extend(update.end_of_rib);
        }
    }
    assert!(ended.contains(&(Afi::Ipv4, Safi::Unicast)));
    for family in families {
        let own = |&&(afi, safi, _): &&(Afi, Safi, _)| (afi, safi) == family;
        let own: Vec<_> = markers.iter().filter(own).map(|marker| marker.2).collect();
        assert_eq!(own, [BoRR, EoRR], "{family:?}");
    }
    assert_eq!(announced, [Prefix::V4(prefix)]);
}

/// Capability 70 alone brackets an operator refresh; the 2+70 conjunction
/// remains the wait-after-our-request rule.
#[test]
fn operator_refresh_markers_follow_enhanced_capability_70_alone() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    for (basic_route_refresh, enhanced_route_refresh) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let source = Ipv4Addr::new(192, 0, 2, 1);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        register_test_peer(&mut manager, peer_v4(source), 0);
        manager.handle_update(test_routes_received(
            peer_v4(source),
            vec![make_route(prefix, source)],
        ));
        drain_route_chunks(&mut manager);

        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
        let (sender, mut output) = mpsc::channel(64);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 7,
            peer_restart_state: false,
            peer_gr_helper: false,
            peer_restart_time: 0,
            peer_gr_families: vec![],
            peer_enhanced_refresh: basic_route_refresh && enhanced_route_refresh,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        if enhanced_route_refresh && !basic_route_refresh {
            manager.handle_update(RibUpdate::SetPeerEnhancedRouteRefresh {
                peer,
                session_id: 7,
            });
        }
        manager.handle_update(test_peer_up(peer, 7, sender));
        while manager.registration_runnable() {
            manager.advance_pending_initial_registration();
        }
        while output.try_recv().is_ok() {}

        command_refresh(&mut manager, peer);
        while manager.deferred_refresh_pending() {
            manager.resync_dirty_peers_bounded();
        }
        let mut markers = Vec::new();
        let mut announced = Vec::new();
        while let Ok(update) = output.try_recv() {
            announced.extend(update.announce.iter().map(|route| route.prefix));
            markers.extend(update.refresh_markers);
        }
        let expected: Vec<_> = if enhanced_route_refresh {
            vec![
                (Afi::Ipv4, Safi::Unicast, BoRR),
                (Afi::Ipv4, Safi::Unicast, EoRR),
            ]
        } else {
            Vec::new()
        };
        assert_eq!(
            markers, expected,
            "basic={basic_route_refresh}, enhanced={enhanced_route_refresh}"
        );
        assert!(
            announced.contains(&Prefix::V4(prefix)),
            "basic={basic_route_refresh}, enhanced={enhanced_route_refresh}"
        );
    }
}

/// The peer's own first request opens a family with an outbound filter, not
/// the operator's command. Later the command sends what the filter permits.
#[test]
fn an_operator_refresh_respects_the_outbound_filter() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfMatch, WhenToRefresh};

    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let [kept, denied] =
        [113, 114].map(|third| Ipv4Prefix::new(Ipv4Addr::new(203, 0, third, 0), 24));
    register_test_peer(&mut manager, peer_v4(source), 0);
    let routes = vec![make_route(kept, source), make_route(denied, source)];
    manager.handle_update(test_routes_received(peer_v4(source), routes));
    drain_route_chunks(&mut manager);

    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let (v4, v6) = ((Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast));
    let (sender, mut output) = mpsc::channel(64);
    let mut up = test_peer_up(peer, 7, sender);
    if let RibUpdate::PeerUp {
        negotiated_orf_recv,
        sendable_families,
        ..
    } = &mut up
    {
        negotiated_orf_recv.push(v4);
        *sendable_families = vec![v4, v6];
    }
    manager.handle_update(enhanced_open(peer, 7));
    manager.handle_update(up);
    while output.try_recv().is_ok() {}

    let mut answer = |manager: &mut RibManager| {
        command_refresh(manager, peer);
        manager.resync_dirty_peers_bounded();
        let (mut markers, mut announced) = (Vec::new(), Vec::new());
        while let Ok(update) = output.try_recv() {
            announced.extend(update.announce.iter().map(|route| route.prefix));
            markers.extend(update.refresh_markers);
        }
        markers.sort_by_key(|marker| marker.0 as u16);
        (markers, announced)
    };
    let bracket = |family: (Afi, Safi)| [BoRR, EoRR].map(|kind| (family.0, family.1, kind));
    assert_eq!(answer(&mut manager), (bracket(v6).to_vec(), vec![]));
    assert!(manager.peer_orf_pending[&peer].contains(&v4));

    let (reply, _) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer,
        session_id: 7,
        afi: v4.0,
        safi: v4.1,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 10,
            min_len: 0,
            max_len: 32,
            prefix: Some(Prefix::V4(kept)),
        }]],
        reply,
    });
    // What the filter opened is not part of the command's answer.
    while manager.deferred_refresh_pending() {
        manager.resync_dirty_peers_bounded();
    }
    let _ = answer(&mut manager);
    let both = [bracket(v4), bracket(v6)].concat();
    assert_eq!(answer(&mut manager), (both, vec![Prefix::V4(kept)]));
}

/// A command that meets the first table of a family, requested by the peer but
/// not sent yet, shares it. That table goes out whole and unmarked, and its
/// End-of-RIB follows: RFC 7313 section 4 has no refresh before that marker.
#[test]
fn an_operator_refresh_shares_a_first_table_that_still_waits() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    use super::preserved;
    use crate::{EorGraceConfig, EorGracePeerConfig};

    let v4 = (Afi::Ipv4, Safi::Unicast);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
    let deadline = tokio::time::Instant::now() + Duration::from_mins(2);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: peer.into(),
                deadline,
                families: vec![v4],
            }],
            replay_owners: vec![],
        });
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let routes = vec![make_route(prefix, source)];
    manager.handle_update(test_routes_received(peer_v4(source), routes));
    drain_route_chunks(&mut manager);

    let (sender, mut output) = mpsc::channel(8);
    let mut up = test_peer_up(peer, 7, sender);
    if let RibUpdate::PeerUp {
        negotiated_orf_recv,
        sendable_families,
        ..
    } = &mut up
    {
        negotiated_orf_recv.push(v4);
        *sendable_families = vec![v4];
    }
    let mut open = enhanced_open(peer, 7);
    if let RibUpdate::SetPeerGracefulRestartContext {
        peer_gr_helper,
        peer_gr_families,
        ..
    } = &mut open
    {
        *peer_gr_helper = true;
        *peer_gr_families = preserved([v4]);
    }
    manager.handle_update(open);
    manager.handle_update(up);
    while let Ok(update) = output.try_recv() {
        // The family waits for the peer.
        assert!(update.announce.is_empty() && update.end_of_rib.is_empty());
    }
    assert!(manager.eor.owes(peer, v4));

    let writer = manager.outbound_peers[&peer].clone();
    let permits = writer.try_reserve_many(writer.capacity()).unwrap();
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: v4.0,
        safi: v4.1,
        queued: Arc::default(),
    });
    command_refresh(&mut manager, peer);
    assert!(manager.pending_refresh[&peer].contains(&v4));
    drop(permits);

    manager.resync_dirty_peers_bounded();
    assert!(!manager.pending_refresh.contains_key(&peer));
    manager.expire_eor_holds(deadline);
    manager.service_marker_release_backlog(usize::MAX);
    let (mut announced, mut ended) = (Vec::new(), Vec::new());
    while let Ok(update) = output.try_recv() {
        assert_eq!(update.refresh_markers.len(), 0);
        assert_eq!(ended.len(), 0, "End-of-RIB comes last");
        announced.extend(update.announce.iter().map(|route| route.prefix));
        ended.extend(update.end_of_rib);
    }
    assert_eq!(announced, [Prefix::V4(prefix)]);
    assert_eq!(ended, [v4]);
    assert!(!manager.eor.owes(peer, v4));

    // From here on the command sends a refresh.
    command_refresh(&mut manager, peer);
    manager.resync_dirty_peers_bounded();
    let markers: usize = std::iter::from_fn(|| output.try_recv().ok())
        .map(|update| update.refresh_markers.len())
        .sum();
    assert_eq!(markers, 2);
}

/// One command reads the peer's table once, as the peer's own request does,
/// whatever the number of peers beside it.
#[test]
fn an_operator_refresh_costs_what_the_peers_request_costs() {
    use super::lifecycle::{test_peer_up, test_routes_received};
    use super::work_scaling::checkpoints_in;

    const ROUTES: usize = 1_024;
    let work = |clients: u8, operator: bool| {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let source = Ipv4Addr::new(192, 0, 2, 1);
        register_test_peer(&mut manager, peer_v4(source), 0);
        let routes = (0x0a00_0000_u32..)
            .take(ROUTES)
            .map(|address| make_route(Ipv4Prefix::new(Ipv4Addr::from(address), 32), source))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(source), routes));
        drain_route_chunks(&mut manager);
        let mut outputs = Vec::new();
        for client in 0..clients {
            let peer = peer_v4(Ipv4Addr::new(192, 0, 3, client));
            let (sender, output) = mpsc::channel(64);
            manager.handle_update(enhanced_open(peer, 7));
            manager.handle_update(test_peer_up(peer, 7, sender));
            outputs.push(output);
        }
        while manager.registration_runnable() {
            manager.advance_pending_initial_registration();
        }
        let mut routes_sent = move || {
            let sent = outputs.iter_mut().map(|output| {
                std::iter::from_fn(|| output.try_recv().ok())
                    .map(|update| update.announce.len())
                    .sum::<usize>()
            });
            sent.collect::<Vec<_>>()
        };
        assert_eq!(routes_sent(), vec![ROUTES; usize::from(clients)]);
        let peer = peer_v4(Ipv4Addr::new(192, 0, 3, 0));
        let counts = checkpoints_in(|| {
            if operator {
                command_refresh(&mut manager, peer);
                manager.resync_dirty_peers_bounded();
            } else {
                manager.handle_update(RibUpdate::RouteRefreshRequest {
                    peer,
                    session_id: 7,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    queued: Arc::default(),
                });
            }
        });
        let sent = routes_sent();
        assert_eq!(sent[0], ROUTES);
        assert_eq!(sent.iter().sum::<usize>(), ROUTES);
        counts.values().max().copied().unwrap()
    };
    let requested = work(8, false);
    let commanded = work(8, true);
    assert_eq!(work(32, true), commanded, "work grows with other peers");
    assert!(
        commanded < requested + ROUTES / 8,
        "a command took {commanded} steps, a request {requested}"
    );
}
