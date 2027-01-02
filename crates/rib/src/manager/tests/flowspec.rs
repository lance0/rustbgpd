use super::*;
use crate::PeerId;
use crate::test_support::peer_v4;

#[tokio::test]
async fn send_initial_table_includes_flowspec_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let fs_route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
    let fs_rule = fs_route.rule.clone();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![fs_route],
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
        sendable_families: ipv4_flowspec_sendable(),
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

    let update = fixture_delivery(out_rx.recv()).await.unwrap();
    assert!(update.announce.is_empty());
    assert_eq!(update.unicast_withdrawals().count(), 0);
    assert_eq!(update.flowspec_announce.len(), 1);
    assert_eq!(update.flowspec_announce[0].rule, fs_rule);
    assert_eq!(update.flowspec_withdraw.len(), 0);

    let eor = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(eor.end_of_rib, ipv4_flowspec_sendable());

    drop(tx);
    handle.await.unwrap();
}

/// RFC 8955 §4.2.1.1: one source's first-operator AND bit must not create a
/// second key beside the same rule without it.
#[tokio::test]
async fn first_operator_and_bit_does_not_split_a_flowspec_key() {
    use rustbgpd_wire::flowspec::decode_flowspec_nlri;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let first_addr = Ipv4Addr::new(198, 51, 100, 11);
    let second_addr = Ipv4Addr::new(198, 51, 100, 12);
    let first = peer_v4(first_addr);
    let second = peer_v4(second_addr);
    tx.send(registering_peer_up(first, 0)).await.unwrap();
    tx.send(registering_peer_up(second, 0)).await.unwrap();

    let mut with_and = make_flowspec_route(first_addr);
    with_and.rule = decode_flowspec_nlri(&[0x03, 0x03, 0xc1, 0x06], Afi::Ipv4)
        .unwrap()
        .remove(0);
    let mut without = make_flowspec_route(second_addr);
    without.rule = decode_flowspec_nlri(&[0x03, 0x03, 0x81, 0x06], Afi::Ipv4)
        .unwrap()
        .remove(0);
    assert_eq!(with_and.rule, without.rule);
    let key = with_and.selection_key();

    for (peer, route) in [(first, with_and), (second, without)] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![route],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }
    let before = query_flowspec_routes(&tx).await;
    assert_eq!(before.len(), 1, "both spellings are one key");

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: first,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![key],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let after = query_flowspec_routes(&tx).await;
    assert_eq!(after.len(), 1, "the other path still advertises the rule");
    assert_eq!(after[0].peer, second);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn route_refresh_flowspec_re_advertises_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let fs_route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
    let fs_rule = fs_route.rule.clone();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![fs_route],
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
        sendable_families: ipv4_flowspec_sendable(),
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

    // Drain the initial dump and its EoR before triggering route refresh.
    let _ = fixture_delivery(out_rx.recv()).await.unwrap();
    let _ = fixture_delivery(out_rx.recv()).await.unwrap();

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::FlowSpec,
    })
    .await
    .unwrap();

    let update = fixture_delivery(out_rx.recv()).await.unwrap();
    assert!(update.announce.is_empty());
    assert_eq!(update.unicast_withdrawals().count(), 0);
    assert_eq!(update.flowspec_announce.len(), 1);
    assert_eq!(update.flowspec_announce[0].rule, fs_rule);
    assert_eq!(update.flowspec_withdraw.len(), 0);
    assert_eq!(update.end_of_rib, vec![(Afi::Ipv4, Safi::FlowSpec)]);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn dirty_resync_retries_flowspec_updates() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(1);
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
        sendable_families: ipv4_flowspec_sendable(),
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

    // The initial EoR occupies the single slot, so the next FlowSpec
    // update will fail to enqueue and mark the peer dirty.
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let fs_route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
    let fs_rule = fs_route.rule.clone();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![fs_route],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    assert_eq!(query_flowspec_routes(&tx).await.len(), 1);
    assert!(
        super::flowspec_advertised::advertised(&tx, target)
            .await
            .is_empty(),
        "a full channel must leave uncommitted rules out of the view"
    );

    // Drain the initial EoR to make room for the timer-driven resync.
    let initial = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(initial.end_of_rib, ipv4_flowspec_sendable());

    tokio::time::advance(Duration::from_secs(2)).await;

    let resync = fixture_delivery(out_rx.recv()).await.unwrap();
    assert!(resync.announce.is_empty());
    assert_eq!(resync.unicast_withdrawals().count(), 0);
    assert_eq!(resync.flowspec_announce.len(), 1);
    assert_eq!(resync.flowspec_announce[0].rule, fs_rule);
    assert_eq!(resync.flowspec_withdraw.len(), 0);
    let rows = super::flowspec_advertised::advertised(&tx, target).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].rule, fs_rule);
    assert_eq!(rows[0].peer, source);

    drop(tx);
    handle.await.unwrap();
}

// --- Graceful Restart tests ---

#[allow(
    clippy::float_cmp,
    reason = "the exported gauge contains exact integer route counts"
)]
fn assert_flowspec_gauge(manager: &RibManager, peer: PeerId, expected: u32) {
    let metrics = manager.metrics.registry().gather();
    let gauge = metrics
        .iter()
        .find(|metric| metric.name() == "bgp_rib_prefixes")
        .unwrap();
    // FlowSpec is published per AFI; the fixtures mix both.
    let total: f64 = gauge
        .get_metric()
        .iter()
        .filter(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "peer" && label.value() == peer.to_string())
                && metric.get_label().iter().any(|label| {
                    label.name() == "family"
                        && matches!(label.value(), "ipv4_flowspec" | "ipv6_flowspec")
                })
        })
        .map(|metric| metric.get_gauge().get_value())
        .sum();
    assert_eq!(total, f64::from(expected));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the route batch literal carries every supported family as one transaction"
)]
async fn flowspec_gauge_tracks_gr_llgr_expiry_and_end_of_rib() {
    for llgr in [false, true] {
        for end_of_rib in [false, true] {
            let source = Ipv4Addr::new(10, 0, 0, 1);
            let peer = peer_v4(source);
            let (_tx, rx) = mpsc::channel(64);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            let mut routes = Vec::new();
            for afi in [Afi::Ipv4, Afi::Ipv6] {
                for path_id in [0, 7] {
                    let mut route = make_destless_flowspec_route(afi, source, 6);
                    route.path_id = path_id;
                    routes.push(route);
                }
            }
            let mut refreshed = routes[1].clone();
            let mut no_llgr = make_destless_flowspec_route(Afi::Ipv4, source, 17);
            AttrSet::edit(&mut no_llgr.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_NO_LLGR,
                ]));
            });
            routes.push(no_llgr);

            register_test_peer(&mut manager, peer, 0);
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: routes,
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            drain_route_chunks(&mut manager);
            assert_flowspec_gauge(&manager, peer, 5);
            assert!(manager.handle_peer_graceful_restart(
                peer,
                0,
                120,
                360,
                vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)],
                false,
                llgr,
                vec![rustbgpd_wire::LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::FlowSpec,
                    forwarding_preserved: true,
                    stale_time: 300
                }],
                if llgr { 300 } else { 0 },
            ));
            assert_flowspec_gauge(&manager, peer, 5);
            if llgr {
                manager.sweep_gr_stale(peer);
                // IPv6 is outside LLGR; the IPv4 NO_LLGR rule is also purged.
                assert_eq!(manager.ribs[&peer].flowspec_len(), 2);
                assert!(
                    manager.ribs[&peer]
                        .iter_flowspec()
                        .all(|route| route.is_llgr_stale)
                );
                assert_flowspec_gauge(&manager, peer, 2);
            }
            // Keep an active outbound registration so timer cleanup retains the
            // re-advertised path instead of tearing down a departed peer.
            let (out_tx, _out_rx) = mpsc::channel(64);
            manager.outbound_peers.insert(peer, out_tx);
            // One re-advertised path survives either EOR or timer cleanup.
            refreshed.is_stale = false;

            register_test_peer(&mut manager, peer, 0);
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: vec![refreshed],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            drain_route_chunks(&mut manager);
            assert_flowspec_gauge(&manager, peer, if llgr { 2 } else { 5 });
            if end_of_rib {
                manager.handle_end_of_rib(peer, Afi::Ipv4, Safi::FlowSpec);
                assert_flowspec_gauge(&manager, peer, if llgr { 1 } else { 3 });
                if !llgr {
                    assert!(
                        manager.ribs[&peer]
                            .iter_flowspec()
                            .filter(|route| route.afi == Afi::Ipv6)
                            .all(|route| route.is_stale)
                    );
                    manager.handle_end_of_rib(peer, Afi::Ipv6, Safi::FlowSpec);
                }
            } else if llgr {
                manager.sweep_llgr_stale(peer, &[(Afi::Ipv4, Safi::FlowSpec)]);
                // The sweep removes a FlowSpec-only stale set: it still
                // counts once on top of the GR promotion that purged the
                // non-LLGR families.
                assert_paced_fallbacks(
                    &manager.metrics,
                    &[("source_departure", "ineligible_shape", 2.0)],
                );
            } else {
                manager.sweep_gr_stale(peer);
            }
            assert_eq!(manager.ribs[&peer].flowspec_len(), 1);
            assert_flowspec_gauge(&manager, peer, 1);
            manager.peer_down_teardown(peer);
            assert!(!manager.ribs.contains_key(&peer));
            assert_flowspec_gauge(&manager, peer, 0);
            manager.peer_down_teardown(peer);
            assert_flowspec_gauge(&manager, peer, 0);
        }
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one GR-entry matrix checks exact path removal, retained families, fallback, and committed downstream state"
)]
async fn flowspec_gr_omitted_families_withdraw_all_paths_and_redistribute() {
    for omitted_afi in [Afi::Ipv4, Afi::Ipv6] {
        for preserve_other_flowspec in [false, true] {
            for fallback in [false, true] {
                let other_afi = if omitted_afi == Afi::Ipv4 {
                    Afi::Ipv6
                } else {
                    Afi::Ipv4
                };
                let source_v4 = Ipv4Addr::new(10, 0, 0, 1);
                let source = peer_v4(source_v4);
                let alternate_v4 = Ipv4Addr::new(10, 0, 0, 2);
                let target = peer_v4(Ipv4Addr::new(10, 0, 0, 100));
                let (_tx, rx) = mpsc::channel(64);
                let mut manager =
                    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
                // The same destination-less rule is legal in both AFIs. Remove every
                // Add-Path identity of the omitted family without touching the other.
                let omitted = make_destless_flowspec_route(omitted_afi, source_v4, 6);
                let retained = make_destless_flowspec_route(other_afi, source_v4, 6);
                let mut routes = Vec::new();
                for route in [&omitted, &retained] {
                    if route.afi == other_afi && !preserve_other_flowspec {
                        continue;
                    }
                    for path_id in [0, 7, 19] {
                        let mut route = route.clone();
                        route.path_id = path_id;
                        AttrSet::edit(&mut route.attributes, |attrs| {
                            attrs.push(PathAttribute::LocalPref(200));
                        });
                        routes.push(route);
                    }
                }
                let unicast =
                    make_route(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24), source_v4);
                let prefix = unicast.prefix;

                register_test_peer(&mut manager, source, 0);
                manager.handle_update(RibUpdate::RoutesReceived {
                    session_id: 0,
                    peer: source,
                    announced: vec![unicast],
                    withdrawn: vec![],
                    flowspec_announced: routes,
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                });
                drain_route_chunks(&mut manager);
                if fallback {
                    let mut route = make_destless_flowspec_route(omitted_afi, alternate_v4, 6);
                    route.path_id = 31;
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::LocalPref(100));
                    });
                    let alternate = peer_v4(alternate_v4);

                    register_test_peer(&mut manager, alternate, 0);
                    manager.handle_update(RibUpdate::RoutesReceived {
                        session_id: 0,
                        peer: alternate,
                        announced: vec![],
                        withdrawn: vec![],
                        flowspec_announced: vec![route],
                        flowspec_withdrawn: vec![],
                        evpn_announced: vec![],
                        evpn_withdrawn: vec![],
                        validated_with: None,
                    });
                    drain_route_chunks(&mut manager);
                }
                let key = omitted.selection_key();
                assert_eq!(manager.loc_rib.get_flowspec(&key).unwrap().peer, source);
                let (out_tx, mut out_rx) = mpsc::channel(64);
                manager.handle_update(RibUpdate::PeerUp {
                    supersedes: None,
                    per_client_best: false,
                    interpret_rfc1997: true,
                    session_id: 0,
                    peer: target,
                    peer_asn: 65000,
                    peer_router_id: Ipv4Addr::UNSPECIFIED,
                    outbound_tx: out_tx,
                    export_policy: None,
                    sendable_families: vec![
                        (Afi::Ipv4, Safi::Unicast),
                        (Afi::Ipv4, Safi::FlowSpec),
                        (Afi::Ipv6, Safi::FlowSpec),
                    ],
                    is_ebgp: true,
                    route_reflector_client: false,
                    sole_neighbor: false,
                    orr_vantage: None,
                    add_path_send_families: vec![],
                    negotiated_orf_recv: vec![],
                    negotiated_llgr_families: vec![],
                });
                assert_eq!(
                    manager.adj_ribs_out[&target]
                        .get_flowspec(&key)
                        .unwrap()
                        .peer,
                    source
                );
                while out_rx.try_recv().is_ok() {}
                let mut gr_families = vec![(Afi::Ipv4, Safi::Unicast)];
                if preserve_other_flowspec {
                    gr_families.push((other_afi, Safi::FlowSpec));
                }
                assert!(manager.handle_peer_graceful_restart(
                    source,
                    0,
                    120,
                    360,
                    gr_families,
                    false,
                    false,
                    vec![],
                    0,
                ));
                let rib = &manager.ribs[&source];
                assert!(
                    rib.iter_flowspec().all(|route| route.afi != omitted_afi),
                    "all paths must be removed for {omitted_afi:?}"
                );
                assert_eq!(
                    rib.flowspec_len(),
                    if preserve_other_flowspec { 3 } else { 0 }
                );
                assert!(rib.iter_flowspec().all(|route| route.is_stale));
                assert!(rib.iter().all(|route| route.is_stale));
                assert!(manager.loc_rib.get(&prefix).unwrap().is_stale);
                if preserve_other_flowspec {
                    assert!(
                        manager
                            .loc_rib
                            .get_flowspec(&retained.selection_key())
                            .unwrap()
                            .is_stale
                    );
                    assert!(
                        manager.adj_ribs_out[&target]
                            .get_flowspec(&retained.selection_key())
                            .is_some()
                    );
                }
                let mut withdrawn = Vec::new();
                let mut announced = Vec::new();
                while let Ok(update) = out_rx.try_recv() {
                    assert!(
                        update.unicast_withdrawals().next().is_none(),
                        "preserved unicast must not be withdrawn"
                    );
                    withdrawn.extend(update.flowspec_withdraw);
                    announced.extend(update.flowspec_announce);
                }
                if fallback {
                    let best = manager.loc_rib.get_flowspec(&key).unwrap();
                    assert_eq!(best.peer, peer_v4(alternate_v4));
                    assert!(!best.is_stale);
                    assert_eq!(
                        manager.adj_ribs_out[&target]
                            .get_flowspec(&key)
                            .unwrap()
                            .peer,
                        best.peer
                    );
                    assert_eq!(withdrawn.len(), 0);
                    assert!(
                        announced
                            .iter()
                            .any(|route| route.selection_key() == key && route.peer == best.peer)
                    );
                } else {
                    assert!(manager.loc_rib.get_flowspec(&key).is_none());
                    assert!(manager.adj_ribs_out[&target].get_flowspec(&key).is_none());
                    assert_eq!(withdrawn, vec![key.clone()]);
                    assert!(announced.iter().all(|route| route.selection_key() != key));
                }
                assert_flowspec_gauge(
                    &manager,
                    source,
                    if preserve_other_flowspec { 3 } else { 0 },
                );
            }
        }
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "covers GR entry, replay and End-of-RIB with a competing source and a receiver"
)]
async fn gr_flowspec_replay_preserves_the_winner_without_updates() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 100));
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
        sendable_families: ipv4_flowspec_sendable(),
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

    let source_a = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let source_b = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(source_b, 0)).await.unwrap();

    let mut route_a = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
    AttrSet::edit(&mut route_a.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
    });
    let mut route_b = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 2));
    AttrSet::edit(&mut route_b.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(100));
    });
    let rule = route_a.rule.clone();

    tx.send(registering_peer_up(source_a, 0)).await.unwrap();

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source_a,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![route_a.clone()],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let initial = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(initial.flowspec_announce.len(), 1);
    assert_eq!(initial.flowspec_announce[0].peer, source_a);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source_b,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![route_b],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let best_before = query_flowspec_routes(&tx).await;
    assert_eq!(best_before.len(), 1);
    assert_eq!(best_before[0].peer, source_a);

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source_a,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    let best_during_gr = query_flowspec_routes(&tx).await;
    assert_eq!(best_during_gr.len(), 1);
    assert_eq!(best_during_gr[0].peer, source_a);
    assert!(best_during_gr[0].is_stale);
    assert!(out_rx.try_recv().is_err());

    tx.send(registering_peer_up(source_a, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source_a,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![route_a],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source_a,
        afi: Afi::Ipv4,
        safi: Safi::FlowSpec,
    })
    .await
    .unwrap();

    let best_after_eor = query_flowspec_routes(&tx).await;
    assert_eq!(best_after_eor.len(), 1);
    assert_eq!(best_after_eor[0].peer, source_a);
    assert_eq!(best_after_eor[0].rule, rule);
    assert!(!best_after_eor[0].is_stale);
    assert!(out_rx.try_recv().is_err());

    drop(tx);
    handle.await.unwrap();
}

/// A legal `FlowSpec` route with no destination-prefix component
/// (IP-protocol match only), for the given address family.
pub(super) fn make_destless_flowspec_route(
    afi: Afi,
    peer: Ipv4Addr,
    protocol: u8,
) -> FlowSpecRoute {
    let mut route = make_flowspec_route(peer);
    route.afi = afi;
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::IpProtocol(vec![
        rustbgpd_wire::NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: u64::from(protocol),
        },
    ])];
    route
}

#[tokio::test]
async fn destinationless_v4_v6_rules_coexist_and_withdraw_independently() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.2".parse().unwrap());
    let (out_tx, mut out_rx) = mpsc::channel(16);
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
        sendable_families: vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    let source = PeerId::from_addr("198.51.100.1".parse().unwrap());
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v4 = make_destless_flowspec_route(Afi::Ipv4, "198.51.100.1".parse().unwrap(), 6);
    let v6 = make_destless_flowspec_route(Afi::Ipv6, "198.51.100.1".parse().unwrap(), 6);
    assert_eq!(v4.rule, v6.rule, "fixture must differ only by AFI");
    let v4_key = v4.selection_key();
    let v6_key = v6.selection_key();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![v4, v6],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let announced = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(
        announced
            .flowspec_announce
            .iter()
            .map(FlowSpecRoute::selection_key)
            .collect::<HashSet<_>>(),
        HashSet::from([v4_key.clone(), v6_key.clone()])
    );
    assert_eq!(query_flowspec_routes(&tx).await.len(), 2);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![v6_key.clone()],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let withdrawn = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(withdrawn.flowspec_withdraw, vec![v6_key]);
    let remaining = query_flowspec_routes(&tx).await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].selection_key(), v4_key);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-291: a destination-less `FlowSpec` rule must be `prefix = None` in
/// the export policy context — a fabricated `0.0.0.0/0` would spuriously
/// match prefix-based deny terms and suppress the rule.
#[tokio::test]
async fn flowspec_export_prefix_term_does_not_match_destination_less_rules() {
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
        export_policy: Some(deny_prefixes_chain(&[
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
            Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)),
        ])),
        sendable_families: vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)],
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

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v4_route = make_destless_flowspec_route(Afi::Ipv4, Ipv4Addr::new(10, 0, 0, 1), 6);
    let v6_route = make_destless_flowspec_route(Afi::Ipv6, Ipv4Addr::new(10, 0, 0, 1), 17);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![v4_route.clone(), v6_route.clone()],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let update = fixture_delivery(out_rx.recv()).await.unwrap();
    let announced: BTreeSet<_> = update
        .flowspec_announce
        .iter()
        .map(|r| r.rule.clone())
        .collect();
    assert_eq!(
        announced,
        BTreeSet::from([v4_route.rule, v6_route.rule]),
        "destination-less FlowSpec rules are prefixless and must not match \
         default-prefix deny terms"
    );
    assert_eq!(update.flowspec_withdraw.len(), 0);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-291 companion: a `FlowSpec` rule that DOES carry a destination
/// prefix still evaluates it against prefix-based export terms.
#[tokio::test]
async fn flowspec_export_prefix_term_still_matches_real_destination_prefix() {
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
        // Denies the fixture rule's real destination prefix.
        export_policy: Some(deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(192, 0, 2, 0),
            24,
        ))])),
        sendable_families: ipv4_flowspec_sendable(),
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

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    // Destination 192.0.2.0/24 — must be denied by the export term.
    let denied = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
    // Destination-less — must pass through to the default Permit.
    let permitted = make_destless_flowspec_route(Afi::Ipv4, Ipv4Addr::new(10, 0, 0, 1), 6);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![denied, permitted.clone()],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let update = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(
        update.flowspec_announce.len(),
        1,
        "the rule whose real destination prefix matches the deny term must \
         be suppressed"
    );
    assert_eq!(update.flowspec_announce[0].rule, permitted.rule);
    assert_eq!(update.flowspec_withdraw.len(), 0);

    drop(tx);
    handle.await.unwrap();
}

/// A `FlowSpec` rule distinct from the shared `make_flowspec_route` fixture
/// rule, so one source peer can hold two Adj-RIB-In entries.
fn make_flowspec_route_alt(peer: Ipv4Addr) -> FlowSpecRoute {
    let mut route = make_flowspec_route(peer);
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
    )];
    route
}

/// A second GR entry while `FlowSpec` routes are still stale deletes them
/// (RFC 4724 §4.1: no retention across consecutive restarts).
#[tokio::test]
async fn flowspec_gr_consecutive_restart_deletes_stale_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1))],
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
        gr_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    };
    tx.send(gr_entry()).await.unwrap();
    let stale = query_flowspec_routes(&tx).await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].is_stale);

    tx.send(gr_entry()).await.unwrap();
    assert!(
        query_flowspec_routes(&tx).await.is_empty(),
        "a rule still stale at the next restart must be deleted, not re-marked"
    );

    drop(tx);
    handle.await.unwrap();
}

/// RFC 4724 §4.1: a `FlowSpec` rule still marked stale at End-of-RIB was
/// not re-advertised during the restart window and must be removed; the
/// re-advertised rule survives with its stale flag cleared.
#[tokio::test]
async fn flowspec_gr_eor_sweeps_non_readvertised() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
    let dropped = make_flowspec_route_alt(Ipv4Addr::new(10, 0, 0, 1));
    let kept_rule = kept.rule.clone();

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![kept.clone(), dropped],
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
        gr_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    let stale = query_flowspec_routes(&tx).await;
    assert_eq!(stale.len(), 2);
    assert!(stale.iter().all(|r| r.is_stale));

    // Only `kept` is re-advertised before End-of-RIB.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![kept],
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
        safi: Safi::FlowSpec,
    })
    .await
    .unwrap();

    let after_eor = query_flowspec_routes(&tx).await;
    assert_eq!(
        after_eor.len(),
        1,
        "the non-readvertised stale FlowSpec rule must be removed at End-of-RIB"
    );
    assert_eq!(after_eor[0].rule, kept_rule);
    assert!(!after_eor[0].is_stale, "EoR must clear the stale flag");

    drop(tx);
    handle.await.unwrap();
}

/// RFC 4724 §4.1 via RFC 9494 §4.2: a `FlowSpec` rule still LLGR-stale at
/// End-of-RIB was not re-advertised during the LLGR window and must be
/// removed; the re-advertised rule survives with flags cleared.
#[tokio::test]
async fn flowspec_llgr_eor_sweeps_non_readvertised() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
    let dropped = make_flowspec_route_alt(Ipv4Addr::new(10, 0, 0, 1));
    let kept_rule = kept.rule.clone();
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![kept.clone(), dropped],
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
        gr_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::FlowSpec,
            forwarding_preserved: true,
            stale_time: 3600,
        }],
        llgr_stale_time: 3600,
    })
    .await
    .unwrap();
    let stale = query_flowspec_routes(&tx).await;
    assert!(stale.iter().all(|r| r.is_stale));

    // Advance past GR timer → LLGR phase
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let promoted = query_flowspec_routes(&tx).await;
    assert!(promoted.iter().all(|r| r.is_llgr_stale));

    // Only `kept` is re-advertised before End-of-RIB.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![kept],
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
        safi: Safi::FlowSpec,
    })
    .await
    .unwrap();

    let after_eor = query_flowspec_routes(&tx).await;
    assert_eq!(
        after_eor.len(),
        1,
        "the non-readvertised LLGR-stale FlowSpec rule must be removed at End-of-RIB"
    );
    assert_eq!(after_eor[0].rule, kept_rule);
    assert!(!after_eor[0].is_llgr_stale, "EoR must clear the LLGR flag");
    assert!(!after_eor[0].is_stale);

    drop(tx);
    handle.await.unwrap();
}

fn with_flowspec_communities(mut route: FlowSpecRoute, communities: Vec<u32>) -> FlowSpecRoute {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.retain(|attr| !matches!(attr, PathAttribute::Communities(_)));
    });
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(communities));
    });
    route
}

pub(super) fn flowspec_policy_statement(
    marker: u32,
    modifications: rustbgpd_policy::RouteModifications,
) -> rustbgpd_policy::PolicyStatement {
    rustbgpd_policy::PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: rustbgpd_policy::PolicyAction::Permit,
        match_community: vec![rustbgpd_policy::CommunityMatch::Standard { value: marker }],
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
        modifications,
    }
}

async fn replace_flowspec_routes(
    tx: &mpsc::Sender<RibUpdate>,
    source: PeerId,
    routes: Vec<FlowSpecRoute>,
) {
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: routes,
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_flowspec_routes(tx).await;
}

async fn flowspec_export_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    is_ebgp: bool,
    interpret_rfc1997: bool,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(32);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997,
        session_id: 0,
        peer,
        peer_asn: if is_ebgp { 65100 } else { 65000 },
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy,
        sendable_families: ipv4_flowspec_sendable(),
        is_ebgp,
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
    out_rx
}

/// Source `NO_ADVERTISE` outranks a policy that removes it. Suppression stays
/// silent until an exact prior `(AFI, rule)` advertisement must be withdrawn.
///
/// Break-to-red: deleting the source guard announces the first route; removing
/// the Adj-RIB-Out membership check emits a first-seen withdrawal; using only
/// rule identity withdraws the same-looking IPv6 route; wrong-rule or broadened
/// withdrawal churns the sibling; sticky suppression blocks recovery.
#[tokio::test]
async fn flowspec_source_no_advertise_precedes_removal_policy() {
    let mut removal = rustbgpd_policy::RouteModifications::default();
    removal
        .communities_remove
        .push(rustbgpd_wire::COMMUNITY_NO_ADVERTISE);
    let policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![flowspec_policy_statement(
            rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
            removal,
        )],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }]);
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let source_addr = Ipv4Addr::new(198, 51, 100, 41);
    let source = peer_v4(source_addr);
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 41));
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: Some(policy),
        sendable_families: vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)],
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

    let victim = make_destless_flowspec_route(Afi::Ipv4, source_addr, 6);
    let victim_key = victim.selection_key();
    let first_scoped =
        with_flowspec_communities(victim.clone(), vec![rustbgpd_wire::COMMUNITY_NO_ADVERTISE]);
    replace_flowspec_routes(&tx, source, vec![first_scoped.clone()]).await;
    assert!(
        out_rx.try_recv().is_err(),
        "first-seen scoped rule is silent"
    );

    let mut changed_scoped = first_scoped;
    AttrSet::edit(&mut changed_scoped.attributes, |attrs| {
        attrs.push(PathAttribute::Med(41));
    });
    replace_flowspec_routes(&tx, source, vec![changed_scoped]).await;
    assert!(
        out_rx.try_recv().is_err(),
        "changed-attribute scoped rule remains silent"
    );

    let sibling = make_destless_flowspec_route(Afi::Ipv4, source_addr, 17);
    let sibling_key = sibling.selection_key();
    let mut other_afi = victim.clone();
    other_afi.afi = Afi::Ipv6;
    let other_afi_key = other_afi.selection_key();
    replace_flowspec_routes(&tx, source, vec![victim.clone(), sibling, other_afi]).await;
    let plain = out_rx
        .try_recv()
        .map(delivered)
        .expect("plain rules advertise");
    assert_eq!(plain.flowspec_announce.len(), 3);
    assert_eq!(plain.flowspec_withdraw.len(), 0);
    for key in [&victim_key, &sibling_key, &other_afi_key] {
        assert!(
            plain
                .flowspec_announce
                .iter()
                .any(|route| route.selection_key() == *key)
        );
    }

    let scoped_replacement =
        with_flowspec_communities(victim.clone(), vec![rustbgpd_wire::COMMUNITY_NO_ADVERTISE]);
    replace_flowspec_routes(&tx, source, vec![scoped_replacement]).await;
    let withdrawn = out_rx
        .try_recv()
        .map(delivered)
        .expect("source restriction withdraws exact prior rule");
    assert!(withdrawn.flowspec_announce.is_empty());
    assert_eq!(withdrawn.flowspec_withdraw, vec![victim_key.clone()]);

    let recovered = with_flowspec_communities(victim, vec![(65000u32 << 16) | 0x01BD]);
    replace_flowspec_routes(&tx, source, vec![recovered]).await;
    let recovery = out_rx.try_recv().expect("plain rule recovers");
    assert_eq!(recovery.flowspec_announce.len(), 1);
    assert_eq!(recovery.flowspec_announce[0].selection_key(), victim_key);
    assert_eq!(recovery.flowspec_withdraw.len(), 0);
    assert!(
        out_rx.try_recv().is_err(),
        "sibling and IPv6 rule do not churn"
    );

    drop(tx);
    handle.await.unwrap();
}

/// `FlowSpec` honors source-route `NO_EXPORT_SUBCONFED` only for eBGP peers
/// that enable RFC 1997 interpretation. The source gate precedes policy,
/// while a policy-added `NO_EXPORT` remains part of the delivered rule.
///
/// Break-to-red: deleting the `FlowSpec` source predicate announces the tagged
/// rule to the honor peer instead of withdrawing its exact `(AFI, rule)` key;
/// moving it after policy lets the removal policy bypass it; checking every
/// peer suppresses the transparent and iBGP announcements; checking the
/// post-policy rule suppresses the policy-added announcement.
#[tokio::test]
async fn flowspec_no_export_honors_neighbor_mode_and_source_precedence() {
    let mut remove_subconfed = rustbgpd_policy::RouteModifications::default();
    remove_subconfed
        .communities_remove
        .push(rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED);
    let removal_policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![flowspec_policy_statement(
            rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED,
            remove_subconfed,
        )],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }]);
    let marker = (65000u32 << 16) | 0x01D3;
    let mut add_no_export = rustbgpd_policy::RouteModifications::default();
    add_no_export
        .communities_add
        .push(rustbgpd_wire::COMMUNITY_NO_EXPORT);
    let add_policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![flowspec_policy_statement(marker, add_no_export)],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }]);

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let honor = PeerId::from_addr("192.0.2.120".parse().unwrap());
    let transparent = PeerId::from_addr("192.0.2.121".parse().unwrap());
    let internal = PeerId::from_addr("192.0.2.122".parse().unwrap());
    let policy_adder = PeerId::from_addr("192.0.2.123".parse().unwrap());
    let mut honor_rx = flowspec_export_peer_up(&tx, honor, true, true, Some(removal_policy)).await;
    let mut transparent_rx = flowspec_export_peer_up(&tx, transparent, true, false, None).await;
    let mut internal_rx = flowspec_export_peer_up(&tx, internal, false, true, None).await;
    let mut adder_rx =
        flowspec_export_peer_up(&tx, policy_adder, true, true, Some(add_policy)).await;

    let source_addr = Ipv4Addr::new(198, 51, 100, 120);
    let source = peer_v4(source_addr);
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let policy_added_route = with_flowspec_communities(
        make_destless_flowspec_route(Afi::Ipv4, source_addr, 47),
        vec![marker],
    );
    let added_key = policy_added_route.selection_key();
    let primary = make_destless_flowspec_route(Afi::Ipv4, source_addr, 6);
    let primary_key = primary.selection_key();
    let sibling = make_destless_flowspec_route(Afi::Ipv4, source_addr, 17);
    let sibling_key = sibling.selection_key();
    replace_flowspec_routes(
        &tx,
        source,
        vec![policy_added_route, primary.clone(), sibling],
    )
    .await;

    for out_rx in [&mut honor_rx, &mut transparent_rx, &mut internal_rx] {
        let update = out_rx.try_recv().expect("plain FlowSpec rules advertise");
        assert_eq!(update.flowspec_announce.len(), 3);
        assert_eq!(update.flowspec_withdraw.len(), 0);
    }
    let added_update = adder_rx
        .try_recv()
        .expect("policy-added NO_EXPORT FlowSpec rule is delivered");
    let added_rule = added_update
        .flowspec_announce
        .iter()
        .find(|route| route.selection_key() == added_key)
        .expect("marker rule is present in the policy-modified update");
    assert!(
        added_rule
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_NO_EXPORT),
        "policy-added NO_EXPORT must remain on the delivered FlowSpec rule"
    );

    replace_flowspec_routes(
        &tx,
        source,
        vec![with_flowspec_communities(
            primary,
            vec![rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED],
        )],
    )
    .await;

    let honor_update = honor_rx
        .try_recv()
        .expect("honor-mode eBGP peer receives exact withdrawal");
    assert!(honor_update.flowspec_announce.is_empty());
    assert_eq!(honor_update.flowspec_withdraw, vec![primary_key.clone()]);
    for out_rx in [&mut transparent_rx, &mut internal_rx] {
        let update = out_rx
            .try_recv()
            .expect("transparent and iBGP peers retain the tagged rule");
        assert_eq!(update.flowspec_announce.len(), 1);
        assert_eq!(update.flowspec_announce[0].selection_key(), primary_key);
        assert_eq!(update.flowspec_withdraw.len(), 0);
    }
    assert!(honor_rx.try_recv().is_err(), "sibling must not churn");
    assert_ne!(primary_key, sibling_key, "fixture keys must be distinct");

    drop(tx);
    handle.await.unwrap();
}

/// Export modifications apply to `FlowSpec` except `set_next_hop`, and a
/// policy-added `NO_ADVERTISE` suppresses or withdraws only the exact prior.
///
/// Break-to-red: deleting modification application loses every rewritten
/// attribute; deleting the post-policy guard announces scoped rules; removing
/// the membership check emits a first-seen withdrawal; passing `set_next_hop`
/// to the shared helper inserts legacy `NEXT_HOP`; wrong/broad withdrawal churns
/// the sibling; sticky suppression blocks both recovery announcements.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one actor sequence proves modification, suppression, withdrawal, and recovery semantics"
)]
async fn flowspec_policy_modifications_suppress_and_recover_without_next_hop() {
    let suppress_marker = (65000u32 << 16) | 0x01BD;
    let permit_marker = (65000u32 << 16) | 0x01BE;
    let added_standard = (65000u32 << 16) | 0x01BF;
    let added_large = rustbgpd_wire::LargeCommunity::new(65000, 4, 45);
    let modifications = rustbgpd_policy::RouteModifications {
        set_local_pref: Some(275),
        set_med: Some(44),
        set_next_hop: Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V4(
            Ipv4Addr::new(203, 0, 113, 44),
        ))),
        communities_add: vec![added_standard],
        large_communities_add: vec![added_large],
        as_path_prepend: vec![rustbgpd_policy::AsPathPrepend::asn(64512, 2)],
        ..rustbgpd_policy::RouteModifications::default()
    };
    let mut suppress_modifications = modifications.clone();
    suppress_modifications
        .communities_add
        .push(rustbgpd_wire::COMMUNITY_NO_ADVERTISE);
    let policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![
            flowspec_policy_statement(suppress_marker, suppress_modifications),
            flowspec_policy_statement(permit_marker, modifications),
        ],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }]);

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let source_addr = Ipv4Addr::new(198, 51, 100, 42);
    let source = peer_v4(source_addr);
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 42));
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: Some(policy),
        sendable_families: ipv4_flowspec_sendable(),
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

    let mut victim = make_flowspec_route(source_addr);
    AttrSet::edit(&mut victim.attributes, |attrs| {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001])],
        }));
    });
    let victim_key = victim.selection_key();
    let sibling = make_flowspec_route_alt(source_addr);
    let sibling_key = sibling.selection_key();
    let scoped = with_flowspec_communities(victim.clone(), vec![suppress_marker]);
    replace_flowspec_routes(&tx, source, vec![scoped.clone(), sibling]).await;
    let first = out_rx.try_recv().expect("unscoped sibling advertises");
    assert_eq!(first.flowspec_announce.len(), 1);
    assert_eq!(first.flowspec_announce[0].selection_key(), sibling_key);
    assert_eq!(first.flowspec_withdraw.len(), 0);

    let mut changed_scoped = scoped;
    AttrSet::edit(&mut changed_scoped.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(999));
    });
    replace_flowspec_routes(&tx, source, vec![changed_scoped]).await;
    assert!(
        out_rx.try_recv().is_err(),
        "changed-attribute policy-scoped rule remains silent"
    );

    let assert_modified = |route: &FlowSpecRoute| {
        assert_eq!(route.local_pref_attr(), Some(275));
        assert_eq!(route.med_attr(), Some(44));
        assert!(route.communities().contains(&added_standard));
        assert!(route.large_communities().contains(&added_large));
        assert_eq!(
            route.as_path().unwrap().segments,
            vec![AsPathSegment::AsSequence(vec![64512, 64512, 65001])]
        );
        assert!(
            route
                .attributes
                .iter()
                .all(|attr| !matches!(attr, PathAttribute::NextHop(_))),
            "FlowSpec must not acquire legacy NEXT_HOP"
        );
    };

    let permitted = with_flowspec_communities(victim.clone(), vec![permit_marker]);
    replace_flowspec_routes(&tx, source, vec![permitted]).await;
    let recovery = out_rx.try_recv().expect("permitted rule recovers");
    assert_eq!(recovery.flowspec_announce.len(), 1);
    assert_eq!(recovery.flowspec_announce[0].selection_key(), victim_key);
    assert_modified(&recovery.flowspec_announce[0]);

    let rescoped = with_flowspec_communities(victim.clone(), vec![suppress_marker]);
    replace_flowspec_routes(&tx, source, vec![rescoped.clone()]).await;
    let withdrawn = out_rx
        .try_recv()
        .expect("post-policy restriction withdraws exact prior rule");
    assert!(withdrawn.flowspec_announce.is_empty());
    assert_eq!(withdrawn.flowspec_withdraw, vec![victim_key.clone()]);

    let mut changed_again = rescoped;
    AttrSet::edit(&mut changed_again.attributes, |attrs| {
        attrs.push(PathAttribute::Med(999));
    });
    replace_flowspec_routes(&tx, source, vec![changed_again]).await;
    assert!(
        out_rx.try_recv().is_err(),
        "repeated suppression stays silent"
    );

    let recovered_again = with_flowspec_communities(victim, vec![permit_marker]);
    replace_flowspec_routes(&tx, source, vec![recovered_again]).await;
    let final_recovery = out_rx.try_recv().expect("rule recovers again");
    assert_eq!(final_recovery.flowspec_announce.len(), 1);
    assert_eq!(
        final_recovery.flowspec_announce[0].selection_key(),
        victim_key
    );
    assert_modified(&final_recovery.flowspec_announce[0]);
    assert_eq!(final_recovery.flowspec_withdraw.len(), 0);
    assert!(out_rx.try_recv().is_err(), "sibling rule does not churn");

    drop(tx);
    handle.await.unwrap();
}

async fn inject_local_flowspec(
    tx: &mpsc::Sender<RibUpdate>,
    route: FlowSpecRoute,
) -> crate::update::InjectOutcome {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::InjectFlowSpec {
        route,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap()
}

fn local_flowspec_route(communities: Vec<u32>) -> FlowSpecRoute {
    let mut route =
        with_flowspec_communities(make_flowspec_route(Ipv4Addr::UNSPECIFIED), communities);
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    route
}

#[tokio::test]
async fn local_flowspec_gauge_tracks_injected_intent() {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let first = local_flowspec_route(vec![]);
    let mut second = first.clone();
    second.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
    )];

    // A received route wins for the first rule. Local intent must still count.
    let source = Ipv4Addr::new(198, 51, 100, 51);
    let mut received = make_flowspec_route(source);
    AttrSet::edit(&mut received.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
    });
    let peer = peer_v4(source);
    manager
        .ribs
        .entry(peer)
        .or_insert_with(|| AdjRibIn::new(peer))
        .insert_flowspec(received);

    for (route, expected) in [(first.clone(), 1), (second.clone(), 2), (first.clone(), 2)] {
        let (reply, response) = oneshot::channel();
        manager.handle_inject_flowspec(route, reply);
        response.await.unwrap().unwrap();
        assert_flowspec_gauge(&manager, LOCAL_PEER, expected);
    }
    assert_eq!(
        manager
            .loc_rib
            .get_flowspec(&first.selection_key())
            .unwrap()
            .peer,
        peer
    );

    for (key, expected) in [(first.selection_key(), 1), (second.selection_key(), 0)] {
        let (reply, response) = oneshot::channel();
        manager.handle_withdraw_flowspec(key, false, "", false, None, reply);
        assert!(response.await.unwrap().unwrap().removed);
        assert_flowspec_gauge(&manager, LOCAL_PEER, expected);
    }
    for allow_missing in [true, false] {
        let (reply, response) = oneshot::channel();
        manager.handle_withdraw_flowspec(
            first.selection_key(),
            allow_missing,
            "",
            false,
            None,
            reply,
        );
        let outcome = response.await.unwrap();
        if allow_missing {
            assert!(!outcome.unwrap().removed);
        } else {
            assert!(outcome.is_err());
        }
        assert_flowspec_gauge(&manager, LOCAL_PEER, 0);
    }
}

/// Local injection outcomes come from the local Adj-RIB-In and match what
/// reaches the wire: an identical re-add is `Unchanged` and sends nothing, a
/// payload change is `Replaced` and re-announces, and while a received rule
/// out-selects the local one, a local change is still `Replaced` even though
/// Loc-RIB and the wire do not move.
///
/// Break-to-red: deciding the outcome from Loc-RIB instead of the local
/// Adj-RIB-In reports the masked identical re-add as `Replaced`; comparing
/// `received_at` reports every identical re-add as `Replaced`.
#[tokio::test]
async fn local_flowspec_inject_outcome_tracks_local_adj_rib_in() {
    use crate::update::InjectOutcome;

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 51));
    let mut out_rx = flowspec_export_peer_up(&tx, target, true, true, None).await;

    let first = local_flowspec_route(vec![(65000 << 16) | 1]);
    let key = first.selection_key();
    assert_eq!(
        inject_local_flowspec(&tx, first.clone()).await,
        InjectOutcome::Created
    );
    let update = out_rx.try_recv().expect("created rule announces");
    assert_eq!(update.flowspec_announce.len(), 1);
    assert_eq!(update.flowspec_announce[0].selection_key(), key);

    let mut again = first.clone();
    again.received_at = Instant::now();
    assert_eq!(
        inject_local_flowspec(&tx, again).await,
        InjectOutcome::Unchanged
    );
    assert!(out_rx.try_recv().is_err(), "identical re-add stays silent");

    let changed = local_flowspec_route(vec![(65000 << 16) | 2]);
    assert_eq!(
        inject_local_flowspec(&tx, changed.clone()).await,
        InjectOutcome::Replaced
    );
    let update = out_rx.try_recv().expect("replacement re-announces");
    assert_eq!(update.flowspec_announce.len(), 1);
    assert_eq!(
        update.flowspec_announce[0].communities(),
        changed.communities()
    );

    // A received rule with the same key and a higher LOCAL_PREF wins.
    let source = Ipv4Addr::new(198, 51, 100, 51);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let mut received = make_flowspec_route(source);
    AttrSet::edit(&mut received.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
    });
    replace_flowspec_routes(&tx, peer_v4(source), vec![received]).await;
    let update = out_rx.try_recv().expect("received rule takes over");
    assert_eq!(update.flowspec_announce.len(), 1);
    assert_eq!(update.flowspec_announce[0].peer, peer_v4(source));

    let masked = local_flowspec_route(vec![(65000 << 16) | 3]);
    assert_eq!(
        inject_local_flowspec(&tx, masked.clone()).await,
        InjectOutcome::Replaced
    );
    assert!(
        out_rx.try_recv().is_err(),
        "masked replacement stays silent"
    );
    assert_eq!(
        inject_local_flowspec(&tx, masked).await,
        InjectOutcome::Unchanged
    );
    assert!(out_rx.try_recv().is_err());
    let best = query_flowspec_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_v4(source));

    drop(tx);
    handle.await.unwrap();
}

/// Drive one rule through duplicates from several peers, an Add-Path
/// sibling, a local rule, and withdrawals of the best and of a non-best
/// path. After each step the candidates selection reads must be the rows a
/// filter of every stored `FlowSpec` row yields, in the same order, and the
/// selected path and the downstream update must be the expected ones.
#[expect(
    clippy::too_many_lines,
    reason = "one rule's whole candidate history is checked step by step against the same full scan"
)]
fn flowspec_selection_reads_the_full_scan_candidates(
    rd: Option<rustbgpd_wire::RouteDistinguisher>,
    validation: bool,
) {
    let [a, b, c] = [1, 2, 3].map(|octet| Ipv4Addr::new(10, 0, 0, octet));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 100));
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    if validation {
        manager = manager.with_flowspec_validation(65000);
    }
    for source in [a, b, c] {
        register_test_peer(&mut manager, peer_v4(source), 0);
    }
    let (out_tx, mut out_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::Ipv4, Safi::FlowSpecVpn),
        ],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });

    let path = |source: Ipv4Addr, protocol: u8, path_id: u32, local_pref: u32| {
        let mut route = make_destless_flowspec_route(Afi::Ipv4, source, protocol);
        route.rd = rd;
        route.path_id = path_id;
        route.attributes = AttrSet::new(vec![PathAttribute::LocalPref(local_pref)]);
        route
    };
    let key = path(a, 6, 0, 0).selection_key();
    let other = path(a, 17, 0, 0).selection_key();
    let receive = |manager: &mut RibManager,
                   source: Ipv4Addr,
                   announced: Vec<FlowSpecRoute>,
                   withdrawn: Vec<crate::route::FlowSpecKey>| {
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: announced,
            flowspec_withdrawn: withdrawn,
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
    };
    // After a step: the selected `(peer, path ID)` of `key`, and the paths
    // of `key` announced downstream by that step.
    let mut check =
        |manager: &RibManager, step: &str, best: (PeerId, u32), sent: &[(PeerId, u32)]| {
            for key in [&key, &other] {
                let read = manager.flowspec_validation.selection_candidates(
                    key,
                    &manager.ribs,
                    &mut None,
                    &manager.loc_rib,
                    &|| {},
                );
                let scanned: Vec<&FlowSpecRoute> = manager
                    .ribs
                    .values()
                    .flat_map(crate::adj_rib_in::AdjRibIn::iter_flowspec)
                    .filter(|route| route.selection_key() == *key)
                    .collect();
                assert_eq!(read.len(), scanned.len(), "{step}: candidate count");
                assert!(
                    read.iter().zip(&scanned).all(|(a, b)| std::ptr::eq(*a, *b)),
                    "{step}: candidate rows or their order differ from the full scan"
                );
            }
            let selected = manager.loc_rib.get_flowspec(&key).unwrap();
            assert_eq!((selected.peer, selected.path_id), best, "{step}: best");
            let updates: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok()).collect();
            let announced: Vec<_> = updates
                .iter()
                .flat_map(|update| &update.flowspec_announce)
                .filter(|route| route.selection_key() == key)
                .map(|route| (route.peer, route.path_id, route.local_pref()))
                .collect();
            let expected: Vec<_> = sent
                .iter()
                .map(|&(peer, path_id)| (peer, path_id, selected.local_pref()))
                .collect();
            assert_eq!(announced, expected, "{step}: announced downstream");
            assert!(
                updates
                    .iter()
                    .all(|update| update.flowspec_withdraw.is_empty()),
                "{step}: withdrawn downstream"
            );
        };
    let [pa, pb, pc] = [a, b, c].map(peer_v4);

    // Unrelated rows: another rule from two peers, and the same components
    // in the other scope.
    let mut twin = path(a, 6, 0, 500);
    twin.rd = match rd {
        Some(_) => None,
        None => Some(rustbgpd_wire::RouteDistinguisher([
            0, 0, 0xfb, 0xf4, 0, 0, 0, 40,
        ])),
    };
    receive(
        &mut manager,
        a,
        vec![path(a, 17, 0, 100), twin, path(a, 6, 0, 100)],
        vec![],
    );
    receive(&mut manager, c, vec![path(c, 17, 0, 100)], vec![]);
    check(&manager, "first path", (pa, 0), &[(pa, 0)]);
    receive(&mut manager, b, vec![path(b, 6, 0, 200)], vec![]);
    check(&manager, "better duplicate", (pb, 0), &[(pb, 0)]);
    receive(&mut manager, c, vec![path(c, 6, 0, 150)], vec![]);
    check(&manager, "worse duplicate", (pb, 0), &[]);
    receive(&mut manager, a, vec![], vec![key.clone()]);
    check(&manager, "non-best withdrawn", (pb, 0), &[]);
    receive(&mut manager, b, vec![], vec![key.clone()]);
    check(&manager, "best withdrawn", (pc, 0), &[(pc, 0)]);
    receive(&mut manager, a, vec![path(a, 6, 7, 120)], vec![]);
    check(&manager, "worse Add-Path sibling", (pc, 0), &[]);
    receive(&mut manager, a, vec![path(a, 6, 0, 300)], vec![]);
    check(&manager, "best beside its sibling", (pa, 0), &[(pa, 0)]);
    receive(&mut manager, a, vec![], vec![key.clone()]);
    check(
        &manager,
        "best withdrawn beside its sibling",
        (pc, 0),
        &[(pc, 0)],
    );

    let mut local = path(Ipv4Addr::UNSPECIFIED, 6, 0, 400);
    local.peer = LOCAL_PEER;
    local.origin_type = crate::route::RouteOrigin::Local;
    local.peer_router_id = Ipv4Addr::UNSPECIFIED;
    let (reply, mut inject_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectFlowSpec {
        route: local,
        reply,
    });
    inject_rx.try_recv().unwrap().unwrap();
    check(&manager, "local rule", (LOCAL_PEER, 0), &[(LOCAL_PEER, 0)]);
    let (reply, mut withdraw_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawFlowSpec {
        key: key.clone(),
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(withdraw_rx.try_recv().unwrap().unwrap().removed);
    check(&manager, "local rule withdrawn", (pc, 0), &[(pc, 0)]);
    // Only the Add-Path sibling is left: a lookup of path ID 0 alone would
    // withdraw the rule downstream here.
    receive(&mut manager, c, vec![], vec![key.clone()]);
    check(&manager, "only the sibling left", (pa, 7), &[(pa, 7)]);

    // The other rule loses both of its paths and is withdrawn downstream.
    receive(&mut manager, a, vec![], vec![other.clone()]);
    receive(&mut manager, c, vec![], vec![other.clone()]);
    assert!(manager.loc_rib.get_flowspec(&other).is_none());
    let withdrawn: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok())
        .flat_map(|update| update.flowspec_withdraw)
        .collect();
    assert_eq!(withdrawn, [other]);
}

#[test]
fn flowspec_selection_reads_the_full_scan_candidates_global() {
    flowspec_selection_reads_the_full_scan_candidates(None, false);
}

#[test]
fn flowspec_selection_reads_the_full_scan_candidates_vpn() {
    let rd = rustbgpd_wire::RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 41]);
    flowspec_selection_reads_the_full_scan_candidates(Some(rd), false);
    flowspec_selection_reads_the_full_scan_candidates(Some(rd), true);
}

/// Destination-less rules (one per protocol in `protocols`) from `source`,
/// all carrying one shared attribute set.
fn shared_flowspec_rules(
    source: Ipv4Addr,
    protocols: std::ops::Range<u8>,
    attrs: &Arc<AttrSet>,
) -> Vec<FlowSpecRoute> {
    protocols
        .map(|protocol| {
            let mut route = make_destless_flowspec_route(Afi::Ipv4, source, protocol);
            route.attributes = Arc::clone(attrs);
            route
        })
        .collect()
}

fn receive_flowspec(manager: &mut RibManager, source: PeerId, routes: Vec<FlowSpecRoute>) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: routes,
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn check_flowspec_source_split_horizon(rr: bool) {
    let (_tx, rx) = mpsc::channel(64);
    let cluster = rr.then_some(Ipv4Addr::new(10, 0, 0, 254));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new());
    let [a, b] = [1, 2].map(|n| Ipv4Addr::new(10, 0, 0, n));
    let [mut to_a, mut to_b] = [a, b].map(|addr| {
        let (tx, mut rx) = mpsc::channel(8);
        let mut up = registration_with_sender(peer_v4(addr), 0, tx);
        let RibUpdate::PeerUp {
            sendable_families,
            is_ebgp,
            route_reflector_client,
            peer_router_id,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = ipv4_flowspec_sendable();
        *is_ebgp = !rr;
        *route_reflector_client = rr;
        *peer_router_id = addr;
        manager.handle_update(up);
        assert_eq!(rx.try_recv().unwrap().end_of_rib, ipv4_flowspec_sendable());
        rx
    });
    let [mut first, mut second] = [a, b].map(make_flowspec_route);
    if rr {
        first.origin_type = crate::route::RouteOrigin::Ibgp;
        second.origin_type = crate::route::RouteOrigin::Ibgp;
    }
    let key = first.selection_key();
    let (a, b) = (peer_v4(a), peer_v4(b));
    receive_flowspec(&mut manager, a, vec![first]);
    assert_eq!(to_b.try_recv().unwrap().flowspec_announce[0].peer, a);
    assert!(manager.adj_ribs_out[&a].get_flowspec(&key).is_none());
    assert!(matches!(
        to_a.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let best = manager.loc_rib.get_flowspec(&key).unwrap();
    assert_eq!(
        manager.explain_flowspec_export(a, best).unwrap_err().code,
        "split_horizon"
    );
    manager.send_route_refresh_response(a, Afi::Ipv4, Safi::FlowSpec);
    let refresh = to_a.try_recv().unwrap();
    assert_eq!(refresh.end_of_rib, ipv4_flowspec_sendable());
    assert_eq!(refresh.flowspec_announce.len(), 0);

    // When the winner changes, withdraw the former winner from its new source.
    second.attributes = AttrSet::new(vec![PathAttribute::LocalPref(200)]);
    receive_flowspec(&mut manager, b, vec![second]);
    assert_eq!(to_a.try_recv().unwrap().flowspec_announce[0].peer, b);
    assert_eq!(to_b.try_recv().unwrap().flowspec_withdraw, vec![key]);
}

#[test]
fn flowspec_source_split_horizon_rr_clients() {
    check_flowspec_source_split_horizon(true);
}

#[test]
fn flowspec_source_split_horizon_ebgp() {
    check_flowspec_source_split_horizon(false);
}

const EXPORT_ADDED: u32 = 0xFDE9_0063; // 65001:99

/// A manager with a registered `FlowSpec` source and `targets` whose export
/// policy adds [`EXPORT_ADDED`] to every rule. The outbound receivers must
/// stay alive for commits to land in the Adj-RIB-Out.
fn flowspec_export_fixture(
    source: PeerId,
    targets: &[PeerId],
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, source, 0);
    let mut outbound = Vec::new();
    for &target in targets {
        let (out_tx, out_rx) = mpsc::channel(64);
        outbound.push(out_rx);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer: target,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: Some(rustbgpd_policy::PolicyChain::new(vec![
                rustbgpd_policy::Policy {
                    entries: vec![rustbgpd_policy::PolicyStatement {
                        match_community: vec![],
                        ..flowspec_policy_statement(
                            0,
                            rustbgpd_policy::RouteModifications {
                                communities_add: vec![EXPORT_ADDED],
                                ..Default::default()
                            },
                        )
                    }],
                    default_action: rustbgpd_policy::PolicyAction::Permit,
                },
            ])),
            sendable_families: ipv4_flowspec_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
    }
    (manager, outbound)
}

/// `FlowSpec` export explain discards the statement trace, so it must not
/// build one.
#[test]
fn flowspec_export_explain_builds_no_statement_trace() {
    use crate::manager::distribution::{export_trace_builds, reset_export_trace_builds};

    let source = Ipv4Addr::new(10, 0, 0, 1);
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, _outbound) = flowspec_export_fixture(peer_v4(source), &[target]);
    let route = make_flowspec_route(source);
    let key = route.selection_key();
    receive_flowspec(&mut manager, peer_v4(source), vec![route]);
    let best = manager.loc_rib.get_flowspec(&key).unwrap();
    reset_export_trace_builds();
    manager.explain_flowspec_export(target, best).unwrap();
    assert_eq!(export_trace_builds(), 0);
}

/// Export policy that modifies every rule toward several peers keeps one
/// modified attribute set per source set, shared across rules and peers,
/// instead of one copy per (rule, peer). A second source set with the same
/// modification gets its own modified set: the memo keys on the source.
#[test]
fn flowspec_export_modification_shares_one_set_across_rules_and_peers() {
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let targets = [2, 3].map(|octet| peer_v4(Ipv4Addr::new(10, 0, 0, octet)));
    let (mut manager, _outbound) = flowspec_export_fixture(peer_v4(source), &targets);
    let first = AttrSet::new(vec![PathAttribute::Communities(vec![1, 2, 3])]);
    let second = AttrSet::new(vec![PathAttribute::Communities(vec![4, 5, 6])]);
    let mut routes = shared_flowspec_rules(source, 0..16, &first);
    routes.extend(shared_flowspec_rules(source, 16..24, &second));
    receive_flowspec(&mut manager, peer_v4(source), routes);

    let exported: Vec<&Arc<AttrSet>> = targets
        .iter()
        .flat_map(|target| manager.adj_ribs_out[target].iter_flowspec())
        .map(|route| &route.attributes)
        .collect();
    assert_eq!(exported.len(), 48);
    let from = |marker: u32| -> Vec<&Arc<AttrSet>> {
        exported
            .iter()
            .copied()
            .filter(|set| {
                set.iter()
                    .find_map(PathAttribute::communities)
                    .is_some_and(|values| values.contains(&marker))
            })
            .collect()
    };
    let (from_first, from_second) = (from(1), from(4));
    assert_eq!((from_first.len(), from_second.len()), (32, 16));
    for (sets, source_set) in [(&from_first, &first), (&from_second, &second)] {
        assert!(
            sets[0]
                .iter()
                .find_map(PathAttribute::communities)
                .is_some_and(|values| values.contains(&EXPORT_ADDED))
        );
        assert!(!Arc::ptr_eq(sets[0], source_set));
        assert!(
            sets.iter().all(|set| Arc::ptr_eq(set, sets[0])),
            "one modified set across every rule and peer of one source set"
        );
    }
    assert!(
        !Arc::ptr_eq(from_first[0], from_second[0]),
        "different source sets never share a modified set"
    );
}

/// A `FlowSpec` route-refresh replay with a modifying export policy memoizes
/// one entry per distinct source set, and retires that memo with a readiness
/// checkpoint per entry.
#[test]
fn flowspec_refresh_retires_its_export_memo_per_entry() {
    const RULES: u8 = 12;
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (mut manager, _outbound) = flowspec_export_fixture(peer_v4(source), &[target]);
    let routes = (0..RULES)
        .flat_map(|protocol| {
            let attrs = AttrSet::new(vec![PathAttribute::Communities(vec![u32::from(protocol)])]);
            shared_flowspec_rules(source, protocol..protocol + 1, &attrs)
        })
        .collect();
    receive_flowspec(&mut manager, peer_v4(source), routes);

    let visits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let visits = Arc::clone(&visits);
        move |stage| {
            if stage == "refresh_flowspec_memo" {
                visits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }));
    manager.send_route_refresh_response(target, Afi::Ipv4, Safi::FlowSpec);
    manager.replacement_readiness_test_hook = None;
    assert!(
        visits.load(std::sync::atomic::Ordering::Relaxed) >= usize::from(RULES),
        "every memo entry retires behind a checkpoint"
    );
}

/// Equal attribute sets from separate UPDATEs share one allocation in the
/// Adj-RIB-In through the global intern table, as the other families do.
#[test]
fn received_flowspec_attributes_are_interned_across_updates() {
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(source), 0);
    let attrs = vec![PathAttribute::Communities(vec![1, 2, 3])];
    let first = shared_flowspec_rules(source, 0..2, &AttrSet::new(attrs.clone()));
    let second = shared_flowspec_rules(source, 2..4, &AttrSet::new(attrs));
    receive_flowspec(&mut manager, peer_v4(source), first);
    receive_flowspec(&mut manager, peer_v4(source), second);
    let stored: Vec<&Arc<AttrSet>> = manager.ribs[&peer_v4(source)]
        .iter_flowspec()
        .map(|route| &route.attributes)
        .collect();
    assert_eq!(stored.len(), 4);
    assert!(stored.iter().all(|set| Arc::ptr_eq(set, stored[0])));
}

/// A leased rule injected again after its lease ran out, before the sweep,
/// starts a new lease that the old one's expiry does not end.
#[tokio::test(start_paused = true)]
async fn a_leased_rule_injected_after_expiry_starts_a_new_lease() {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let route = local_flowspec_route(vec![]);
    let key = route.selection_key();
    let inject = |manager: &mut RibManager| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectLeasedFlowSpec {
            route: route.clone(),
            owner: "ctl".to_string(),
            lease_seconds: 5,
            reply,
        });
        response.try_recv().unwrap().unwrap().1
    };
    let sweep = |manager: &mut RibManager| {
        let (leases, _) = manager.injection_leases().take_expired();
        assert_eq!(leases.len(), 1);
        manager.handle_update(RibUpdate::ExpireInjectionLeases { leases });
    };
    let first = inject(&mut manager);
    tokio::time::advance(Duration::from_secs(6)).await;
    assert_ne!(inject(&mut manager), first);
    sweep(&mut manager);
    assert!(manager.loc_rib.get_flowspec(&key).is_some());
    tokio::time::advance(Duration::from_secs(6)).await;
    sweep(&mut manager);
    assert!(manager.loc_rib.get_flowspec(&key).is_none());
}

#[tokio::test]
async fn error_means_unchanged_absent_flowspec_withdraw_leaves_pages_and_local_rib_unchanged() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let before = manager.route_page_versions_snapshot();
    let key = local_flowspec_route(vec![]).selection_key();
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawFlowSpec {
        key,
        allow_missing: true,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    let outcome = response.await.unwrap().unwrap();
    assert!(!outcome.removed);
    assert_eq!(
        manager.route_page_versions_snapshot(),
        before,
        "an absent withdrawal must not fence open route pages"
    );
    assert!(
        !manager.ribs.contains_key(&LOCAL_PEER),
        "an absent withdrawal must not create the local Adj-RIB-In"
    );
}

#[tokio::test]
async fn error_means_unchanged_removing_flowspec_withdrawal_advances_pages() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let route = local_flowspec_route(vec![]);
    let key = route.selection_key();
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectFlowSpec { route, reply });
    response.await.unwrap().unwrap();
    let before = manager.route_page_versions_snapshot();
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawFlowSpec {
        key,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(response.await.unwrap().unwrap().removed);
    let after = manager.route_page_versions_snapshot();
    assert_eq!(
        after[..2],
        before[..2],
        "FlowSpec withdrawal fences no unicast pages"
    );
    let (Some(before), Some(after)) = (before[2], after[2]) else {
        panic!("FlowSpec page generation must exist");
    };
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(after.generation, before.generation + 1);
}

#[tokio::test]
async fn error_means_unchanged_absent_unicast_withdrawal_leaves_pages_and_local_rib_unchanged() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let before = manager.route_page_versions_snapshot();
    let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(192, 0, 2, 99),
        32,
    ));
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id: 0,
        allow_missing: true,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(!response.await.unwrap().unwrap().removed);
    assert_eq!(manager.route_page_versions_snapshot(), before);
    assert!(!manager.ribs.contains_key(&LOCAL_PEER));
}

#[tokio::test]
async fn error_means_unchanged_removing_unicast_withdrawal_advances_pages() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
        Ipv4Addr::new(192, 0, 2, 100),
        32,
    ));
    let mut route = make_route(
        match prefix {
            Prefix::V4(p) => p,
            Prefix::V6(_) => unreachable!(),
        },
        Ipv4Addr::new(10, 0, 0, 1),
    );
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    response.await.unwrap().unwrap();
    let before = manager.route_page_versions_snapshot();
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(response.await.unwrap().unwrap().removed);
    let after = manager.route_page_versions_snapshot();
    let (Some(before), Some(after)) = (before[0], after[0]) else {
        panic!("unicast table page generation must exist");
    };
    assert_eq!(after.epoch, before.epoch);
    assert!(
        after.generation > before.generation,
        "removing a local unicast route must fence received/best pages: {before:?} -> {after:?}"
    );
}
