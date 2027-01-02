use super::*;
use crate::PeerId;
use crate::test_support::peer_v4;

mod next_hop;
mod validation_ranking;

/// Advance paused time by `ticks` backlog resync intervals and synchronize with
/// the actor after each tick so paced ORR resyncs run deterministically.
async fn advance_orr_resync_ticks(tx: &mpsc::Sender<RibUpdate>, ticks: usize) {
    for _ in 0..ticks {
        tokio::time::advance(DIRTY_RESYNC_BACKLOG_INTERVAL).await;
        let _ = query_orr_status(tx).await;
    }
}

/// Value of a label-less counter metric (0.0 when never incremented).
fn counter_metric_value(metrics: &BgpMetrics, name: &str) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == name)
        .and_then(|family| family.get_metric().first())
        .map_or(0.0, |metric| metric.get_counter().get_value())
}

/// A still-gated BGP-LS family must not influence already-released unicast
/// ORR selection. The topology becomes visible only when the BGP-LS gate
/// itself releases.
#[tokio::test(start_paused = true)]
async fn selection_deferral_hides_bgpls_topology_until_family_release() {
    let feed = Ipv4Addr::new(10, 9, 9, 9);
    let feed_peer = peer_v4(feed);
    let family = (Afi::BgpLs, Safi::BgpLs);
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: feed_peer.into(),
            families: vec![family],
        }],
    });
    super::arm_selection_waiter(&mut manager, feed_peer, &[family]);
    let handle = tokio::spawn(manager.run());

    tx.send(RibUpdate::SetPeerGracefulRestartContext {
        peer: feed_peer,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    })
    .await
    .unwrap();
    let (feed_tx, _feed_rx) = mpsc::channel(8);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 1,
        peer: feed_peer,
        peer_asn: 65000,
        peer_router_id: feed,
        outbound_tx: feed_tx,
        export_policy: None,
        sendable_families: vec![family],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 1,
        peer: feed_peer,
        announced: crate::orr::fixtures::square_topology(feed),
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut client_rx = orr_client_peer_up(&tx, client, Some(vantage_at_node_b())).await;
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        register_orr_source(&tx, source).await;
    }
    announce_divergent_bests(&tx).await;
    assert_eq!(
        drain_final_unicast(&mut client_rx)[&orr_prefix_key()].next_hop,
        orr_nh_x(),
    );
    let gated = query_orr_status(&tx).await;
    assert_eq!(gated.topology_nodes, 0);
    assert!(!gated.vantages[0].resolved);

    let before_release = tokio::time::Instant::now();
    tx.send(RibUpdate::EndOfRib {
        peer: feed_peer,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    })
    .await
    .unwrap();

    let released = query_orr_status(&tx).await;
    assert_eq!(released.topology_nodes, 4);
    assert!(released.vantages[0].resolved);
    assert_eq!(tokio::time::Instant::now(), before_release);
    advance_orr_resync_ticks(&tx, 1).await;
    assert!(tokio::time::Instant::now() < before_release + Duration::from_secs(1));
    assert_eq!(
        drain_final_unicast(&mut client_rx)[&orr_prefix_key()].next_hop,
        orr_nh_y(),
        "the BGP-LS release must update the unicast-only client's winner on the backlog resync tick",
    );

    drop(tx);
    handle.await.unwrap();
}

/// `PeerUp` with an `orr_vantage` registers the vantage (visible through
/// `QueryOrrStatus` and the topology gauges); tearing the peer down
/// clears the registry and empties the cached state again.
#[tokio::test]
async fn peer_up_registers_orr_vantage_and_teardown_clears() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let feed = Ipv4Addr::new(10, 9, 9, 9);
    tx.send(registering_peer_up(peer_v4(feed), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, feed).await;

    // Before any vantage: the cache is intentionally empty.
    let status = query_orr_status(&tx).await;
    assert!(status.vantages.is_empty());
    assert_eq!(status.topology_nodes, 0);

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _out_rx = orr_client_peer_up(&tx, client, Some(vantage_at_node_a())).await;

    let status = query_orr_status(&tx).await;
    assert_eq!(status.vantages.len(), 1);
    assert_eq!(status.vantages[0].vantage, vantage_at_node_a());
    assert!(status.vantages[0].resolved);
    assert_eq!(status.vantages[0].peers, [client.endpoint().unwrap()]);
    assert_eq!(status.topology_nodes, 4);
    assert_eq!(status.topology_links, 4);
    assert_eq!(status.input_diagnostics.included_default, 4);
    assert_eq!(status.input_diagnostics.excluded_nondefault, 0);
    assert!(
        (gauge_metric_value(&metrics, "bgp_orr_topology_nodes", &[]) - 4.0).abs() < f64::EPSILON
    );
    assert!(
        (gauge_metric_value(&metrics, "bgp_orr_topology_links", &[]) - 4.0).abs() < f64::EPSILON
    );
    let input_family = metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_orr_input_objects")
        .expect("ORR input diagnostic metric registered");
    let classifications: std::collections::BTreeSet<_> = input_family
        .get_metric()
        .iter()
        .map(|metric| {
            assert_eq!(metric.get_label().len(), 1, "only classification label");
            assert_eq!(metric.get_label()[0].name(), "classification");
            metric.get_label()[0].value().to_owned()
        })
        .collect();
    assert_eq!(
        classifications,
        [
            "default_with_ignored_flex_algo",
            "excluded_nondefault",
            "included_default",
            "malformed_attribute_29",
            "malformed_topology",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
    assert!(
        (gauge_metric_value(
            &metrics,
            "bgp_orr_input_objects",
            &[("classification", "included_default")],
        ) - 4.0)
            .abs()
            < f64::EPSILON
    );

    tx.send(RibUpdate::PeerDown {
        peer: client,
        session_id: 0,
    })
    .await
    .unwrap();

    let status = query_orr_status(&tx).await;
    assert!(
        status.vantages.is_empty(),
        "teardown clears the vantage registry"
    );
    assert_eq!(status.topology_nodes, 0, "cached state emptied");
    assert_eq!(
        status.input_diagnostics,
        crate::orr::OrrInputDiagnostics::default()
    );
    assert!(gauge_metric_value(&metrics, "bgp_orr_topology_nodes", &[]).abs() < f64::EPSILON);
    assert!(gauge_metric_value(&metrics, "bgp_orr_topology_links", &[]).abs() < f64::EPSILON);
    for classification in classifications {
        assert!(
            gauge_metric_value(
                &metrics,
                "bgp_orr_input_objects",
                &[("classification", classification.as_str())],
            )
            .abs()
                < f64::EPSILON,
            "{classification} resets when the last vantage is removed"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

/// `QueryOrrStatus` reports a resolved vantage (with node descriptors +
/// SPF reach) and an unresolved one (no node, zero reach) side by side,
/// sorted by vantage IP, with the unresolved gauge tracking.
#[tokio::test]
async fn orr_status_reports_resolved_and_unresolved_vantages() {
    use crate::orr::fixtures::A;

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 9, 9, 9)), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, Ipv4Addr::new(10, 9, 9, 9)).await;

    let client1 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client2 = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let outside = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let _out1 = orr_client_peer_up(&tx, client1, Some(vantage_at_node_a())).await;
    let _out2 = orr_client_peer_up(&tx, client2, Some(outside)).await;

    let status = query_orr_status(&tx).await;
    assert_eq!(status.vantages.len(), 2);
    // Sorted by vantage IP: 10.0.1.3 < 203.0.113.9.
    let resolved = &status.vantages[0];
    assert_eq!(resolved.vantage, vantage_at_node_a());
    assert!(resolved.resolved);
    assert_ne!(resolved.node_key_hex.len(), 0);
    assert_eq!(resolved.asn, Some(64512));
    assert_eq!(resolved.router_id_hex, format!("00000000000{A:x}"));
    // From A the square reaches A, X, and Y — never B.
    assert_eq!(resolved.reachable_nodes, 3);
    assert_eq!(resolved.peers, [client1.endpoint().unwrap()]);

    let unresolved = &status.vantages[1];
    assert_eq!(unresolved.vantage, outside);
    assert!(!unresolved.resolved);
    assert_eq!(unresolved.node_key_hex.len(), 0);
    assert_eq!(unresolved.reachable_nodes, 0);
    assert_eq!(unresolved.peers, [client2.endpoint().unwrap()]);

    assert!(
        (gauge_metric_value(&metrics, "bgp_orr_unresolved_vantages", &[]) - 1.0).abs()
            < f64::EPSILON
    );

    drop(tx);
    handle.await.unwrap();
}

/// The cached SPF state rebuilds at the BGP-LS mutation seams — and the GR
/// stale window deliberately does NOT count as a mutation for the topology:
/// a vantage registered before any topology is unresolved, resolves when
/// BGP-LS routes arrive through the receive path, STAYS resolved while the
/// feed peer's routes are GR-preserved as stale (the ORR-stability
/// motivation — `iter_bgpls` keeps feeding stale entries to the topology),
/// and unresolves only when the GR timer expiry finally sweeps them.
#[tokio::test]
async fn bgpls_gr_stale_topology_keeps_orr_vantages_resolved() {
    tokio::time::pause();

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _out_rx = orr_client_peer_up(&tx, client, Some(vantage_at_node_a())).await;

    let status = query_orr_status(&tx).await;
    assert!(!status.vantages[0].resolved, "no topology yet");

    let feed = Ipv4Addr::new(10, 9, 9, 9);
    tx.send(registering_peer_up(peer_v4(feed), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, feed).await;

    let status = query_orr_status(&tx).await;
    assert!(
        status.vantages[0].resolved,
        "receive path rebuilt the cache"
    );
    assert_eq!(status.topology_nodes, 4);
    let runs_after_receive = counter_metric_value(&metrics, "bgp_orr_spf_runs_total");
    assert!(runs_after_receive >= 1.0, "SPF ran for the vantage");

    // GR entry with (BgpLs, BgpLs) in the capability preserves the feed
    // peer's routes as stale — the topology, and the vantage, must survive.
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(feed),
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::BgpLs, Safi::BgpLs)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    let status = query_orr_status(&tx).await;
    assert!(
        status.vantages[0].resolved,
        "GR-stale BGP-LS routes must keep feeding the topology"
    );
    assert_eq!(status.topology_nodes, 4);

    // GR timer expiry sweeps the stale routes — NOW the vantage unresolves.
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let status = query_orr_status(&tx).await;
    assert!(
        !status.vantages[0].resolved,
        "GR expiry sweep rebuilt the cache against the emptied topology"
    );
    assert_eq!(status.topology_nodes, 0);

    drop(tx);
    handle.await.unwrap();
}

/// The early-out pin: with no vantage configured, BGP-LS churn (and even
/// an RR client without a vantage) never triggers a topology rebuild or
/// an SPF run — the `bgp_orr_spf_runs_total` counter stays at zero and
/// the topology gauges stay untouched.
#[tokio::test]
async fn no_vantage_configured_skips_topology_rebuild() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _out_rx = orr_client_peer_up(&tx, client, None).await;

    // BGP-LS churn: announce, re-announce, withdraw.
    let feed = Ipv4Addr::new(10, 9, 9, 9);
    tx.send(registering_peer_up(peer_v4(feed), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, feed).await;
    feed_square_topology(&tx, feed).await;
    let keys: Vec<_> = crate::orr::fixtures::square_topology(feed)
        .iter()
        .map(crate::route::BgpLsRibRoute::key)
        .collect();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(feed),
        announced: vec![],
        withdrawn: keys,
    })
    .await
    .unwrap();

    // Sync point so all churn above has been processed.
    let status = query_orr_status(&tx).await;
    assert!(status.vantages.is_empty());
    assert!(
        counter_metric_value(&metrics, "bgp_orr_spf_runs_total").abs() < f64::EPSILON,
        "no SPF may run without a configured vantage"
    );
    assert!(gauge_metric_value(&metrics, "bgp_orr_topology_nodes", &[]).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

/// LAN-189 sub-item 2: a BGP-LS batch that changes nothing (a withdraw of
/// a key not held) must not rebuild the topology or re-run SPF — the
/// `bgp_orr_spf_runs_total` counter stays put even with a resolved vantage
/// configured.
#[tokio::test]
async fn empty_bgpls_batch_skips_orr_recompute() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    // Resolve a vantage against the square topology (initial SPF run).
    let feed = Ipv4Addr::new(10, 9, 9, 9);
    tx.send(registering_peer_up(peer_v4(feed), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, feed).await;
    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 8, 8, 8)), 0))
        .await
        .unwrap();
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _out_rx = orr_client_peer_up(&tx, client, Some(vantage_at_node_a())).await;
    let status = query_orr_status(&tx).await;
    assert!(status.vantages[0].resolved, "vantage must resolve");
    let runs_before = counter_metric_value(&metrics, "bgp_orr_spf_runs_total");
    assert!(runs_before >= 1.0, "initial SPF ran");

    // No-op batch: withdraw a real key from a peer that holds nothing, so
    // the affected set stays empty.
    let unheld_key = crate::orr::fixtures::square_topology(feed)
        .first()
        .expect("fixture has routes")
        .key();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(10, 8, 8, 8)),
        announced: vec![],
        withdrawn: vec![unheld_key],
    })
    .await
    .unwrap();
    // Sync point so the no-op batch is fully processed.
    let _ = query_orr_status(&tx).await;
    assert!(
        (counter_metric_value(&metrics, "bgp_orr_spf_runs_total") - runs_before).abs()
            < f64::EPSILON,
        "an empty BGP-LS batch must not re-run ORR SPF"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Collect the unicast staging stream (announce prefixes + withdraws per
/// update) an RR client sees for a fixed scenario, with or without an
/// ORR vantage configured on it.
async fn unicast_stream_with_vantage(vantage: Option<IpAddr>) -> Vec<(Vec<String>, Vec<String>)> {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // The BGP-LS topology is present in BOTH runs; the vantage config is
    // the only variable.
    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 9, 9, 9)), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, Ipv4Addr::new(10, 9, 9, 9)).await;

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = orr_client_peer_up(&tx, client, vantage).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let prefix1 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let prefix2 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_route(prefix1, Ipv4Addr::new(10, 0, 0, 1)),
            make_route(prefix2, Ipv4Addr::new(10, 0, 0, 1)),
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
    // Sync point between the batches: without it the manager may
    // coalesce them (distribute-coalesce), making the CHUNKING of the
    // staged stream timing-dependent — this test compares two runs and
    // needs both paced identically.
    let _ = query_best_routes(&tx).await;
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix1), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Sync point: both batches processed and distributed.
    let _ = query_best_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let mut stream = Vec::new();
    while let Ok(update) = out_rx.try_recv() {
        // Order WITHIN one staged update is HashSet-iteration incidental;
        // sort so the comparison pins semantics, not hasher state.
        let mut announce: Vec<String> = update
            .announce
            .iter()
            .map(|r| r.prefix.to_string())
            .collect();
        announce.sort();
        let mut withdraw: Vec<String> = update
            .unicast_withdrawals()
            .map(|(p, _)| p.to_string())
            .collect();
        withdraw.sort();
        stream.push((announce, withdraw));
    }
    stream
}

/// Distribution-switch pin: this scenario's next-hop lies OUTSIDE the
/// BGP-LS topology (unknown vantage cost) and each prefix has a single
/// candidate, so the per-vantage ORR path must stage output identical
/// to the standard path — a configured vantage may never perturb what
/// it cannot rank. (Originally the pre-switch "zero effect" guardrail;
/// still load-bearing as the unknown-cost/no-divergence pin.)
#[tokio::test]
async fn staged_output_identical_with_and_without_vantages() {
    let without = unicast_stream_with_vantage(None).await;
    let with = unicast_stream_with_vantage(Some(vantage_at_node_a())).await;
    assert!(
        !without.is_empty(),
        "scenario must actually stage unicast output"
    );
    assert_eq!(
        without, with,
        "a configured vantage must not change the staged unicast stream"
    );
}

// --- RFC 9107 ORR per-vantage best selection ---

/// Feed peer for the square topology (never registered for outbound).
pub(super) const ORR_FEED: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
/// iBGP source announcing via NH-X — lower peer address, so its route
/// is the standard Loc-RIB best when everything else ties.
const ORR_SRC_X: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// iBGP source announcing via NH-Y.
const ORR_SRC_Y: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

/// Neighbor address of the A→X link — resolves to node X
/// (interior cost 1 from vantage A, 10 from vantage B).
fn orr_nh_x() -> IpAddr {
    use crate::orr::fixtures::{A, X};
    IpAddr::V4(Ipv4Addr::new(10, 0, X, A))
}

/// Neighbor address of the A→Y link — resolves to node Y
/// (interior cost 10 from vantage A, 1 from vantage B).
fn orr_nh_y() -> IpAddr {
    use crate::orr::fixtures::{A, Y};
    IpAddr::V4(Ipv4Addr::new(10, 0, Y, A))
}

/// Interface address of the B→X link (`10.0.B.X`) — resolves to B.
fn vantage_at_node_b() -> IpAddr {
    use crate::orr::fixtures::{B, X};
    IpAddr::V4(Ipv4Addr::new(10, 0, B, X))
}

/// The contested prefix of the divergence scenario.
fn orr_prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)
}

/// Adj-RIB-Out map key of the scenario prefix as a single best.
fn orr_prefix_key() -> (Prefix, u32) {
    (Prefix::V4(orr_prefix()), 0)
}

/// An iBGP-learned route for `prefix` from `peer` with the given
/// next-hop. Attributes are identical across sources so only the ORR
/// interior-cost step and the final peer-address tiebreak can decide.
fn ibgp_route(prefix: Ipv4Prefix, peer: Ipv4Addr, next_hop: IpAddr) -> Route {
    Route {
        prefix: Prefix::V4(prefix),
        next_hop,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(100),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

async fn register_orr_source(tx: &mpsc::Sender<RibUpdate>, source: Ipv4Addr) {
    let mut registration = registering_peer_up(peer_v4(source), 0);
    if let RibUpdate::PeerUp {
        is_ebgp, peer_asn, ..
    } = &mut registration
    {
        *is_ebgp = false;
        *peer_asn = 65000;
    }
    tx.send(registration).await.unwrap();
}

/// An RR-mode manager (cluster id set, so iBGP-learned routes reflect
/// to clients) with the square topology already fed from `ORR_FEED`.
async fn orr_rr_manager() -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    // Keep paired withdrawals in one window: a split can advertise the
    // surviving path before the second withdrawal, even with Tokio paused.
    super::distribution_window::untimed_window(&mut manager);
    let handle = tokio::spawn(manager.run());
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        register_orr_source(&tx, source).await;
    }
    tx.send(registering_peer_up(peer_v4(ORR_FEED), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, ORR_FEED).await;
    (tx, handle)
}

/// Announce unicast routes from a source registered with session id 0.
async fn announce_unicast(tx: &mpsc::Sender<RibUpdate>, peer: Ipv4Addr, announced: Vec<Route>) {
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(peer),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
}

/// The arc's divergence scenario: the SAME prefix from two iBGP sources
/// with next-hops at node X and node Y, followed by a sync point so both
/// batches are recomputed and distributed.
async fn announce_divergent_bests(tx: &mpsc::Sender<RibUpdate>) {
    announce_unicast(
        tx,
        ORR_SRC_X,
        vec![ibgp_route(orr_prefix(), ORR_SRC_X, orr_nh_x())],
    )
    .await;
    announce_unicast(
        tx,
        ORR_SRC_Y,
        vec![ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y())],
    )
    .await;
    let _ = query_best_routes(tx).await;
}

fn v6_orr_addr(local: u8, remote: u8) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::new(
        0x2001,
        0xdb8,
        0,
        0,
        0,
        0,
        u16::from(local),
        u16::from(remote),
    )
}

fn v6_square_topology(peer: Ipv4Addr) -> Vec<BgpLsRibRoute> {
    use crate::orr::fixtures::{A, B, X, Y, link_route, v6_interface, v6_neighbor};
    [(A, X, 1), (A, Y, 10), (B, X, 10), (B, Y, 1)]
        .into_iter()
        .map(|(local, remote, cost)| {
            link_route(
                peer,
                local,
                remote,
                Some(cost),
                &[
                    v6_interface(v6_orr_addr(local, remote)),
                    v6_neighbor(v6_orr_addr(remote, local)),
                ],
            )
        })
        .collect()
}

fn orr_vantage_v6_a() -> IpAddr {
    use crate::orr::fixtures::{A, X};
    IpAddr::V6(v6_orr_addr(A, X))
}

fn orr_vantage_v6_b() -> IpAddr {
    use crate::orr::fixtures::{B, X};
    IpAddr::V6(v6_orr_addr(B, X))
}

fn orr_nh_v6_x() -> IpAddr {
    use crate::orr::fixtures::{A, X};
    IpAddr::V6(v6_orr_addr(X, A))
}

fn orr_nh_v6_y() -> IpAddr {
    use crate::orr::fixtures::{A, Y};
    IpAddr::V6(v6_orr_addr(Y, A))
}

fn orr_v6_prefix() -> rustbgpd_wire::Ipv6Prefix {
    rustbgpd_wire::Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 48)
}

fn orr_v6_prefix_key() -> (Prefix, u32) {
    (Prefix::V6(orr_v6_prefix()), 0)
}

fn ibgp_v6_route(prefix: rustbgpd_wire::Ipv6Prefix, peer: Ipv4Addr, next_hop: IpAddr) -> Route {
    let IpAddr::V6(next_hop) = next_hop else {
        panic!("v6 route requires a v6 next hop");
    };
    let mut route = crate::test_support::make_v6_route(prefix, next_hop);
    crate::test_support::set_peer(&mut route, peer_v4(peer));
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(100),
    ]);
    route
}

async fn orr_rr_v6_manager() -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    let handle = tokio::spawn(manager.run());
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        register_orr_source(&tx, source).await;
    }
    tx.send(registering_peer_up(peer_v4(ORR_FEED), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: v6_square_topology(ORR_FEED),
        withdrawn: vec![],
    })
    .await
    .unwrap();
    (tx, handle)
}

async fn orr_v6_client_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    vantage: Option<IpAddr>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
        sendable_families: vec![(Afi::Ipv6, Safi::Unicast)],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: vantage,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

async fn announce_divergent_v6_bests(tx: &mpsc::Sender<RibUpdate>) {
    announce_unicast(
        tx,
        ORR_SRC_X,
        vec![ibgp_v6_route(orr_v6_prefix(), ORR_SRC_X, orr_nh_v6_x())],
    )
    .await;
    announce_unicast(
        tx,
        ORR_SRC_Y,
        vec![ibgp_v6_route(orr_v6_prefix(), ORR_SRC_Y, orr_nh_v6_y())],
    )
    .await;
    let _ = query_best_routes(tx).await;
}

/// Drain every queued outbound update and fold to the final advertised
/// unicast state: `(prefix, path_id)` → the last announced route.
fn drain_final_unicast(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> HashMap<(Prefix, u32), Route> {
    let mut state = HashMap::new();
    while let Ok(update) = rx.try_recv() {
        for route in update.announce.iter() {
            state.insert((route.prefix, route.path_id), route.clone());
        }
        for (prefix, path_id) in update.unicast_withdrawals() {
            state.remove(&(*prefix, *path_id));
        }
    }
    state
}

#[test]
fn advertised_validation_per_client_sibling() {
    advertised_validation_sibling(false);
}

#[test]
fn advertised_validation_orr_sibling() {
    advertised_validation_sibling(true);
}

/// An ORR client loses its row when its vantage's best route becomes one that
/// it may not receive, or when no candidate is left.
#[test]
fn an_orr_client_loses_a_row_that_it_may_no_longer_receive() {
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 1);
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (outbound_tx, mut out) = mpsc::channel(64);
    let mut up = lifecycle::test_peer_up(client, 0, outbound_tx);
    let RibUpdate::PeerUp {
        orr_vantage,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *orr_vantage = Some(vantage_at_node_b());
    let mut chain = deny_default_prefix_chain();
    let deny = &mut chain.policies[0].policy.entries[0];
    deny.prefix = None;
    deny.match_as_path = Some(rustbgpd_policy::AsPathRegex::new("_65003_").unwrap());
    *export_policy = Some(chain);
    manager.handle_update(up);

    let source = peer_v4(ORR_SRC_Y);
    let mut send = |announced: Vec<Route>| {
        let withdrawn = if announced.is_empty() {
            vec![orr_prefix_key()]
        } else {
            vec![]
        };
        let mut update = lifecycle::test_session_routes_received(source, 0, announced);
        if let RibUpdate::RoutesReceived {
            withdrawn: rows, ..
        } = &mut update
        {
            *rows = withdrawn;
        }
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
        let mut rows = Vec::new();
        while let Ok(update) = out.try_recv() {
            rows.extend(update.announce.iter().map(|row| (row.path_id, true)));
            rows.extend(update.unicast_withdrawals().map(|row| (row.1, false)));
        }
        rows
    };
    let permitted = ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y());
    let with = |attribute| {
        let mut route = permitted.clone();
        AttrSet::edit(&mut route.attributes, |attrs| attrs.push(attribute));
        vec![route]
    };
    let community = |value| with(PathAttribute::Communities(vec![value]));
    let denied_path = PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65003])],
    });
    for (name, replacement) in [
        ("no candidate", vec![]),
        ("NO_EXPORT", community(rustbgpd_wire::COMMUNITY_NO_EXPORT)),
        ("LLGR_STALE", community(rustbgpd_wire::COMMUNITY_LLGR_STALE)),
        ("policy", with(denied_path)),
    ] {
        assert_eq!(send(vec![permitted.clone()]), [(0, true)], "before {name}");
        assert_eq!(send(replacement), [(0, false)], "{name}");
    }
}

fn sibling_client(orr: bool) -> (RibManager, PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let clients = [(target, Some(vantage_at_node_b()))];
    let (mut manager, _tx, mut receivers) =
        setup_orr_pacing_manager(if orr { &clients } else { &[] }, &[], 64);
    let out = if orr {
        receivers.pop().unwrap().1
    } else {
        let (tx, rx) = mpsc::channel(64);
        let mut up = lifecycle::test_peer_up(target, 0, tx);
        let mut chain = deny_default_prefix_chain();
        let deny = &mut chain.policies[0].policy.entries[0];
        deny.prefix = None;
        deny.match_as_path = Some(rustbgpd_policy::AsPathRegex::new("_65003_").unwrap());
        if let RibUpdate::PeerUp {
            per_client_best,
            export_policy,
            ..
        } = &mut up
        {
            *per_client_best = true;
            *export_policy = Some(chain);
        }
        manager.handle_update(up);
        assert!(manager.grouped_member_of(target).is_some());
        rx
    };

    (manager, target, out)
}

fn advertised_validation_sibling(orr: bool) {
    use crate::update::RouteQueryFilter;
    use rustbgpd_rpki::{AspaRecord, AspaTable, VrpEntry, VrpTable};
    use rustbgpd_wire::{AspaValidation, AspaValidationContext};

    let (mut manager, target, mut out) = sibling_client(orr);
    // ASPA Valid and Unknown tie. Path 1 wins locally by ID, but B is
    // closer to path 2. For the policy case, deny the RPKI winner instead.
    let vrps = |origins: &[u32]| {
        Arc::new(VrpTable::new(
            origins
                .iter()
                .map(|&origin_asn| VrpEntry {
                    prefix: "198.51.100.0".parse().unwrap(),
                    prefix_len: 24,
                    max_len: 24,
                    origin_asn,
                })
                .collect(),
        ))
    };
    if !orr {
        manager.handle_rpki_cache_update(vrps(&[65003]), None);
    }
    manager.handle_aspa_cache_update(
        Arc::new(AspaTable::new(vec![AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65001],
        }])),
        None,
    );
    let source = Ipv4Addr::new(192, 0, 2, 9);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let path = |id, origin, hop| {
        let mut route = make_route_with_as_path(orr_prefix(), source, vec![65001, origin]);
        route.path_id = id;
        route.next_hop = hop;
        route.aspa_context = crate::route::AspaContextId::intern(AspaValidationContext {
            neighbor_asn: Some(65001),
            local_role: None,
            first_as_check_exempt: false,
        });
        route
    };
    manager.handle_update(lifecycle::test_session_routes_received(
        peer_v4(source),
        0,
        vec![path(1, 65003, orr_nh_x()), path(2, 65004, orr_nh_y())],
    ));
    drain_route_chunks(&mut manager);
    let verdict = |row: &Route| (row.validation_state, row.aspa_state);
    let best = manager.loc_rib.get(&orr_prefix_key().0).unwrap();
    assert_eq!(best.path_id, 1);
    let sent = drain_final_unicast(&mut out);
    let sent = &sent[&orr_prefix_key()];
    assert_eq!(sent.next_hop, orr_nh_y());
    assert_eq!(sent.aspa_state, AspaValidation::Valid);
    assert_ne!(verdict(best), verdict(sent));
    if !orr {
        assert_eq!(sent.validation_state, RpkiValidation::Invalid);
    }

    let check = |manager: &mut RibManager, expected| {
        let filter: RouteQueryFilter = Box::new(move |row| verdict(row) == expected);
        for predicate in [None, Some(&filter)] {
            let (reply, mut rx) = oneshot::channel();
            manager.handle_query_routes_page_versioned(
                RouteQueryScope::Advertised { peer: target },
                predicate,
                None,
                None,
                10,
                reply,
            );
            let page = rx.try_recv().unwrap().unwrap();
            assert_eq!(page.total, 1);
            assert_eq!(page.routes[0].next_hop, orr_nh_y());
            assert_eq!(verdict(&page.routes[0]), expected);
        }
    };
    check(&mut manager, verdict(sent));
    manager.handle_rpki_cache_update(vrps(&[]), None);
    // The paths agree on RPKI again, whatever their ASPA verdicts.
    check(&mut manager, (RpkiValidation::NotFound, sent.aspa_state));
    manager.handle_aspa_cache_update(Arc::new(AspaTable::new(vec![])), None);
    assert!(out.is_empty(), "verdict-only changes sent an UPDATE");
    check(
        &mut manager,
        (RpkiValidation::NotFound, AspaValidation::Unknown),
    );
}

/// THE arc's signature behavior: two RR clients bound to different
/// vantages receive DIVERGENT bests for the same prefix — each exits
/// via the next-hop closest to its own IGP location, not the RR's.
#[tokio::test]
async fn two_clients_different_vantages_receive_divergent_bests() {
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_a = orr_client_peer_up(&tx, client_a, Some(vantage_at_node_a())).await;
    let mut out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;

    announce_divergent_bests(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_unicast(&mut out_a);
    let final_b = drain_final_unicast(&mut out_b);
    assert_eq!(
        final_a.get(&orr_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "client at A exits via X (cost 1 < 10)"
    );
    assert_eq!(
        final_b.get(&orr_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "client at B exits via Y (cost 1 < 10)"
    );
}

/// A peer-scoped best-path explanation must report the same divergent
/// per-vantage winners as live ORR distribution, including the decisive
/// cost reason and an unreachable candidate's least-preferred detail.
#[tokio::test]
async fn explain_best_path_for_orr_peer_uses_that_peers_vantage() {
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let _out_a = orr_client_peer_up(&tx, client_a, Some(vantage_at_node_a())).await;
    let _out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;

    announce_divergent_bests(&tx).await;
    let unknown_peer = Ipv4Addr::new(192, 0, 2, 3);
    register_orr_source(&tx, unknown_peer).await;
    let unknown_next_hop = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    announce_unicast(
        &tx,
        unknown_peer,
        vec![ibgp_route(orr_prefix(), unknown_peer, unknown_next_hop)],
    )
    .await;

    let explain_a = query_explain_best_path_for_peer(&tx, Prefix::V4(orr_prefix()), client_a)
        .await
        .expect("known ORR client");
    let explain_b = query_explain_best_path_for_peer(&tx, Prefix::V4(orr_prefix()), client_b)
        .await
        .expect("known ORR client");
    let global = query_explain_best_path(&tx, Prefix::V4(orr_prefix())).await;

    assert_eq!(explain_a.orr_vantage, Some(vantage_at_node_a()));
    assert_eq!(explain_b.orr_vantage, Some(vantage_at_node_b()));
    assert_eq!(
        explain_a.best.as_ref().map(|route| route.next_hop),
        Some(orr_nh_x())
    );
    assert_eq!(
        explain_b.best.as_ref().map(|route| route.next_hop),
        Some(orr_nh_y())
    );
    for explain in [&explain_a, &explain_b] {
        assert_eq!(
            explain.best_reason,
            Some(crate::best_path::BestPathReason::OrrInteriorCost)
        );
        assert_eq!(explain.best_reason_detail, "orr_cost 1 < 10");
        let unreachable = explain
            .candidates
            .iter()
            .find(|candidate| candidate.route.next_hop == unknown_next_hop)
            .expect("unreachable candidate remains visible");
        assert_eq!(
            unreachable.vs_best_reason,
            crate::best_path::BestPathReason::OrrInteriorCost
        );
        assert_eq!(unreachable.vs_best_detail, "orr_cost unreachable > 1");
    }

    assert_eq!(global.orr_vantage, None);
    assert_eq!(
        global.best.as_ref().map(|route| route.next_hop),
        Some(orr_nh_x()),
        "unscoped explain retains the ordinary Loc-RIB winner"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A topology metric flip re-stages ONLY the peers bound to the vantage
/// whose SPF surface changed: the affected client's best flips, while
/// the other vantage's client and a non-ORR client see zero messages.
#[tokio::test(start_paused = true)]
async fn topology_metric_flip_marks_only_affected_vantage_peers_dirty_and_flips_best() {
    use crate::orr::fixtures::{A, X, link_route, v4_interface, v4_neighbor};

    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_c = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut out_a = orr_client_peer_up(&tx, client_a, Some(vantage_at_node_a())).await;
    let mut out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;
    let mut out_c = orr_client_peer_up(&tx, client_c, None).await;

    announce_divergent_bests(&tx).await;
    // Steady state reached — empty every channel before the flip.
    let _ = drain_final_unicast(&mut out_a);
    let _ = drain_final_unicast(&mut out_b);
    let _ = drain_final_unicast(&mut out_c);

    // Flip A→X to metric 100 (the SAME Link NLRI — identical descriptors
    // — so the entry is replaced, not duplicated). From A the SPF now
    // prefers Y (10 < 100); distances from B are untouched.
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![link_route(
            ORR_FEED,
            A,
            X,
            Some(100),
            &[
                v4_interface(Ipv4Addr::new(10, 0, A, X)),
                v4_neighbor(Ipv4Addr::new(10, 0, X, A)),
            ],
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    advance_orr_resync_ticks(&tx, 1).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_unicast(&mut out_a);
    assert_eq!(
        final_a.get(&orr_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "affected client flips to Y (cost 10 < 100)"
    );
    assert!(
        out_b.try_recv().is_err(),
        "unaffected vantage's client must see zero messages"
    );
    assert!(
        out_c.try_recv().is_err(),
        "non-ORR client must see zero messages"
    );
}

/// A Prefix Metric replacement can change next-hop costs without moving
/// any node distance. Existing clients must receive the freshly selected best.
#[tokio::test(start_paused = true)]
async fn prefix_metric_flip_reexports_orr_best_with_unchanged_node_distances() {
    use crate::orr::{
        OrrTopology,
        fixtures::{X, Y, prefix_route, square_topology},
    };

    // These next-hops are covered by Prefix NLRIs, not exact link addresses.
    let nh_x = Ipv4Addr::new(203, 0, 113, 1);
    let nh_y = Ipv4Addr::new(203, 0, 113, 2);
    let prefix_x = prefix_route(ORR_FEED, X, nh_x, 32, Some(0));
    let prefix_y = prefix_route(ORR_FEED, Y, nh_y, 32, Some(0));
    let changed_x = prefix_route(ORR_FEED, X, nh_x, 32, Some(100));
    let mut before_routes = square_topology(ORR_FEED);
    before_routes.extend([prefix_x.clone(), prefix_y.clone()]);
    let mut after_routes = square_topology(ORR_FEED);
    after_routes.extend([changed_x.clone(), prefix_y.clone()]);
    let before = OrrTopology::build(before_routes.iter());
    let after = OrrTopology::build(after_routes.iter());
    let before_spf = before.spf(before.resolve_node(vantage_at_node_a()).unwrap());
    let after_spf = after.spf(after.resolve_node(vantage_at_node_a()).unwrap());
    assert_eq!(
        before.spf_signature(&before_spf),
        after.spf_signature(&after_spf)
    );
    assert_eq!(before_spf.cost_to(&before, IpAddr::V4(nh_x)), Some(1));
    assert_eq!(after_spf.cost_to(&after, IpAddr::V4(nh_x)), Some(101));
    assert_eq!(after_spf.cost_to(&after, IpAddr::V4(nh_y)), Some(10));

    let (tx, handle) = orr_rr_manager().await;
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out = orr_client_peer_up(&tx, client, Some(vantage_at_node_a())).await;
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![prefix_x, prefix_y],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    announce_unicast(
        &tx,
        ORR_SRC_X,
        vec![ibgp_route(orr_prefix(), ORR_SRC_X, IpAddr::V4(nh_x))],
    )
    .await;
    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![ibgp_route(orr_prefix(), ORR_SRC_Y, IpAddr::V4(nh_y))],
    )
    .await;
    // The actor's query reply orders both receive batches and distribution.
    let initial = query_explain_best_path_for_peer(&tx, Prefix::V4(orr_prefix()), client)
        .await
        .unwrap();
    assert_eq!(initial.best_reason_detail, "orr_cost 1 < 10");
    assert_eq!(
        drain_final_unicast(&mut out)
            .get(&orr_prefix_key())
            .map(|route| route.next_hop),
        Some(IpAddr::V4(nh_x))
    );

    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![changed_x],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let changed = query_explain_best_path_for_peer(&tx, Prefix::V4(orr_prefix()), client)
        .await
        .unwrap();
    assert_eq!(
        changed.best.as_ref().map(|route| route.next_hop),
        Some(IpAddr::V4(nh_y))
    );
    assert_eq!(changed.best_reason_detail, "orr_cost 10 < 101");
    advance_orr_resync_ticks(&tx, 1).await;
    drop(tx);
    handle.await.unwrap();
    assert_eq!(
        drain_final_unicast(&mut out)
            .get(&orr_prefix_key())
            .map(|route| route.next_hop),
        Some(IpAddr::V4(nh_y)),
        "the existing client must receive the new winner after a Prefix Metric-only change"
    );
}

/// Removing/restoring a covering prefix changes only next-hop lookup, and
/// export equality suppresses updates for unaffected ORR and plain clients.
#[tokio::test(start_paused = true)]
async fn prefix_withdrawal_and_restoration_reexport_only_changed_orr_bests() {
    use crate::orr::fixtures::{X, Y, prefix_route};

    let nh_x = Ipv4Addr::new(203, 0, 113, 1);
    let nh_y = Ipv4Addr::new(203, 0, 113, 2);
    let prefix_x = prefix_route(ORR_FEED, X, nh_x, 32, Some(0));
    let prefix_y = prefix_route(ORR_FEED, Y, nh_y, 32, Some(0));
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_plain = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut out_a = orr_client_peer_up(&tx, client_a, Some(vantage_at_node_a())).await;
    let mut out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;
    let mut out_plain = orr_client_peer_up(&tx, client_plain, None).await;
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![prefix_x.clone(), prefix_y],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    announce_unicast(
        &tx,
        ORR_SRC_X,
        vec![ibgp_route(orr_prefix(), ORR_SRC_X, IpAddr::V4(nh_x))],
    )
    .await;
    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![ibgp_route(orr_prefix(), ORR_SRC_Y, IpAddr::V4(nh_y))],
    )
    .await;
    let _ = query_best_routes(&tx).await;
    for (out, expected) in [
        (&mut out_a, nh_x),
        (&mut out_b, nh_y),
        (&mut out_plain, nh_x),
    ] {
        assert_eq!(
            drain_final_unicast(out)
                .get(&orr_prefix_key())
                .map(|route| route.next_hop),
            Some(IpAddr::V4(expected))
        );
    }

    for (announced, withdrawn, expected) in [
        (vec![], vec![prefix_x.key()], nh_y),
        (vec![prefix_x], vec![], nh_x),
    ] {
        tx.send(RibUpdate::BgpLsRoutesReceived {
            session_id: 0,
            peer: peer_v4(ORR_FEED),
            announced,
            withdrawn,
        })
        .await
        .unwrap();
        let explain = query_explain_best_path_for_peer(&tx, Prefix::V4(orr_prefix()), client_a)
            .await
            .unwrap();
        assert_eq!(
            explain.best.map(|route| route.next_hop),
            Some(IpAddr::V4(expected))
        );
        advance_orr_resync_ticks(&tx, 2).await;
        assert_eq!(
            drain_final_unicast(&mut out_a)
                .get(&orr_prefix_key())
                .map(|route| route.next_hop),
            Some(IpAddr::V4(expected)),
            "the affected ORR client follows prefix withdrawal and restoration"
        );
        assert!(
            out_b.try_recv().is_err(),
            "unchanged ORR best must not be advertised again"
        );
        assert!(
            out_plain.try_recv().is_err(),
            "plain client must not be advertised again"
        );
    }
    drop(tx);
    handle.await.unwrap();
}

/// Even unmetered links contribute exact address ownership. Replacing that
/// mapping must update exports while the usable graph and SPF stay unchanged.
#[tokio::test(start_paused = true)]
async fn exact_address_owner_change_reexports_orr_best() {
    use crate::orr::{
        OrrTopology,
        fixtures::{A, X, Y, link_route, square_topology, v4_interface},
    };

    let next_hop = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let address = v4_interface(Ipv4Addr::new(203, 0, 113, 1));
    let at_x = link_route(ORR_FEED, X, A, None, std::slice::from_ref(&address));
    let at_y = link_route(ORR_FEED, Y, A, None, &[address]);
    let mut before_routes = square_topology(ORR_FEED);
    before_routes.push(at_x.clone());
    let mut after_routes = square_topology(ORR_FEED);
    after_routes.push(at_y.clone());
    let before = OrrTopology::build(before_routes.iter());
    let after = OrrTopology::build(after_routes.iter());
    let before_spf = before.spf(before.resolve_node(vantage_at_node_a()).unwrap());
    let after_spf = after.spf(after.resolve_node(vantage_at_node_a()).unwrap());
    assert_eq!(
        before.spf_signature(&before_spf),
        after.spf_signature(&after_spf)
    );
    assert_eq!(before_spf.cost_to(&before, next_hop), Some(1));
    assert_eq!(after_spf.cost_to(&after, next_hop), Some(10));

    let (tx, handle) = orr_rr_manager().await;
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out = orr_client_peer_up(&tx, client, Some(vantage_at_node_a())).await;
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![at_x.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    announce_unicast(
        &tx,
        ORR_SRC_X,
        vec![ibgp_route(orr_prefix(), ORR_SRC_X, next_hop)],
    )
    .await;
    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_x())],
    )
    .await;
    let _ = query_best_routes(&tx).await;
    assert_eq!(
        drain_final_unicast(&mut out)
            .get(&orr_prefix_key())
            .map(|route| route.next_hop),
        Some(next_hop)
    );

    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![at_y],
        withdrawn: vec![at_x.key()],
    })
    .await
    .unwrap();
    let explain = query_explain_best_path_for_peer(&tx, Prefix::V4(orr_prefix()), client)
        .await
        .unwrap();
    assert_eq!(explain.best_reason_detail, "orr_cost 1 < 10");
    assert_eq!(explain.best.map(|route| route.next_hop), Some(orr_nh_x()));
    advance_orr_resync_ticks(&tx, 1).await;
    drop(tx);
    handle.await.unwrap();
    assert_eq!(
        drain_final_unicast(&mut out)
            .get(&orr_prefix_key())
            .map(|route| route.next_hop),
        Some(orr_nh_x()),
        "the existing client must receive the best using the new exact address ownership"
    );
}

/// A non-default topology object is observable but cannot perturb the
/// cached default graph, SPF signatures, or any client's advertised state.
#[tokio::test]
async fn excluded_topology_mutation_does_not_dirty_or_stage_outbound() {
    use crate::orr::fixtures::{A, X, link_route, mt_id_tlv, v4_interface, v4_neighbor};

    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_c = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut out_a = orr_client_peer_up(&tx, client_a, Some(vantage_at_node_a())).await;
    let mut out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;
    let mut out_c = orr_client_peer_up(&tx, client_c, None).await;

    announce_divergent_bests(&tx).await;
    let _ = drain_final_unicast(&mut out_a);
    let _ = drain_final_unicast(&mut out_b);
    let _ = drain_final_unicast(&mut out_c);

    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![link_route(
            ORR_FEED,
            A,
            X,
            Some(0),
            &[
                v4_interface(Ipv4Addr::new(10, 0, A, X)),
                v4_neighbor(Ipv4Addr::new(10, 0, X, A)),
                mt_id_tlv(&[2]),
            ],
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let status = query_orr_status(&tx).await;
    assert_eq!(status.topology_nodes, 4);
    assert_eq!(status.topology_links, 4);
    assert_eq!(status.input_diagnostics.included_default, 4);
    assert_eq!(status.input_diagnostics.excluded_nondefault, 1);

    drop(tx);
    handle.await.unwrap();
    assert!(out_a.try_recv().is_err(), "vantage A must not be restaged");
    assert!(out_b.try_recv().is_err(), "vantage B must not be restaged");
    assert!(
        out_c.try_recv().is_err(),
        "plain client must not be restaged"
    );
}

/// A vantage that does not resolve to a topology node silently falls
/// back to the standard single-best: the ORR client's advertisement is
/// identical to a vantage-less peer's.
#[tokio::test]
async fn unresolved_vantage_falls_back_to_loc_rib_best() {
    let (tx, handle) = orr_rr_manager().await;
    let orr_client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let plain_client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let outside = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let mut out_orr = orr_client_peer_up(&tx, orr_client, Some(outside)).await;
    let mut out_plain = orr_client_peer_up(&tx, plain_client, None).await;

    announce_divergent_bests(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_orr = drain_final_unicast(&mut out_orr);
    let final_plain = drain_final_unicast(&mut out_plain);
    let unresolved = final_orr
        .get(&orr_prefix_key())
        .expect("unresolved-vantage client is advertised the prefix");
    let plain = final_plain
        .get(&orr_prefix_key())
        .expect("vantage-less client is advertised the prefix");
    assert_eq!(unresolved.next_hop, orr_nh_x(), "the Loc-RIB best");
    assert_eq!(unresolved.next_hop, plain.next_hop);
    assert_eq!(unresolved.attributes, plain.attributes);
    assert_eq!(unresolved.peer, plain.peer);
    assert_eq!(unresolved.path_id, plain.path_id);
}

/// Withdrawing every BGP-LS link unresolves all vantages: ORR clients
/// revert to the standard best. The client whose vantage best already
/// matched it sees zero messages (equality suppression).
#[tokio::test(start_paused = true)]
async fn bgpls_withdrawal_of_all_links_reverts_orr_peers_to_standard_best() {
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_a = orr_client_peer_up(&tx, client_a, Some(vantage_at_node_a())).await;
    let mut out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;

    announce_divergent_bests(&tx).await;
    let _ = drain_final_unicast(&mut out_a);
    let _ = drain_final_unicast(&mut out_b);

    let keys: Vec<BgpLsRouteKey> = crate::orr::fixtures::square_topology(ORR_FEED)
        .iter()
        .map(BgpLsRibRoute::key)
        .collect();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![],
        withdrawn: keys,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    advance_orr_resync_ticks(&tx, 2).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_unicast(&mut out_b);
    assert_eq!(
        final_b.get(&orr_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "client at B reverts from NH-Y to the standard best NH-X"
    );
    assert!(
        out_a.try_recv().is_err(),
        "client at A already held the standard best — zero messages"
    );
}

#[tokio::test]
async fn two_v6_unicast_clients_different_vantages_receive_divergent_bests() {
    let (tx, handle) = orr_rr_v6_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_a = orr_v6_client_peer_up(&tx, client_a, Some(orr_vantage_v6_a())).await;
    let mut out_b = orr_v6_client_peer_up(&tx, client_b, Some(orr_vantage_v6_b())).await;

    announce_divergent_v6_bests(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_unicast(&mut out_a);
    let final_b = drain_final_unicast(&mut out_b);
    assert_eq!(
        final_a.get(&orr_v6_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_v6_x()),
        "client at A exits via X (cost 1 < 10)"
    );
    assert_eq!(
        final_b.get(&orr_v6_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_v6_y()),
        "client at B exits via Y (cost 1 < 10)"
    );
}

#[tokio::test]
async fn unresolved_vantage_falls_back_to_loc_rib_best_for_v6_unicast() {
    let (tx, handle) = orr_rr_v6_manager().await;
    let orr_client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let plain_client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let outside = IpAddr::V6("2001:db8:dead::1".parse().unwrap());
    let mut out_orr = orr_v6_client_peer_up(&tx, orr_client, Some(outside)).await;
    let mut out_plain = orr_v6_client_peer_up(&tx, plain_client, None).await;

    announce_divergent_v6_bests(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_orr = drain_final_unicast(&mut out_orr);
    let final_plain = drain_final_unicast(&mut out_plain);
    let unresolved = final_orr
        .get(&orr_v6_prefix_key())
        .expect("unresolved-vantage client is advertised the v6 prefix");
    let plain = final_plain
        .get(&orr_v6_prefix_key())
        .expect("vantage-less client is advertised the v6 prefix");
    assert_eq!(unresolved.next_hop, orr_nh_v6_x(), "the Loc-RIB best");
    assert_eq!(unresolved.next_hop, plain.next_hop);
    assert_eq!(unresolved.attributes, plain.attributes);
    assert_eq!(unresolved.peer, plain.peer);
    assert_eq!(unresolved.path_id, plain.path_id);
}

#[tokio::test(start_paused = true)]
async fn v6_unicast_metric_flip_moves_only_affected_vantage_client() {
    use crate::orr::fixtures::{A, X, link_route, v6_interface, v6_neighbor};

    let (tx, handle) = orr_rr_v6_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_a = orr_v6_client_peer_up(&tx, client_a, Some(orr_vantage_v6_a())).await;
    let mut out_b = orr_v6_client_peer_up(&tx, client_b, Some(orr_vantage_v6_b())).await;

    announce_divergent_v6_bests(&tx).await;
    let _ = drain_final_unicast(&mut out_a);
    let _ = drain_final_unicast(&mut out_b);

    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![link_route(
            ORR_FEED,
            A,
            X,
            Some(100),
            &[
                v6_interface(v6_orr_addr(A, X)),
                v6_neighbor(v6_orr_addr(X, A)),
            ],
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    advance_orr_resync_ticks(&tx, 1).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_unicast(&mut out_a);
    assert_eq!(
        final_a.get(&orr_v6_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_v6_y()),
        "affected client flips to Y (cost 10 < 100)"
    );
    assert!(
        out_b.try_recv().is_err(),
        "unaffected vantage's client must see zero messages"
    );
}

/// A neighbor supplies the topology that makes a client prefer Y over X, and
/// ends. An UPDATE that adds Y is ranked as in arrival order: it may pass the
/// neighbor's cleanup, but not a queued session end that takes the topology
/// away, or the client would be sent Y and then X again.
#[tokio::test(start_paused = true)]
async fn an_update_passing_a_topology_supplier_ranks_as_in_arrival_order() {
    let y = Some(orr_nh_y());
    // The supplier stays: the client moves to Y.
    topology_supplier(false, |_| vec![], true, y).await;
    // Its departure runs, and its cleanup is queued.
    let cleanup = super::inbound_overtake::deletion::cleanup;
    topology_supplier(true, |peer| cleanup(peer).into(), true, None).await;
    // Its session end is queued too, or alone.
    let down = |peer| RibUpdate::PeerDown {
        peer,
        session_id: 0,
    };
    let deleted = |peer| std::iter::once(down(peer)).chain(cleanup(peer)).collect();
    topology_supplier(false, deleted, false, None).await;
    topology_supplier(false, |peer| vec![down(peer)], false, None).await;
}

/// Queue `behind` and then Y, behind a table or, if `departing`, behind the
/// supplier's running departure. `overtakes` says that Y must pass something in
/// the lane; `sent` is the next hop the client is sent, in both arms.
async fn topology_supplier(
    departing: bool,
    behind: impl Fn(PeerId) -> Vec<RibUpdate>,
    overtakes: bool,
    sent: Option<IpAddr>,
) {
    let feed = peer_v4(ORR_FEED);
    for strict in [true, false] {
        let (tx, rx) = mpsc::channel(64);
        let cluster = Some(Ipv4Addr::new(10, 255, 0, 1));
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, cluster, BgpMetrics::new());
        manager.parked.strict_fifo = strict;
        let actor = tokio::spawn(manager.run_actor());
        let client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
        let mut client = orr_client_peer_up(&tx, client, Some(vantage_at_node_b())).await;
        for source in [ORR_SRC_X, ORR_SRC_Y] {
            register_orr_source(&tx, source).await;
        }
        tx.send(registering_peer_up(feed, 0)).await.unwrap();
        feed_square_topology(&tx, ORR_FEED).await;
        let table = |base: u32, count| {
            (0..count)
                .map(|index| Ipv4Prefix::new(Ipv4Addr::from(base + index), 32))
                .collect::<Vec<_>>()
        };
        let own = table(0x0a09_0000, 12_000).into_iter();
        let own = own.map(|prefix| make_route(prefix, ORR_FEED)).collect();
        announce_unicast(&tx, ORR_FEED, own).await;
        let x = |prefix| ibgp_route(prefix, ORR_SRC_X, orr_nh_x());
        announce_unicast(&tx, ORR_SRC_X, vec![x(orr_prefix())]).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        while client.try_recv().is_ok() {}

        // No await until the actor is to take the first message.
        if departing {
            let down = RibUpdate::PeerDown {
                peer: feed,
                session_id: 0,
            };
            tx.try_send(down).unwrap();
            tokio::task::yield_now().await;
        } else {
            let more = table(0x0a0a_0000, 2_000).into_iter().map(x).collect();
            announce_unicast(&tx, ORR_SRC_X, more).await;
        }
        for update in behind(feed) {
            tx.try_send(update).unwrap();
        }
        let y = ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y());
        announce_unicast(&tx, ORR_SRC_Y, vec![y]).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(tx);
        let manager = actor.await.unwrap();
        let passed = super::inbound_overtake::overtakes(&manager);
        let passed = passed.iter().any(|(_, count)| *count > 0.0);
        if strict || overtakes {
            assert_eq!(passed, !strict);
        }
        let mut wire = Vec::new();
        while let Ok(update) = client.try_recv() {
            let (prefix, _) = orr_prefix_key();
            let gone = update.withdraw.iter().filter(|row| row.0 == prefix);
            wire.extend(gone.map(|_| None));
            let routes = update.announce.iter().filter(|row| row.prefix == prefix);
            wire.extend(routes.map(|route| Some(route.next_hop)));
        }
        let sent = Vec::from_iter(sent.map(Some));
        assert_eq!(wire, sent, "strict: {strict}");
    }
}

/// A client that establishes AFTER the routes and topology are in place
/// gets its per-vantage best in the initial table dump.
#[tokio::test]
async fn orr_client_initial_dump_gets_vantage_best() {
    let (tx, handle) = orr_rr_manager().await;
    announce_divergent_bests(&tx).await;

    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (out_tx, mut out_b) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client_b,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_unicast(&mut out_b);
    assert_eq!(
        final_b.get(&orr_prefix_key()).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "initial dump carries the vantage best, not the Loc-RIB best"
    );
}

#[tokio::test]
async fn orr_single_best_rs_control_on_join_change_and_refresh() {
    let (tx, handle) = orr_rr_manager().await;
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut winner = ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y());
    AttrSet::edit(&mut winner.attributes, |attrs| {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65010])],
        }));
        attrs.push(PathAttribute::LargeCommunities(vec![
            rustbgpd_wire::LargeCommunity {
                global_admin: 65000,
                local_data1: 102,
                local_data2: 65000,
            },
        ]));
    });
    let mut blocked = winner.clone();
    AttrSet::edit(&mut blocked.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![65000])); // 0:65000
    });
    let transparent = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut plain = orr_client_peer_up(&tx, transparent, Some(vantage_at_node_b())).await;
    let scans = || {
        crate::manager::slice_timing::group_work()
            .get("rs_control_scan")
            .copied()
            .unwrap_or_default()
    };
    let before = scans();
    announce_unicast(&tx, ORR_SRC_Y, vec![blocked.clone()]).await;
    let _ = query_best_routes(&tx).await;
    assert_eq!(scans(), before, "no control scans without the opt-in");
    assert_eq!(
        drain_final_unicast(&mut plain)[&orr_prefix_key()].attributes,
        blocked.attributes
    );
    tx.send(RibUpdate::SetPeerRsControl {
        peer: client,
        session_id: 0,
        rs_control_asn: Some(65000),
    })
    .await
    .unwrap();
    // Policy strips the prepend instruction; the source still controls it.
    let policy = super::rs_control::modifying_export_chain(rustbgpd_policy::RouteModifications {
        large_communities_remove: winner.large_communities().to_vec(),
        ..Default::default()
    });
    // Initial dump must consist only of EoR.
    let mut rx =
        orr_client_peer_up_with_policy(&tx, client, Some(vantage_at_node_b()), Some(policy)).await;
    let explain = query_explain_advertised_route(&tx, client, Prefix::V4(orr_prefix())).await;
    assert_eq!(explain.orr_vantage, Some(vantage_at_node_b()));
    assert!(
        explain
            .gates
            .iter()
            .any(|s| s.code == "rs_control_suppressed")
    );

    announce_unicast(&tx, ORR_SRC_Y, vec![winner]).await;
    for refresh in [false, true] {
        if refresh {
            tx.send(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer: client,
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            })
            .await
            .unwrap();
        }
        let explain = query_explain_advertised_route(&tx, client, Prefix::V4(orr_prefix())).await;
        let routes = drain_final_unicast(&mut rx);
        let route = &routes[&orr_prefix_key()];
        assert_eq!(route.large_communities(), []);
        assert_eq!(
            route.as_path().unwrap().to_aspath_string(),
            "65010 65010 65010"
        );
        assert!(explain.already_advertised);
    }
    announce_unicast(&tx, ORR_SRC_Y, vec![blocked]).await;
    assert!(collect_advertised_routes(&tx, client).await.is_empty());
    assert_eq!(
        rx.try_recv()
            .unwrap()
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![orr_prefix_key()]
    );
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn orr_single_best_rs_control_compares_the_scrubbed_row() {
    let (tx, handle) = orr_rr_manager().await;
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    tx.send(RibUpdate::SetPeerRsControl {
        peer: client,
        session_id: 0,
        rs_control_asn: Some(65000),
    })
    .await
    .unwrap();
    let mut rx = orr_client_peer_up(&tx, client, Some(vantage_at_node_b())).await;
    for target in [65000, 65001] {
        let mut route = ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y());
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::LargeCommunities(vec![
                rustbgpd_wire::LargeCommunity::new(65000, 1, target),
            ]));
        });
        announce_unicast(&tx, ORR_SRC_Y, vec![route]).await;
        let _ = query_best_routes(&tx).await;
        if target == 65000 {
            assert_eq!(
                drain_final_unicast(&mut rx)[&orr_prefix_key()].large_communities(),
                []
            );
        } else {
            assert!(
                rx.try_recv().is_err(),
                "a scrubbed control-only edit must not resend"
            );
        }
    }
    drop(tx);
    handle.await.unwrap();
}

/// A ROUTE-REFRESH replay re-derives the same per-vantage best the live
/// distribution path sent.
#[tokio::test]
async fn route_refresh_replays_vantage_best() {
    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;

    announce_divergent_bests(&tx).await;
    let _ = drain_final_unicast(&mut out_b);

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: client_b,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_unicast(&mut out_b);
    let replayed = final_b
        .get(&orr_prefix_key())
        .expect("refresh replays the prefix (empty refresh view forces a re-emit)");
    assert_eq!(
        replayed.next_hop,
        orr_nh_y(),
        "the replay is the vantage best"
    );
}

/// `ExplainAdvertisedRoute` for an ORR-bound peer surfaces the vantage,
/// every candidate with its interior cost (ranked per-vantage best
/// first, unknown-cost last per RFC 9107 §3.1), and the decisive
/// interior-cost reason with the compared costs.
#[tokio::test]
async fn explain_advertised_route_reports_orr_vantage_and_costs() {
    use crate::orr::fixtures::{A, X, link_route, mt_id_tlv};

    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let _out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;

    announce_divergent_bests(&tx).await;
    // A third source whose next-hop resolves nowhere in the topology —
    // unknown cost, must rank least preferred.
    let src_unknown = Ipv4Addr::new(192, 0, 2, 3);
    register_orr_source(&tx, src_unknown).await;
    let nh_unknown = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    announce_unicast(
        &tx,
        src_unknown,
        vec![ibgp_route(orr_prefix(), src_unknown, nh_unknown)],
    )
    .await;
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![link_route(ORR_FEED, A, X, Some(0), &[mt_id_tlv(&[2])])],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let explain = query_explain_advertised_route(&tx, client_b, Prefix::V4(orr_prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(
        explain.next_hop,
        Some(orr_nh_y()),
        "vantage B's best exits via Y, not the Loc-RIB best via X"
    );
    assert_eq!(explain.orr_vantage, Some(vantage_at_node_b()));

    let candidates = &explain.orr_candidates;
    assert_eq!(candidates.len(), 3, "all surviving candidates listed");
    assert_eq!(candidates[0].next_hop, orr_nh_y());
    assert_eq!(candidates[0].cost, Some(1));
    assert!(candidates[0].selected);
    assert_eq!(candidates[1].next_hop, orr_nh_x());
    assert_eq!(candidates[1].cost, Some(10));
    assert!(!candidates[1].selected);
    assert_eq!(
        candidates[2].next_hop, nh_unknown,
        "unknown-cost candidate ranks last (RFC 9107 §3.1)"
    );
    assert_eq!(candidates[2].cost, None);
    assert!(!candidates[2].selected);

    let orr_reason = explain
        .reasons
        .iter()
        .find(|reason| reason.code == "orr_interior_cost")
        .expect("interior-cost step decided the winner");
    assert!(
        orr_reason.message.contains("orr_cost 1 < 10"),
        "compared vantage costs rendered: {}",
        orr_reason.message
    );
    let diagnostic_reason = explain
        .reasons
        .iter()
        .find(|reason| reason.code == "orr_topology_input_diagnostics")
        .expect("aggregate filtered-input diagnostics are explained");
    assert!(diagnostic_reason.message.contains("aggregate non-decisive"));
    assert!(
        diagnostic_reason
            .message
            .contains("winner and decisive cost are unchanged")
    );
    assert!(diagnostic_reason.message.contains("excluded_nondefault=1"));
    assert_eq!(
        explain
            .reasons
            .iter()
            .filter(|reason| reason.code == "orr_interior_cost")
            .count(),
        1,
        "the aggregate diagnostic does not replace the decisive cost reason"
    );

    drop(tx);
    handle.await.unwrap();
}

/// ORR selects the per-vantage winner before applying RFC 1997. If that
/// winner becomes `NO_ADVERTISE`, it is withdrawn without falling back
/// to the runner-up; export explain names the same pre-policy stop even
/// when policy would remove the community and permit the route.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario proves ORR winner suppression before and after export policy"
)]
#[tokio::test]
async fn no_advertise_orr_winner_is_withdrawn_without_runner_up_fallback() {
    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 33));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client_b,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: Some(super::unicast::no_advertise_removal_chain(false)),
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    announce_divergent_bests(&tx).await;
    let initial = drain_final_unicast(&mut out_rx);
    assert_eq!(
        initial.get(&orr_prefix_key()).map(|route| route.next_hop),
        Some(orr_nh_y()),
        "vantage B initially selects the Y exit"
    );

    let scoped_winner =
        super::unicast::with_no_advertise(ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y()));
    announce_unicast(&tx, ORR_SRC_Y, vec![scoped_winner]).await;
    let _ = query_best_routes(&tx).await;

    let update = out_rx
        .try_recv()
        .expect("ORR withdrawal emitted after query synchronization");
    assert!(
        update.announce.is_empty(),
        "ORR must not fall back to the X runner-up"
    );
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![orr_prefix_key()]
    );
    assert!(out_rx.try_recv().is_err());

    let response = collect_advertised_routes(&tx, client_b).await;
    assert!(response.is_empty());

    let explain = query_explain_advertised_route(&tx, client_b, Prefix::V4(orr_prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(explain.orr_vantage, Some(vantage_at_node_b()));
    assert_eq!(explain.orr_candidates.len(), 2);
    assert!(explain.orr_candidates[0].selected);
    assert_eq!(explain.orr_candidates[0].next_hop, orr_nh_y());
    let stop = explain
        .gates
        .iter()
        .find(|step| step.verdict == crate::update::ExportGateVerdict::Stop)
        .unwrap();
    assert_eq!(
        (stop.gate, stop.code),
        ("no_advertise", "no_advertise_suppressed")
    );
    assert!(
        explain.modifications.communities_remove.is_empty(),
        "explain must stop before applying the configured removal"
    );

    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y())],
    )
    .await;
    let _ = query_best_routes(&tx).await;
    let update = out_rx
        .try_recv()
        .expect("plain ORR winner is restored before policy replacement");
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].next_hop, orr_nh_y());

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: client_b,
        export_policy: Some(super::unicast::no_advertise_addition_chain(false)),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(response.await.unwrap(), Ok(()));
    let _ = query_best_routes(&tx).await;
    let update = out_rx
        .try_recv()
        .expect("policy-added NO_ADVERTISE withdraws the ORR winner");
    assert!(update.announce.is_empty());
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![orr_prefix_key()]
    );

    let response = collect_advertised_routes(&tx, client_b).await;
    assert!(response.is_empty());

    let explain = query_explain_advertised_route(&tx, client_b, Prefix::V4(orr_prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Deny);
    assert_eq!(
        explain.gates.last().map(|step| (step.gate, step.code)),
        Some(("no_advertise", "no_advertise_policy_suppressed"))
    );
    assert!(
        explain
            .modifications
            .communities_add
            .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
    );

    drop(tx);
    handle.await.unwrap();
}

/// Regression: a peer with NO ORR vantage gets the pre-ORR explain
/// shape in the same scenario — Loc-RIB best, no vantage, no candidate
/// list, no ORR reason codes.
#[tokio::test]
async fn explain_advertised_route_non_orr_peer_unchanged() {
    let (tx, handle) = orr_rr_manager().await;
    let plain_client = peer_v4(Ipv4Addr::new(10, 0, 0, 5));
    let _out = orr_client_peer_up(&tx, plain_client, None).await;

    announce_divergent_bests(&tx).await;

    let explain = query_explain_advertised_route(&tx, plain_client, Prefix::V4(orr_prefix())).await;
    assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
    assert_eq!(
        explain.next_hop,
        Some(orr_nh_x()),
        "non-ORR peer explains the Loc-RIB best"
    );
    assert_eq!(explain.orr_vantage, None);
    assert!(explain.orr_candidates.is_empty());
    assert!(
        explain
            .reasons
            .iter()
            .all(|reason| !reason.code.starts_with("orr")),
        "no ORR reasons on a non-ORR explain"
    );

    drop(tx);
    handle.await.unwrap();
}

/// An ORR peer whose vantage-visible candidate set is empty (the only
/// path came from the peer itself) explains as no-candidate instead of
/// leaking the split-horizon-suppressed route.
#[tokio::test]
async fn explain_advertised_route_orr_no_surviving_candidate() {
    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_b_v4 = Ipv4Addr::new(10, 0, 0, 3);
    let _out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;

    // The only path is client B's own announcement.
    announce_unicast(
        &tx,
        client_b_v4,
        vec![ibgp_route(orr_prefix(), client_b_v4, orr_nh_x())],
    )
    .await;

    let explain = query_explain_advertised_route(&tx, client_b, Prefix::V4(orr_prefix())).await;
    assert_eq!(
        explain.decision,
        crate::update::ExplainDecision::NoBestRoute
    );
    assert_eq!(explain.orr_vantage, Some(vantage_at_node_b()));
    assert!(explain.orr_candidates.is_empty());
    assert_eq!(explain.reasons[0].code, "no_orr_candidate");

    drop(tx);
    handle.await.unwrap();
}

/// Split horizon and RFC 4456 reflection suppression run BEFORE the ORR
/// ranking: a cost-0 candidate the target must not receive can never
/// win.
#[tokio::test]
async fn split_horizon_and_rr_suppression_apply_before_orr_ranking() {
    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_b_v4 = Ipv4Addr::new(10, 0, 0, 3);
    let mut out_b = orr_client_peer_up(&tx, client_b, Some(vantage_at_node_b())).await;

    // A non-client iBGP peer bound to the same vantage. (Config
    // validation rejects orr_vantage without rr-client; the RIB layer
    // trusts PeerUp, and the suppression seam must hold regardless.)
    let peer_d = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let (out_tx_d, mut out_d) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: peer_d,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx_d,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_d).await;

    // prefix1 — split-horizon probe: client B's OWN route has interior
    // cost 0 (next-hop at its vantage node); a non-client source offers
    // cost 10 via NH-X.
    let prefix1 = orr_prefix();
    announce_unicast(
        &tx,
        client_b_v4,
        vec![ibgp_route(prefix1, client_b_v4, vantage_at_node_b())],
    )
    .await;
    announce_unicast(
        &tx,
        ORR_SRC_X,
        vec![ibgp_route(prefix1, ORR_SRC_X, orr_nh_x())],
    )
    .await;

    // prefix2 — RR-suppression probe: the cost-0 candidate comes from a
    // NON-client (never reflectable to the non-client target D); client
    // B offers cost 10 via NH-X (client routes reflect to everyone).
    let prefix2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24);
    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![ibgp_route(prefix2, ORR_SRC_Y, vantage_at_node_b())],
    )
    .await;
    announce_unicast(
        &tx,
        client_b_v4,
        vec![ibgp_route(prefix2, client_b_v4, orr_nh_x())],
    )
    .await;

    let _ = query_best_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_unicast(&mut out_b);
    assert_eq!(
        final_b.get(&(Prefix::V4(prefix1), 0)).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "the target's own cost-0 route is split-horizoned before ranking"
    );
    let final_d = drain_final_unicast(&mut out_d);
    assert_eq!(
        final_d.get(&(Prefix::V4(prefix2), 0)).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "the cost-0 non-client candidate is RR-suppressed before ranking"
    );
}

/// Add-Path send to an ORR peer ranks the advertised paths by the
/// vantage's interior cost (comparator swap in the multipath sort):
/// path id 1 is the vantage-closest exit, not the standard-chain
/// winner.
#[tokio::test]
async fn orr_with_addpath_send_ranks_by_vantage_cost() {
    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (out_tx, mut out_b) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client_b,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_b).await;

    announce_divergent_bests(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_unicast(&mut out_b);
    // Standard ranking would put NH-X first (lower peer address); from
    // vantage B the costs are Y=1, X=10 — the ORR comparator must rank
    // NH-Y as path 1.
    assert_eq!(
        final_b
            .get(&(Prefix::V4(orr_prefix()), 1))
            .map(|r| r.next_hop),
        Some(orr_nh_y()),
        "rank 1 is the vantage-closest path"
    );
    assert_eq!(
        final_b
            .get(&(Prefix::V4(orr_prefix()), 2))
            .map(|r| r.next_hop),
        Some(orr_nh_x()),
        "rank 2 is the vantage-farther path"
    );
}

/// Sendable families for a VPNv6-only test peer.
fn vpn6_sendable() -> Vec<(Afi, Safi)> {
    vec![(Afi::Ipv6, Safi::MplsVpn)]
}

/// A `VPNv4` route from `peer` with an explicit next-hop (identical
/// attributes across sources so only the ORR interior-cost step and the
/// final peer-address tiebreak can decide).
fn vpn_route_at(peer: Ipv4Addr, next_hop: IpAddr, prefix_octet: u8) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(peer, prefix_octet, 100, 100);
    route.next_hop = next_hop;
    route
}

/// A `VPNv6` route from `peer` with an explicit next-hop.
fn vpn6_route_at(peer: Ipv4Addr, next_hop: IpAddr, segment: u16) -> VpnRibRoute {
    let mut route = make_vpn6_rib_route_with_rts(peer, segment, vec![]);
    route.next_hop = next_hop;
    route
}

/// Bring up an iBGP VPN-capable peer with the given ORR vantage and
/// RR-client flag, draining the initial-table `EoR`.
async fn vpn_orr_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    vantage: Option<IpAddr>,
    sendable_families: Vec<(Afi, Safi)>,
    route_reflector_client: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(64);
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
        sendable_families,
        is_ebgp: false,
        route_reflector_client,
        sole_neighbor: false,
        orr_vantage: vantage,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    out_rx
}

/// Announce VPN routes from `peer` through the normal receive path.
async fn announce_vpn(tx: &mpsc::Sender<RibUpdate>, peer: Ipv4Addr, announced: Vec<VpnRibRoute>) {
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(peer),
        announced,
        withdrawn: vec![],
    })
    .await
    .unwrap();
}

/// The VPN divergence scenario: the SAME RD+prefix key from two iBGP
/// PEs with next-hops at node X and node Y, followed by a sync point.
/// Returns the contested key.
async fn announce_divergent_vpn_bests(
    tx: &mpsc::Sender<RibUpdate>,
    prefix_octet: u8,
) -> crate::route::VpnRibRouteKey {
    let route_x = vpn_route_at(ORR_SRC_X, orr_nh_x(), prefix_octet);
    let key = route_x.key();
    announce_vpn(tx, ORR_SRC_X, vec![route_x]).await;
    announce_vpn(
        tx,
        ORR_SRC_Y,
        vec![vpn_route_at(ORR_SRC_Y, orr_nh_y(), prefix_octet)],
    )
    .await;
    let _ = query_vpn_routes(tx).await;
    key
}

/// The composed differentiators: two RR clients bound to different
/// vantages receive DIVERGENT VPN bests for the same RD+prefix — each
/// exits via the PE closest to its own IGP location, not the RR's.
#[tokio::test]
async fn two_vpn_clients_different_vantages_receive_divergent_bests() {
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_a = vpn_orr_peer_up(
        &tx,
        client_a,
        Some(vantage_at_node_a()),
        vpn_sendable(),
        true,
    )
    .await;
    let mut out_b = vpn_orr_peer_up(
        &tx,
        client_b,
        Some(vantage_at_node_b()),
        vpn_sendable(),
        true,
    )
    .await;

    let key = announce_divergent_vpn_bests(&tx, 80).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_vpn(&mut out_a);
    let final_b = drain_final_vpn(&mut out_b);
    assert_eq!(
        final_a.get(&key).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "client at A exits via X (cost 1 < 10)"
    );
    assert_eq!(
        final_b.get(&key).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "client at B exits via Y (cost 1 < 10)"
    );
}

/// RFC 9107 + RFC 7911 composed: an ORR client with Add-Path send ranks
/// its staged top-N by the VANTAGE's interior costs — `path_id` 1 is the
/// vantage-closest exit, not the RR-local best.
#[tokio::test]
async fn vpn_orr_addpath_ranking_uses_vantage_costs() {
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_a) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client_a,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vpn_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_a()),
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::MplsVpn)], 2),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_a).await;

    // Same RD+prefix via X (cost 1 from vantage A) and Y (cost 10).
    let key = announce_divergent_vpn_bests(&tx, 81).await;
    drop(tx);
    handle.await.unwrap();

    let staged = drain_final_vpn(&mut out_a);
    assert_eq!(staged.len(), 2, "both candidates staged under send_max=2");
    assert_eq!(
        staged
            .get(&crate::route::VpnRibRouteKey {
                nlri_key: key.nlri_key,
                path_id: 1,
            })
            .map(|r| r.next_hop),
        Some(orr_nh_x()),
        "path_id 1 = vantage-closest exit (cost 1 via X)"
    );
    assert_eq!(
        staged
            .get(&crate::route::VpnRibRouteKey {
                nlri_key: key.nlri_key,
                path_id: 2,
            })
            .map(|r| r.next_hop),
        Some(orr_nh_y()),
        "path_id 2 = the farther exit (cost 10 via Y)"
    );
}

/// `VPNv6` divergence — the candidate handling is family-agnostic, so
/// the same scenario over SAFI 128 IPv6 keys diverges identically.
#[tokio::test]
async fn two_vpn6_clients_different_vantages_receive_divergent_bests() {
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_a = vpn_orr_peer_up(
        &tx,
        client_a,
        Some(vantage_at_node_a()),
        vpn6_sendable(),
        true,
    )
    .await;
    let mut out_b = vpn_orr_peer_up(
        &tx,
        client_b,
        Some(vantage_at_node_b()),
        vpn6_sendable(),
        true,
    )
    .await;

    let route_x = vpn6_route_at(ORR_SRC_X, orr_nh_x(), 0x60);
    let key = route_x.key();
    announce_vpn(&tx, ORR_SRC_X, vec![route_x]).await;
    announce_vpn(
        &tx,
        ORR_SRC_Y,
        vec![vpn6_route_at(ORR_SRC_Y, orr_nh_y(), 0x60)],
    )
    .await;
    let _ = query_vpn_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_vpn(&mut out_a);
    let final_b = drain_final_vpn(&mut out_b);
    assert_eq!(final_a.get(&key).map(|r| r.next_hop), Some(orr_nh_x()));
    assert_eq!(final_b.get(&key).map(|r| r.next_hop), Some(orr_nh_y()));
}

/// A topology metric flip re-stages ONLY the peers bound to the vantage
/// whose SPF surface changed: the affected client's VPN best flips,
/// while the other vantage's client and a non-ORR client see zero
/// messages.
#[tokio::test(start_paused = true)]
async fn vpn_orr_topology_metric_flip_moves_only_affected_client() {
    use crate::orr::fixtures::{A, X, link_route, v4_interface, v4_neighbor};

    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_c = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut out_a = vpn_orr_peer_up(
        &tx,
        client_a,
        Some(vantage_at_node_a()),
        vpn_sendable(),
        true,
    )
    .await;
    let mut out_b = vpn_orr_peer_up(
        &tx,
        client_b,
        Some(vantage_at_node_b()),
        vpn_sendable(),
        true,
    )
    .await;
    let mut out_c = vpn_orr_peer_up(&tx, client_c, None, vpn_sendable(), true).await;

    let key = announce_divergent_vpn_bests(&tx, 81).await;
    // Steady state reached — empty every channel before the flip.
    let _ = drain_final_vpn(&mut out_a);
    let _ = drain_final_vpn(&mut out_b);
    let _ = drain_final_vpn(&mut out_c);

    // Flip A→X to metric 100: from A the SPF now prefers Y (10 < 100).
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![link_route(
            ORR_FEED,
            A,
            X,
            Some(100),
            &[
                v4_interface(Ipv4Addr::new(10, 0, A, X)),
                v4_neighbor(Ipv4Addr::new(10, 0, X, A)),
            ],
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    advance_orr_resync_ticks(&tx, 1).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_vpn(&mut out_a);
    assert_eq!(
        final_a.get(&key).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "affected client's VPN best flips to Y (cost 10 < 100)"
    );
    assert!(
        out_b.try_recv().is_err(),
        "unaffected vantage's client must see zero messages"
    );
    assert!(
        out_c.try_recv().is_err(),
        "non-ORR client must see zero messages"
    );
}

/// A vantage that does not resolve to a topology node silently falls
/// back to the standard Loc-RIB best: the ORR client's VPN
/// advertisement is identical to a vantage-less peer's.
#[tokio::test]
async fn vpn_orr_unresolved_vantage_falls_back_to_loc_rib_best() {
    let (tx, handle) = orr_rr_manager().await;
    let orr_client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let plain_client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let outside = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let mut out_orr = vpn_orr_peer_up(&tx, orr_client, Some(outside), vpn_sendable(), true).await;
    let mut out_plain = vpn_orr_peer_up(&tx, plain_client, None, vpn_sendable(), true).await;

    let key = announce_divergent_vpn_bests(&tx, 82).await;
    drop(tx);
    handle.await.unwrap();

    let final_orr = drain_final_vpn(&mut out_orr);
    let final_plain = drain_final_vpn(&mut out_plain);
    let unresolved = final_orr
        .get(&key)
        .expect("unresolved-vantage client is advertised the key");
    let plain = final_plain
        .get(&key)
        .expect("vantage-less client is advertised the key");
    assert_eq!(unresolved.next_hop, orr_nh_x(), "the Loc-RIB best");
    assert_eq!(unresolved.next_hop, plain.next_hop);
    assert_eq!(unresolved.attributes, plain.attributes);
    assert_eq!(unresolved.peer, plain.peer);
    assert_eq!(unresolved.nlri, plain.nlri);
}

/// Regression guard: a VPN peer with NO ORR vantage keeps the exact
/// pre-ORR behavior in the divergence scenario — the Loc-RIB best, with
/// no re-advertisement when the losing candidate arrives.
#[tokio::test]
async fn non_orr_vpn_peer_unchanged() {
    let (tx, handle) = orr_rr_manager().await;
    let plain_client = peer_v4(Ipv4Addr::new(10, 0, 0, 5));
    let mut out = vpn_orr_peer_up(&tx, plain_client, None, vpn_sendable(), true).await;

    let key = announce_divergent_vpn_bests(&tx, 83).await;
    drop(tx);
    handle.await.unwrap();

    let mut announces = 0;
    let mut last = None;
    while let Ok(update) = out.try_recv() {
        for route in update.vpn_announce.iter() {
            announces += 1;
            last = Some(route.clone());
        }
        assert_eq!(update.vpn_withdraw.len(), 0);
    }
    assert_eq!(
        announces, 1,
        "the second candidate must not re-stage a non-ORR peer"
    );
    let last = last.unwrap();
    assert_eq!(last.key(), key);
    assert_eq!(last.next_hop, orr_nh_x(), "the Loc-RIB best");
}

/// RFC 4684 composes with VPN-ORR on the WINNER: the RT-Constrain
/// membership gate applies to the vantage winner's Route Targets — the
/// route actually being advertised — not the Loc-RIB best's.
#[tokio::test]
async fn vpn_orr_rtc_filter_applies_to_vantage_winner() {
    let (tx, handle) = orr_rr_manager().await;

    // Same key from two PEs: the Loc-RIB best (X, lower peer address)
    // carries RT 100; the vantage-B winner (Y, cost 1 < 10) carries
    // RT 200.
    let mut route_x = make_vpn_rib_route_with_rts(ORR_SRC_X, 84, vec![rt(100)]);
    route_x.next_hop = orr_nh_x();
    let key = route_x.key();
    let mut route_y = make_vpn_rib_route_with_rts(ORR_SRC_Y, 84, vec![rt(200)]);
    route_y.next_hop = orr_nh_y();
    announce_vpn(&tx, ORR_SRC_X, vec![route_x]).await;
    announce_vpn(&tx, ORR_SRC_Y, vec![route_y]).await;
    let _ = query_vpn_routes(&tx).await;

    // An iBGP RR client at vantage B that negotiated VPNv4 + RTC.
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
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
        sendable_families: vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv4, Safi::RtConstrain)],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    assert!(
        drain_final_vpn(&mut out_rx).is_empty(),
        "strict RFC 4684: empty membership withholds every VPN route"
    );

    // Interest in the LOC-RIB BEST's RT only: the vantage winner (RT
    // 200) misses the gate, so nothing may be advertised — gating on
    // the Loc-RIB best's RT 100 would wrongly announce here.
    send_rtc_interest(&tx, Ipv4Addr::new(10, 0, 0, 3), &[100]).await;
    let _ = query_vpn_routes(&tx).await;
    assert!(
        !drain_final_vpn(&mut out_rx).contains_key(&key),
        "the gate must apply to the vantage winner's RTs, not the Loc-RIB best's"
    );

    // The global best stays X throughout. Demoting only the closer Y now
    // admits X at this client; restoring Y owes a withdrawal, not silence.
    for down in [true, false] {
        tx.send(RibUpdate::NextHopSnapshot {
            down: Arc::new(down.then(orr_nh_y).into_iter().collect()),
        })
        .await
        .unwrap();
        let _ = query_vpn_routes(&tx).await;
        let mut sent = Vec::new();
        let mut withdrawn = Vec::new();
        while let Ok(update) = out_rx.try_recv() {
            sent.extend(update.vpn_announce.iter().map(|row| row.next_hop));
            withdrawn.extend(update.vpn_withdraw.iter().cloned());
        }
        if down {
            assert_eq!(sent, [orr_nh_x()]);
            assert_eq!(withdrawn.len(), 0);
        } else {
            assert_eq!(withdrawn, std::slice::from_ref(&key));
            assert_eq!(sent.len(), 0);
        }
    }

    // Interest in the WINNER's RT: the vantage best flows.
    send_rtc_interest(&tx, Ipv4Addr::new(10, 0, 0, 3), &[200]).await;
    let _ = query_vpn_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();
    let advertised = drain_final_vpn(&mut out_rx);
    assert_eq!(
        advertised.get(&key).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "matching the winner's RT admits the vantage best"
    );
}

/// Split horizon and RFC 4456 reflection suppression run BEFORE the ORR
/// ranking: a cost-0 VPN candidate the target must not receive can
/// never win.
#[tokio::test]
async fn vpn_orr_split_horizon_and_rr_suppression_before_ranking() {
    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_b_v4 = Ipv4Addr::new(10, 0, 0, 3);
    let mut out_b = vpn_orr_peer_up(
        &tx,
        client_b,
        Some(vantage_at_node_b()),
        vpn_sendable(),
        true,
    )
    .await;
    // A non-client iBGP peer bound to the same vantage (the RIB layer
    // trusts PeerUp; the suppression seam must hold regardless).
    let peer_d = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut out_d = vpn_orr_peer_up(
        &tx,
        peer_d,
        Some(vantage_at_node_b()),
        vpn_sendable(),
        false,
    )
    .await;

    // key1 — split-horizon probe: client B's OWN route has interior
    // cost 0 (next-hop at its vantage node); a non-client source offers
    // cost 10 via NH-X.
    let own = vpn_route_at(client_b_v4, vantage_at_node_b(), 85);
    let key1 = own.key();
    announce_vpn(&tx, client_b_v4, vec![own]).await;
    announce_vpn(
        &tx,
        ORR_SRC_X,
        vec![vpn_route_at(ORR_SRC_X, orr_nh_x(), 85)],
    )
    .await;

    // key2 — RR-suppression probe: the cost-0 candidate comes from a
    // NON-client (never reflectable to the non-client target D); client
    // B offers cost 10 via NH-X (client routes reflect to everyone).
    let non_client_route = vpn_route_at(ORR_SRC_Y, vantage_at_node_b(), 86);
    let key2 = non_client_route.key();
    announce_vpn(&tx, ORR_SRC_Y, vec![non_client_route]).await;
    announce_vpn(
        &tx,
        client_b_v4,
        vec![vpn_route_at(client_b_v4, orr_nh_x(), 86)],
    )
    .await;

    let _ = query_vpn_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_vpn(&mut out_b);
    assert_eq!(
        final_b.get(&key1).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "the target's own cost-0 route is split-horizoned before ranking"
    );
    let final_d = drain_final_vpn(&mut out_d);
    assert_eq!(
        final_d.get(&key2).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "the cost-0 non-client candidate is RR-suppressed before ranking"
    );
}

/// A client that establishes AFTER the VPN routes and topology are in
/// place gets its per-vantage best in the initial table dump.
#[tokio::test]
async fn vpn_orr_initial_dump_gets_vantage_best() {
    let (tx, handle) = orr_rr_manager().await;
    let key = announce_divergent_vpn_bests(&tx, 87).await;

    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (out_tx, mut out_b) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client_b,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vpn_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_vpn(&mut out_b);
    assert_eq!(
        final_b.get(&key).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "initial dump carries the vantage best, not the Loc-RIB best"
    );
}

/// A ROUTE-REFRESH replay re-derives the same per-vantage VPN best the
/// live distribution path sent.
#[tokio::test]
async fn vpn_orr_route_refresh_replays_vantage_best() {
    let (tx, handle) = orr_rr_manager().await;
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_b = vpn_orr_peer_up(
        &tx,
        client_b,
        Some(vantage_at_node_b()),
        vpn_sendable(),
        true,
    )
    .await;

    let key = announce_divergent_vpn_bests(&tx, 88).await;
    let _ = drain_final_vpn(&mut out_b);

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: client_b,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let final_b = drain_final_vpn(&mut out_b);
    assert_eq!(
        final_b.get(&key).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "the replay is the vantage best"
    );
}

// ---------------------------------------------------------------------------
// RFC 9494 §4.3 / §4.6 LLGR-stale export gate
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// RFC 9107 labeled-unicast ORR: per-vantage best selection for SAFI 4
// ---------------------------------------------------------------------------

/// An IPv4 labeled route from `peer` with an explicit next-hop (identical
/// attributes across sources so only the ORR interior-cost step and the
/// final peer-address tiebreak can decide).
fn labeled_route_at(
    peer: Ipv4Addr,
    next_hop: IpAddr,
    prefix_octet: u8,
) -> crate::route::LabeledRibRoute {
    let mut route = make_labeled_rib_route(peer, prefix_octet, 100, 100);
    route.next_hop = next_hop;
    route
}

/// Announce labeled routes from `peer` through the normal receive path.
async fn announce_labeled(
    tx: &mpsc::Sender<RibUpdate>,
    peer: Ipv4Addr,
    announced: Vec<crate::route::LabeledRibRoute>,
) {
    tx.send(RibUpdate::LabeledRoutesReceived {
        session_id: 0,
        peer: peer_v4(peer),
        announced,
        withdrawn: vec![],
    })
    .await
    .unwrap();
}

/// The labeled divergence scenario: the SAME prefix key from two iBGP
/// speakers with next-hops at node X and node Y, followed by a sync point.
/// Returns the contested key.
async fn announce_divergent_labeled_bests(
    tx: &mpsc::Sender<RibUpdate>,
    prefix_octet: u8,
) -> crate::route::LabeledRibRouteKey {
    let route_x = labeled_route_at(ORR_SRC_X, orr_nh_x(), prefix_octet);
    let key = route_x.key();
    announce_labeled(tx, ORR_SRC_X, vec![route_x]).await;
    announce_labeled(
        tx,
        ORR_SRC_Y,
        vec![labeled_route_at(ORR_SRC_Y, orr_nh_y(), prefix_octet)],
    )
    .await;
    let _ = query_labeled_routes(tx).await;
    key
}

/// Two RR clients bound to different vantages receive DIVERGENT labeled
/// bests for the same prefix — each exits via the speaker closest to its
/// own IGP location, not the RR's (the SAFI 4 mirror of the VPN test).
#[tokio::test]
async fn two_labeled_clients_different_vantages_receive_divergent_bests() {
    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut out_a = vpn_orr_peer_up(
        &tx,
        client_a,
        Some(vantage_at_node_a()),
        labeled_sendable(),
        true,
    )
    .await;
    let mut out_b = vpn_orr_peer_up(
        &tx,
        client_b,
        Some(vantage_at_node_b()),
        labeled_sendable(),
        true,
    )
    .await;

    let key = announce_divergent_labeled_bests(&tx, 80).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_labeled(&mut out_a);
    let final_b = drain_final_labeled(&mut out_b);
    assert_eq!(
        final_a.get(&key).map(|r| r.next_hop),
        Some(orr_nh_x()),
        "client at A exits via X (cost 1 < 10)"
    );
    assert_eq!(
        final_b.get(&key).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "client at B exits via Y (cost 1 < 10)"
    );
}

/// A topology metric flip re-stages labeled keys ONLY toward the client
/// whose vantage best actually moved — the unaffected vantage and the
/// non-ORR client see zero messages (the vantage-changed dirty resync
/// covers labeled keys).
#[tokio::test(start_paused = true)]
async fn labeled_orr_topology_metric_flip_moves_only_affected_client() {
    use crate::orr::fixtures::{A, X, link_route, v4_interface, v4_neighbor};

    let (tx, handle) = orr_rr_manager().await;
    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let client_c = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let mut out_a = vpn_orr_peer_up(
        &tx,
        client_a,
        Some(vantage_at_node_a()),
        labeled_sendable(),
        true,
    )
    .await;
    let mut out_b = vpn_orr_peer_up(
        &tx,
        client_b,
        Some(vantage_at_node_b()),
        labeled_sendable(),
        true,
    )
    .await;
    let mut out_c = vpn_orr_peer_up(&tx, client_c, None, labeled_sendable(), true).await;

    let key = announce_divergent_labeled_bests(&tx, 81).await;
    // Steady state reached — empty every channel before the flip.
    let _ = drain_final_labeled(&mut out_a);
    let _ = drain_final_labeled(&mut out_b);
    let _ = drain_final_labeled(&mut out_c);

    // Flip A→X to metric 100: from A the SPF now prefers Y (10 < 100).
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced: vec![link_route(
            ORR_FEED,
            A,
            X,
            Some(100),
            &[
                v4_interface(Ipv4Addr::new(10, 0, A, X)),
                v4_neighbor(Ipv4Addr::new(10, 0, X, A)),
            ],
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_labeled_routes(&tx).await;
    advance_orr_resync_ticks(&tx, 1).await;
    drop(tx);
    handle.await.unwrap();

    let final_a = drain_final_labeled(&mut out_a);
    assert_eq!(
        final_a.get(&key).map(|r| r.next_hop),
        Some(orr_nh_y()),
        "affected client's labeled best flips to Y (cost 10 < 100)"
    );
    assert!(
        out_b.try_recv().is_err(),
        "unaffected vantage's client must see zero messages"
    );
    assert!(
        out_c.try_recv().is_err(),
        "non-ORR client must see zero messages"
    );
}

/// ADR-0137: the ORR body gates its per-vantage winner last, immediately
/// before the export chain, with no runner-up fallback; an earlier RFC 1997
/// stop keeps its first denial while the suppression is active.
#[tokio::test(start_paused = true)]
async fn conditional_advertisement_gates_the_orr_winner_after_earlier_gates() {
    use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 34));
    let condition = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 99), 32);
    let compiled = rustbgpd_policy::rpol::RpolFile::parse(
        "policy ctl { term t { if route.prefix == 198.51.100.0/24 { accept } } term rest { reject } }",
    )
    .unwrap()
    .compile_policy("ctl", &[], &mut rustbgpd_policy::sets::SetStore::new())
    .unwrap();
    let set = ConditionalAdvertisementSet {
        definitions: vec![ConditionalAdvertisement {
            name: Arc::from("backup"),
            advertise_policy: rustbgpd_policy::PolicyChain::from_named(vec![
                rustbgpd_policy::NamedPolicy::from_rpol("ctl".to_string(), Arc::new(compiled)),
            ]),
            advertise_if: ConditionalAdvertiseIf::Present,
            condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(
                condition,
            ))],
            condition_policy: None,
            settle_time: Duration::ZERO,
            retiring: false,
        }],
        attachments: [(client.addr().into(), vec![Arc::from("backup")])]
            .into_iter()
            .collect(),
    };
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_conditional_advertisements(set);
    let handle = tokio::spawn(manager.run());
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        register_orr_source(&tx, source).await;
    }
    tx.send(registering_peer_up(peer_v4(ORR_FEED), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, ORR_FEED).await;
    let mut out = orr_client_peer_up(&tx, client, Some(vantage_at_node_b())).await;
    announce_divergent_bests(&tx).await;
    assert!(
        !drain_final_unicast(&mut out).contains_key(&orr_prefix_key()),
        "pending suppresses the winner, with no runner-up fallback"
    );
    let explain = query_explain_advertised_route(&tx, client, Prefix::V4(orr_prefix())).await;
    assert_eq!(explain.orr_vantage, Some(vantage_at_node_b()));
    let stop = |explain: &crate::update::ExplainAdvertisedRoute| {
        explain
            .gates
            .iter()
            .find(|step| step.verdict == crate::update::ExportGateVerdict::Stop)
            .map(|step| step.code)
    };
    assert_eq!(stop(&explain), Some("conditional_advertisement_suppressed"));

    // An RFC 1997 winner reports its own, earlier stop.
    let no_advertise =
        super::unicast::with_no_advertise(ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y()));
    announce_unicast(&tx, ORR_SRC_Y, vec![no_advertise]).await;
    let explain = query_explain_advertised_route(&tx, client, Prefix::V4(orr_prefix())).await;
    assert_eq!(stop(&explain), Some("no_advertise_suppressed"));
    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y())],
    )
    .await;

    // The condition arrives (settle_time 0): the winner is announced by the
    // bounded resync.
    announce_unicast(
        &tx,
        ORR_SRC_X,
        vec![ibgp_route(condition, ORR_SRC_X, orr_nh_x())],
    )
    .await;
    let next_hop = tokio::time::timeout(Duration::from_mins(1), async {
        loop {
            let update = out.recv().await.expect("outbound open");
            if let Some(route) = update
                .announce
                .iter()
                .find(|route| route.prefix == Prefix::V4(orr_prefix()))
            {
                break route.next_hop;
            }
        }
    })
    .await
    .expect("the transition re-advertises the ORR winner");
    assert_eq!(next_hop, orr_nh_y(), "vantage B keeps the Y exit");
    drop(tx);
    handle.await.unwrap();
}

// --- BGP-LS bursts and the ORR cache (wire-visible behaviour) -------------

/// The first fixture link, A→X, re-advertised with `metric`. From vantage
/// A the scenario prefix exits via NH-X while this stays below 10.
pub(super) fn a_x_link(metric: u32) -> crate::route::BgpLsRibRoute {
    use crate::orr::fixtures::{A, X, link_route, v4_interface, v4_neighbor};
    link_route(
        ORR_FEED,
        A,
        X,
        Some(metric),
        &[
            v4_interface(Ipv4Addr::new(10, 0, A, X)),
            v4_neighbor(Ipv4Addr::new(10, 0, X, A)),
        ],
    )
}

/// The B→Y link re-advertised with `metric`: it moves no cost seen from
/// vantage A.
fn b_y_link(metric: u32) -> crate::route::BgpLsRibRoute {
    use crate::orr::fixtures::{B, Y, link_route, v4_interface, v4_neighbor};
    link_route(
        ORR_FEED,
        B,
        Y,
        Some(metric),
        &[
            v4_interface(Ipv4Addr::new(10, 0, B, Y)),
            v4_neighbor(Ipv4Addr::new(10, 0, Y, B)),
        ],
    )
}

pub(super) fn feed_update(
    announced: Vec<crate::route::BgpLsRibRoute>,
    withdrawn: Vec<crate::route::BgpLsRouteKey>,
) -> RibUpdate {
    RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_FEED),
        announced,
        withdrawn,
    }
}

/// The divergence scenario driven without the actor loop: one RR client
/// bound to vantage A, registered for export over a channel of
/// `client_capacity`, with the scenario prefix learned via NH-X and NH-Y.
struct OrrClientBurst {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    out: mpsc::Receiver<OutboundRouteUpdate>,
}

impl OrrClientBurst {
    fn new(client_capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(128);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 255, 0, 1)),
            BgpMetrics::new(),
        );
        for source in [ORR_SRC_X, ORR_SRC_Y] {
            let mut registration = registering_peer_up(peer_v4(source), 0);
            if let RibUpdate::PeerUp {
                is_ebgp, peer_asn, ..
            } = &mut registration
            {
                *is_ebgp = false;
                *peer_asn = 65000;
            }
            manager.handle_update(registration);
        }
        manager.handle_update(registering_peer_up(peer_v4(ORR_FEED), 0));
        manager.handle_update(feed_update(
            crate::orr::fixtures::square_topology(ORR_FEED),
            vec![],
        ));
        let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
        let (outbound_tx, out) = mpsc::channel(client_capacity);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer: client,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: Some(vantage_at_node_a()),
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        for (source, next_hop) in [(ORR_SRC_X, orr_nh_x()), (ORR_SRC_Y, orr_nh_y())] {
            manager.handle_update(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: peer_v4(source),
                announced: vec![ibgp_route(orr_prefix(), source, next_hop)],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            drain_route_chunks(&mut manager);
        }
        Self { manager, tx, out }
    }

    /// Queue `updates` back to back, then dispatch them as the actor loop
    /// does, delivering the client's envelopes after each. Returns whether
    /// each left an ORR rebuild owed, and every next hop announced.
    fn dispatch_queued(&mut self, updates: Vec<RibUpdate>) -> (Vec<bool>, Vec<IpAddr>) {
        for update in updates {
            self.tx.try_send(update).unwrap();
        }
        let (mut owed, mut next_hops) = (Vec::new(), Vec::new());
        while let Some(update) = self.manager.try_recv_primary() {
            self.manager.handle_update(update);
            let still_owed = self.manager.orr_rebuild_owed_updates > 0;
            owed.push(still_owed);
            if !still_owed && !self.manager.dirty_peers.is_empty() {
                while self.manager.resync_dirty_peers_bounded() {}
            }
            next_hops.extend(self.announced_next_hops());
        }
        (owed, next_hops)
    }

    /// The next hop of every announcement of the scenario prefix queued to
    /// the client, in order.
    fn announced_next_hops(&mut self) -> Vec<IpAddr> {
        let mut next_hops = Vec::new();
        while let Ok(update) = self.out.try_recv() {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            next_hops.extend(
                update
                    .announce
                    .iter()
                    .filter(|route| route.prefix == Prefix::V4(orr_prefix()))
                    .map(|route| route.next_hop),
            );
        }
        next_hops
    }
}

/// An ORR-bound client is sent the net change of a queued BGP-LS burst and
/// nothing for a topology that only existed inside it: a metric flip that
/// is restored, or a link withdrawn and re-announced, sends nothing, where
/// the same UPDATEs dispatched with nothing queued behind them each send
/// their own flip.
#[test]
fn orr_client_receives_only_the_net_change_of_a_queued_bgpls_burst() {
    net_change_of_a_queued_bgpls_burst(feed_update);
}

/// The same burst as a session sends it, each UPDATE charged to the
/// session's ingest budget: the rebuild is owed and coalesced exactly as
/// for the bare messages.
#[test]
fn orr_client_receives_only_the_net_change_of_a_metered_bgpls_burst() {
    let budget = crate::ingest_budget::IngestBudget::new();
    net_change_of_a_queued_bgpls_burst(|announced, withdrawn| {
        let update = feed_update(announced, withdrawn).metered(&budget);
        assert!(matches!(update, RibUpdate::SessionRoutes { .. }));
        update
    });
    assert_eq!(budget.unfinished(), 0);
}

fn net_change_of_a_queued_bgpls_burst(
    feed_update: impl Fn(
        Vec<crate::route::BgpLsRibRoute>,
        Vec<crate::route::BgpLsRouteKey>,
    ) -> RibUpdate,
) {
    let mut burst = OrrClientBurst::new(64);
    assert_eq!(burst.announced_next_hops(), vec![orr_nh_x()]);

    let restored = burst.dispatch_queued(vec![
        feed_update(vec![a_x_link(100)], vec![]),
        feed_update(vec![a_x_link(1)], vec![]),
    ]);
    assert_eq!(
        restored,
        (vec![true, false], vec![]),
        "a flip restored inside the burst reached the client"
    );

    let reannounced = burst.dispatch_queued(vec![
        feed_update(vec![], vec![a_x_link(1).key()]),
        feed_update(vec![a_x_link(1)], vec![]),
    ]);
    assert_eq!(
        reannounced,
        (vec![true, false], vec![]),
        "a link withdrawn and re-announced inside the burst reached the client"
    );

    let net = burst.dispatch_queued(vec![
        feed_update(vec![a_x_link(100)], vec![]),
        feed_update(vec![b_y_link(2)], vec![]),
    ]);
    assert_eq!(net, (vec![true, false], vec![orr_nh_y()]));

    // With nothing queued behind it, each UPDATE sends its own flip.
    let mut alone = Vec::new();
    for metric in [1, 100] {
        alone.extend(
            burst
                .dispatch_queued(vec![feed_update(vec![a_x_link(metric)], vec![])])
                .1,
        );
    }
    assert_eq!(alone, vec![orr_nh_x(), orr_nh_y()]);
}

/// A burst longer than the coalescing bound rebuilds at the bound with
/// BGP-LS UPDATEs still queued, so a feed that never leaves the queue empty
/// cannot hold the client on an old topology.
#[test]
fn bgpls_burst_rebuilds_the_orr_cache_at_the_coalescing_bound() {
    let mut burst = OrrClientBurst::new(64);
    let _ = burst.announced_next_hops();
    let bound = usize::try_from(ORR_REBUILD_COALESCE_MAX).unwrap();
    // Every UPDATE up to the bound raises the A→X metric past the A→Y
    // cost; the one queued behind the bound restores it.
    let (owed, next_hops) = burst.dispatch_queued(
        (0..=ORR_REBUILD_COALESCE_MAX)
            .map(|index| {
                let metric = if index == ORR_REBUILD_COALESCE_MAX {
                    1
                } else {
                    100 + index
                };
                feed_update(vec![a_x_link(metric)], vec![])
            })
            .collect(),
    );
    assert!(owed[..bound - 1].iter().all(|&owed| owed));
    assert!(
        !owed[bound - 1],
        "the UPDATE at the bound rebuilds with one more still queued"
    );
    assert_eq!(
        next_hops,
        vec![orr_nh_y(), orr_nh_x()],
        "the flip at the bound, then the last UPDATE's restore"
    );
}

/// A due timer whose admission cutoff is exhausted ends the burst: the
/// UPDATE rebuilds in its own turn though another BGP-LS UPDATE is queued.
#[test]
fn bgpls_burst_ends_at_an_exhausted_expiry_cutoff() {
    let mut burst = OrrClientBurst::new(64);
    let _ = burst.announced_next_hops();
    let now = tokio::time::Instant::now();
    burst
        .manager
        .expiry_cutoffs
        .observe(ExpiryTimer::GrStale, Some(now), now, 1);
    let ended = burst.dispatch_queued(vec![
        feed_update(vec![a_x_link(100)], vec![]),
        feed_update(vec![a_x_link(1)], vec![]),
    ]);
    assert_eq!(ended, (vec![false, false], vec![orr_nh_y(), orr_nh_x()]));
}

/// A direct ORR rebuild whose caller discards the changed set (a vantage
/// bind at session up) first pays a rebuild still owed for received BGP-LS
/// UPDATEs, with its resync; otherwise the refreshed cache would hide the
/// change from the later rebuild and the bound client would never move.
#[test]
fn direct_orr_rebuild_pays_an_owed_rebuild_with_its_resync() {
    let mut burst = OrrClientBurst::new(64);
    let _ = burst.announced_next_hops();
    burst
        .manager
        .handle_bgpls_routes_received(peer_v4(ORR_FEED), vec![a_x_link(100)], vec![]);
    assert!(burst.manager.orr_rebuild_owed_updates > 0);
    let _ = burst.manager.recompute_orr_owned();
    assert_eq!(burst.manager.orr_rebuild_owed_updates, 0);
    assert!(
        burst
            .manager
            .dirty_peers
            .contains(&peer_v4(Ipv4Addr::new(10, 0, 0, 2))),
        "paying the owed rebuild marks the affected client dirty for the resync tick"
    );
    let _ = burst.manager.resync_dirty_peers_bounded();
    assert_eq!(burst.announced_next_hops(), vec![orr_nh_y()]);
}

/// Binding a new ORR peer while an ORR rebuild is owed must pay the owed
/// rebuild before inserting the registering peer into `peer_orr_vantage`:
/// existing clients on the changed vantage get their resync, and the newly
/// registering peer receives its initial table once rather than once from
/// the owed resync and again from `send_initial_table`.
#[test]
fn orr_vantage_bind_pays_owed_rebuild_before_binding_new_peer() {
    let mut burst = OrrClientBurst::new(64);
    assert_eq!(burst.announced_next_hops(), vec![orr_nh_x()]);
    burst
        .manager
        .handle_bgpls_routes_received(peer_v4(ORR_FEED), vec![a_x_link(100)], vec![]);
    assert!(burst.manager.orr_rebuild_owed_updates > 0);

    let newcomer = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (outbound_tx, mut newcomer_out) = mpsc::channel(64);
    burst.manager.handle_peer_up(
        newcomer,
        super::super::PeerUpRegistration {
            session_id: 1,
            supersedes: None,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: Some(vantage_at_node_a()),
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        },
    );

    assert_eq!(burst.manager.orr_rebuild_owed_updates, 0);
    assert!(
        !burst.manager.dirty_peers.contains(&newcomer),
        "owed ORR resync must not mark the registering peer dirty or block its initial dump"
    );
    assert!(
        !burst
            .manager
            .eor_pending(newcomer)
            .contains(&(Afi::Ipv4, Safi::Unicast)),
        "registering peer's initial dump must deliver its End-of-RIB"
    );
    assert!(
        burst
            .manager
            .dirty_peers
            .contains(&peer_v4(Ipv4Addr::new(10, 0, 0, 2))),
        "existing bound client is marked dirty by the owed rebuild"
    );
    let _ = burst.manager.resync_dirty_peers_bounded();
    assert_eq!(
        burst.announced_next_hops(),
        vec![orr_nh_y()],
        "existing bound client receives the owed resync on the tick"
    );
    let mut newcomer_next_hops = Vec::new();
    let mut newcomer_eors = 0usize;
    while let Ok(update) = newcomer_out.try_recv() {
        newcomer_eors += usize::from(update.end_of_rib.contains(&(Afi::Ipv4, Safi::Unicast)));
        newcomer_next_hops.extend(
            update
                .announce
                .iter()
                .filter(|route| route.prefix == Prefix::V4(orr_prefix()))
                .map(|route| route.next_hop),
        );
    }
    assert_eq!(newcomer_eors, 1, "initial dump sends one End-of-RIB");
    assert_eq!(
        newcomer_next_hops,
        vec![orr_nh_y()],
        "registering peer must receive the initial table once, not twice"
    );
}

/// Drive one poll of a pinned future, returning `true` if it completed.
async fn poll_once<F: std::future::Future + Unpin>(future: &mut F) -> bool {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut *future).poll(cx).is_ready())
    })
    .await
}

/// The actor loop runs nothing but the queued BGP-LS UPDATEs while a
/// rebuild is owed. A dirty client's resync tick that comes due during a
/// burst must not restage it from the pre-burst cache: the client is sent
/// the post-burst best only.
#[tokio::test(start_paused = true)]
async fn resync_tick_due_inside_a_bgpls_burst_waits_for_the_orr_rebuild() {
    // The initial End-of-RIB fills the one-slot channel, so the scenario
    // prefix is never sent and the client waits on a resync tick.
    let mut burst = OrrClientBurst::new(1);
    assert!(burst.manager.resync_tick_pending());
    assert!(
        burst.manager.owing_runnable(),
        "fixture arms the 10 ms backlog resync interval"
    );
    assert_eq!(burst.announced_next_hops(), Vec::<IpAddr>::new());

    for update in [
        feed_update(vec![a_x_link(100)], vec![]),
        feed_update(vec![a_x_link(101)], vec![]),
        feed_update(vec![b_y_link(2)], vec![]),
    ] {
        burst.tx.try_send(update).unwrap();
    }
    let OrrClientBurst {
        manager,
        tx,
        mut out,
    } = burst;
    drop(tx);
    // Poll 1 arms `resync_sleep` at t=0, dispatches UPDATE #1 and UPDATE #2,
    // peeks UPDATE #3 (`orr_rebuild_owed_updates == 2`), and yields mid-burst
    // inside `drain_ready_updates`.
    let mut actor = Box::pin(manager.run_actor());
    assert!(!poll_once(&mut actor).await, "actor must yield mid-burst");
    // Advance paused time strictly past any resync interval while the burst
    // is suspended between UPDATE #2 and UPDATE #3.
    tokio::time::advance(DIRTY_RESYNC_INTERVAL + Duration::from_millis(50)).await;
    drop(actor.await);

    let mut next_hops = Vec::new();
    while let Ok(update) = out.try_recv() {
        next_hops.extend(
            update
                .announce
                .iter()
                .filter(|route| route.prefix == Prefix::V4(orr_prefix()))
                .map(|route| route.next_hop),
        );
    }
    assert!(
        !next_hops.is_empty() && next_hops.iter().all(|next_hop| *next_hop == orr_nh_y()),
        "the client was staged from the pre-burst cache: {next_hops:?}"
    );
}

fn drain_orr_and_gr_events(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    gr_prefix: Ipv4Prefix,
    events: &mut Vec<String>,
) {
    while let Ok(update) = rx.try_recv() {
        for route in update.announce.iter() {
            if route.prefix == Prefix::V4(orr_prefix()) {
                events.push(format!("orr:{}", route.next_hop));
            }
        }
        for &(prefix, _) in update.unicast_withdrawals() {
            if prefix == Prefix::V4(gr_prefix) {
                events.push("gr_expired".to_string());
            }
        }
    }
}

fn arm_gr_stale_peer_for_burst(
    burst: &mut OrrClientBurst,
    gr_peer: PeerId,
    gr_prefix: Ipv4Prefix,
    deadline: tokio::time::Instant,
) {
    let mut gr_up = registering_peer_up(gr_peer, 0);
    if let RibUpdate::PeerUp {
        is_ebgp, peer_asn, ..
    } = &mut gr_up
    {
        *is_ebgp = false;
        *peer_asn = 65000;
    }
    burst.manager.handle_update(gr_up);
    burst.manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: gr_peer,
        announced: vec![ibgp_route(
            gr_prefix,
            Ipv4Addr::new(10, 0, 99, 1),
            orr_nh_x(),
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut burst.manager);
    while burst.out.try_recv().is_ok() {}
    burst.manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: gr_peer,
        session_id: 0,
        restart_time: 60,
        stale_routes_time: 60,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    burst.manager.gr_stale_deadlines.insert(gr_peer, deadline);
}

/// A timer that first becomes due mid-BGP-LS-burst captures its admission
/// cutoff before the burst's loop-top `continue` drains the next queued
/// UPDATE, so post-deadline BGP-LS UPDATEs do not enlarge the cutoff and
/// cannot delay the expiry behind the burst.
#[tokio::test(start_paused = true)]
async fn expiry_cutoff_is_captured_mid_bgpls_burst_before_post_deadline_updates() {
    let mut burst = OrrClientBurst::new(64);
    assert_eq!(burst.announced_next_hops(), vec![orr_nh_x()]);

    // Arm a GR stale route at t=1s; paused time stays at t=0 until the test
    // advances it mid-burst so OS scheduling cannot make the timer due early.
    let gr_peer = peer_v4(Ipv4Addr::new(10, 0, 99, 1));
    let gr_prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24);
    arm_gr_stale_peer_for_burst(
        &mut burst,
        gr_peer,
        gr_prefix,
        tokio::time::Instant::now() + Duration::from_secs(1),
    );

    let OrrClientBurst {
        mut manager,
        tx,
        out,
    } = burst;
    let metrics = manager.metrics.clone();
    let spf_before = counter_metric_value(&metrics, "bgp_orr_spf_runs_total");
    let spf_at_update_4 = Arc::new(std::sync::Mutex::new(None));
    let spf_at_update_4_hook = Arc::clone(&spf_at_update_4);
    let metrics_for_hook = metrics.clone();
    let out = Arc::new(std::sync::Mutex::new(out));
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let out_for_hook = Arc::clone(&out);
    let events_for_hook = Arc::clone(&events);
    let tx_hook = std::sync::Mutex::new(Some(tx.clone()));
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen_for_hook = Arc::clone(&seen);
    manager.test_primary_update_hook = Some(Arc::new(move |update| {
        if matches!(update, RibUpdate::BgpLsRoutesReceived { .. }) {
            let n = seen_for_hook.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if n == 3 {
                // Post-deadline UPDATE #4 restores A→X to metric 1: if the
                // cutoff was not captured before UPDATE #3, #4 coalesces into
                // the burst and cancels #1's flip before expiry fires.
                if let Some(sender) = tx_hook.lock().unwrap().take() {
                    sender
                        .try_send(feed_update(vec![a_x_link(1)], vec![]))
                        .unwrap();
                }
            } else if n == 4 {
                // Record the ORR rebuild count and expiry withdrawal visible
                // before post-deadline UPDATE #4 runs: the cutoff must already
                // have ended the burst (one SPF rebuild) and expired GR.
                *spf_at_update_4_hook.lock().unwrap() = Some(counter_metric_value(
                    &metrics_for_hook,
                    "bgp_orr_spf_runs_total",
                ));
                drain_orr_and_gr_events(
                    &mut out_for_hook.lock().unwrap(),
                    gr_prefix,
                    &mut events_for_hook.lock().unwrap(),
                );
            }
        }
    }));
    for update in [
        feed_update(vec![a_x_link(100)], vec![]),
        feed_update(vec![a_x_link(101)], vec![]),
        feed_update(vec![b_y_link(2)], vec![]),
    ] {
        tx.try_send(update).unwrap();
    }
    drop(tx);
    // Poll at t=0 (before GrStale is due) until UPDATE #1 and UPDATE #2 have
    // been dispatched and the actor yields mid-burst with only pre-deadline
    // UPDATE #3 queued. Loop so a slow UPDATE #1 hitting the wall-clock flush
    // budget still advances to UPDATE #2 before paused time moves.
    let mut actor = Box::pin(manager.run_actor());
    while seen.load(std::sync::atomic::Ordering::SeqCst) < 2 {
        assert!(!poll_once(&mut actor).await, "actor must yield mid-burst");
    }
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    // Advance paused time past the GrStale deadline while only UPDATE #3 is
    // queued; Poll 2 must capture cutoff=1 before draining UPDATE #3.
    tokio::time::advance(Duration::from_secs(2)).await;
    let mut manager = actor.await;
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 4);
    assert!(!manager.gr_stale_deadlines.contains_key(&gr_peer));

    assert_eq!(
        *spf_at_update_4.lock().unwrap(),
        Some(spf_before + 1.0),
        "mid-burst expiry cutoff must rebuild the ORR cache before post-deadline UPDATE #4"
    );
    assert_eq!(
        counter_metric_value(&metrics, "bgp_orr_spf_runs_total"),
        spf_before + 2.0,
        "post-deadline UPDATE #4 must run its own ORR rebuild after expiry"
    );
    assert_eq!(
        *events.lock().unwrap(),
        vec!["gr_expired".to_string()],
        "GR expiry must run and withdraw its route before post-deadline UPDATE #4"
    );
    while manager.resync_dirty_peers_bounded() {}
    assert!(manager.dirty_peers.is_empty());
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(
        orr_peer_exports(&manager, client)
            .into_iter()
            .map(|(prefix, next_hop, _)| (prefix, next_hop))
            .collect::<Vec<_>>(),
        vec![(Prefix::V4(orr_prefix()), orr_nh_x())],
        "after the resync tick, the ORR client holds the route UPDATE #4 selects"
    );
}

/// A seeded feed of the fixture's BGP-LS changes: the A→X and B→Y links
/// moved to a new metric, withdrawn, re-announced unchanged, or both moved
/// in one UPDATE.
fn seeded_bgpls_feed(seed: u64, len: usize) -> Vec<RibUpdate> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            match (state >> 33) % 7 {
                0 => feed_update(vec![a_x_link(1)], vec![]),
                1 => feed_update(vec![a_x_link(100)], vec![]),
                2 => feed_update(vec![b_y_link(1)], vec![]),
                3 => feed_update(vec![b_y_link(50)], vec![]),
                4 => feed_update(vec![], vec![a_x_link(1).key()]),
                5 => feed_update(vec![], vec![b_y_link(1).key()]),
                _ => feed_update(vec![a_x_link(5), b_y_link(2)], vec![]),
            }
        })
        .collect()
}

impl OrrClientBurst {
    /// The client's Adj-RIB-Out, sorted.
    fn exports(&self) -> Vec<(Prefix, IpAddr)> {
        let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
        let mut exports: Vec<_> = self.manager.adj_ribs_out[&client]
            .iter()
            .map(|route| (route.prefix, route.next_hop))
            .collect();
        exports.sort_unstable();
        exports
    }

    fn spf_runs(&self) -> f64 {
        counter_metric_value(&self.manager.metrics, "bgp_orr_spf_runs_total")
    }
}

/// Coalescing oracle: the same seeded BGP-LS UPDATEs, queued as one burst
/// or dispatched one per turn, leave the ORR-bound client with the same
/// exports and the ORR cache with the same signatures, and the client's last
/// announcement in either stream matches its exports. The burst pays at
/// most one SPF set; one-per-turn pays one per changing UPDATE.
#[test]
fn queued_bgpls_burst_exports_equal_one_update_per_turn() {
    let (mut moved, mut coalesced) = (0, 0);
    for seed in 0..64 {
        let len = 2 + usize::try_from(seed % 11).unwrap();
        let mut burst = OrrClientBurst::new(256);
        let mut alone = OrrClientBurst::new(256);
        let initial = burst.exports();
        assert_eq!(initial, alone.exports());
        let _ = (burst.announced_next_hops(), alone.announced_next_hops());

        let (burst_before, alone_before) = (burst.spf_runs(), alone.spf_runs());
        let (owed, burst_sent) = burst.dispatch_queued(seeded_bgpls_feed(seed, len));
        assert_eq!(owed.len(), len, "seed {seed}: one burst");
        let mut alone_sent = Vec::new();
        for update in seeded_bgpls_feed(seed, len) {
            alone_sent.extend(alone.dispatch_queued(vec![update]).1);
        }
        let burst_spf = burst.spf_runs() - burst_before;
        let alone_spf = alone.spf_runs() - alone_before;

        assert_eq!(burst.exports(), alone.exports(), "seed {seed}: exports");
        assert_eq!(
            burst.manager.orr.signatures, alone.manager.orr.signatures,
            "seed {seed}: ORR cache"
        );
        for (sent, client) in [(&burst_sent, &burst), (&alone_sent, &alone)] {
            if let Some(last) = sent.last() {
                assert!(
                    client
                        .exports()
                        .contains(&(Prefix::V4(orr_prefix()), *last)),
                    "seed {seed}: last announcement {last} is not exported"
                );
            }
        }
        // One vantage: an SPF set is one run. The burst's single rebuild
        // runs none when the vantage ends unresolved.
        assert!(
            burst_spf <= 1.0 && burst_spf <= alone_spf,
            "seed {seed}: {burst_spf} SPF sets in the burst, {alone_spf} one per turn"
        );
        moved += usize::from(burst.exports() != initial);
        coalesced += usize::from(burst_spf > 0.0 && alone_spf > 1.0);
    }
    assert!(
        moved > 0 && coalesced > 0,
        "the feed never moved the client ({moved}) or never coalesced ({coalesced})"
    );
}

/// An ORR client under a unicast row cursor: its export for a key is its
/// vantage best, not the Loc-RIB best. When that vantage best changes on a
/// row the cursor has passed while the Loc-RIB best stays, the pass reports
/// the key as affected only, and the row is visited again. Red when a pass
/// logs only the keys whose best changed: the client keeps the old path.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the topology, the walk and the change form one scenario"
)]
fn orr_client_non_best_change_behind_a_row_cursor_is_revisited() {
    use super::super::outbound_owing::OwedFamily;
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const ROWS: u8 = 40;
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_outbound_row_credit(16);
    manager.test_force_ungrouped = true;
    manager.flush_poll_budget = Duration::ZERO;
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        let mut registration = registering_peer_up(peer_v4(source), 0);
        if let RibUpdate::PeerUp {
            is_ebgp, peer_asn, ..
        } = &mut registration
        {
            *is_ebgp = false;
            *peer_asn = 65000;
        }
        manager.handle_update(registration);
    }
    manager.handle_update(registering_peer_up(peer_v4(ORR_FEED), 0));
    manager.handle_update(feed_update(
        crate::orr::fixtures::square_topology(ORR_FEED),
        vec![],
    ));
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (outbound_tx, mut out) = mpsc::channel(4096);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    while out.try_recv().is_ok() {}
    manager.owe_eor(client, V4);
    manager.owe_whole_family(client, OwedFamily::IPV4_UNICAST);
    let prefix = |index: u8| Ipv4Prefix::new(Ipv4Addr::new(198, 51, index, 0), 24);
    let announce = |manager: &mut RibManager, source: Ipv4Addr, announced: Vec<Route>| {
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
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
    for (source, next_hop) in [(ORR_SRC_X, orr_nh_x()), (ORR_SRC_Y, orr_nh_y())] {
        let routes = (0..ROWS)
            .map(|index| ibgp_route(prefix(index), source, next_hop))
            .collect();
        announce(&mut manager, source, routes);
    }
    assert!(out.try_recv().is_err(), "owed, not staged");
    // Every announcement written so far: prefix, next hop, communities.
    let mut written: Vec<(Prefix, IpAddr, bool)> = Vec::new();
    let mut markers = 0;
    let mut write = |out: &mut mpsc::Receiver<OutboundRouteUpdate>,
                     written: &mut Vec<(Prefix, IpAddr, bool)>| {
        while let Ok(update) = out.try_recv() {
            for route in update.announce.iter() {
                let tagged = format!("{:?}", route.attributes).contains("Communities");
                written.push((route.prefix, route.next_hop, tagged));
            }
            markers += update.end_of_rib.len();
        }
    };
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
        write(&mut out, &mut written);
    }
    assert!(manager.owes_whole(client, OwedFamily::IPV4_UNICAST));
    let (passed, next_hop, _) = written[0];
    assert_eq!(
        next_hop,
        orr_nh_y(),
        "the vantage best, not the Loc-RIB best"
    );
    let Prefix::V4(passed_v4) = passed else {
        unreachable!("IPv4 fixture");
    };
    assert_eq!(
        manager.loc_rib.get(&passed).map(|route| route.peer),
        Some(peer_v4(ORR_SRC_X))
    );
    // The vantage best gains a community; the Loc-RIB best stays.
    let mut changed = ibgp_route(passed_v4, ORR_SRC_Y, orr_nh_y());
    changed.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(100),
        PathAttribute::Communities(vec![0xFDE8_0001]),
    ]);
    let before = written.len();
    announce(&mut manager, ORR_SRC_Y, vec![changed]);
    assert_eq!(
        manager.loc_rib.get(&passed).map(|route| route.peer),
        Some(peer_v4(ORR_SRC_X)),
        "the best did not change"
    );
    for _ in 0..1000 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        write(&mut out, &mut written);
    }
    assert!(!manager.owes(client, V4));
    assert!(
        written[before..].contains(&(passed, orr_nh_y(), true)),
        "the vantage best's change behind the cursor is lost"
    );
    assert_eq!(markers, 1);
}

// ---------------------------------------------------------------------------
// Paced ORR resync: one ORR client per turn after a topology change
// ---------------------------------------------------------------------------

type OrrClientReceivers = Vec<(PeerId, mpsc::Receiver<OutboundRouteUpdate>)>;

fn setup_orr_pacing_manager(
    clients: &[(PeerId, Option<IpAddr>)],
    prefixes: &[Ipv4Prefix],
    client_capacity: usize,
) -> (RibManager, mpsc::Sender<RibUpdate>, OrrClientReceivers) {
    let (tx, rx) = mpsc::channel(256);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        let mut registration = registering_peer_up(peer_v4(source), 0);
        if let RibUpdate::PeerUp {
            is_ebgp, peer_asn, ..
        } = &mut registration
        {
            *is_ebgp = false;
            *peer_asn = 65000;
        }
        manager.handle_update(registration);
    }
    manager.handle_update(registering_peer_up(peer_v4(ORR_FEED), 0));
    manager.handle_update(feed_update(
        crate::orr::fixtures::square_topology(ORR_FEED),
        vec![],
    ));

    let mut receivers = Vec::with_capacity(clients.len());
    for &(peer, vantage) in clients {
        let (outbound_tx, out_rx) = mpsc::channel(client_capacity);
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
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: vantage,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        receivers.push((peer, out_rx));
    }

    for (source, next_hop) in [(ORR_SRC_X, orr_nh_x()), (ORR_SRC_Y, orr_nh_y())] {
        let routes = prefixes
            .iter()
            .map(|&prefix| ibgp_route(prefix, source, next_hop))
            .collect();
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
        drain_route_chunks(&mut manager);
    }
    for (_, rx) in &mut receivers {
        let _ = drain_final_unicast(rx);
    }
    (manager, tx, receivers)
}

fn orr_peer_exports(manager: &RibManager, peer: PeerId) -> Vec<(Prefix, IpAddr, Arc<AttrSet>)> {
    let mut rows: Vec<_> = manager
        .adj_ribs_out
        .get(&peer)
        .map(|rib| {
            rib.iter()
                .map(|route| (route.prefix, route.next_hop, route.attributes.clone()))
                .collect()
        })
        .unwrap_or_default();
    rows.sort_unstable_by_key(|a| (a.0, a.1));
    rows
}

fn total_dirty_resync_ticks(metrics: &BgpMetrics) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_rib_dirty_resync_total")
        .map_or(0.0, |family| {
            family
                .get_metric()
                .iter()
                .map(|metric| metric.get_counter().get_value())
                .sum()
        })
}

/// A topology change that flips all `K` bound ORR clients must do flat work in
/// the longest single turn across `K = 8` and `K = 32`: zero whole-table builds
/// in the BGP-LS turn itself, and at most one client build per resync tick.
#[test]
fn orr_topology_change_work_per_turn_is_flat_across_8_and_32_clients() {
    const PREFIXES: usize = 48;
    let prefixes: Vec<Ipv4Prefix> = (0..PREFIXES)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, u8::try_from(i).unwrap(), 0), 24))
        .collect();

    let measure = |client_count: usize| -> (usize, usize, usize) {
        let clients: Vec<_> = (0..client_count)
            .map(|i| {
                (
                    peer_v4(Ipv4Addr::new(10, 10, 0, u8::try_from(i + 1).unwrap())),
                    Some(vantage_at_node_a()),
                )
            })
            .collect();
        let (mut manager, _tx, mut receivers) = setup_orr_pacing_manager(&clients, &prefixes, 64);

        let before_builds = manager.adj_rib_out_commit_stats.resync_builds;
        let ((), topo_work) = grouped_move_work::measured(|| {
            manager.handle_update(feed_update(vec![a_x_link(100)], vec![]));
        });
        let topo_builds = manager.adj_rib_out_commit_stats.resync_builds - before_builds;
        let topo_rows = topo_work.total("resync winner rows");
        assert_eq!(
            topo_builds, 0,
            "K={client_count}: topology turn must defer ORR resyncs to the bounded tick"
        );
        assert_eq!(
            topo_rows, 0,
            "K={client_count}: topology turn must walk zero resync winner rows"
        );
        assert_eq!(manager.dirty_peers.len(), client_count);

        let mut max_builds = topo_builds;
        let mut max_rows = topo_rows;
        let mut ticks = 0usize;
        while !manager.dirty_peers.is_empty() {
            let builds_before = manager.adj_rib_out_commit_stats.resync_builds;
            let (backlog, work) =
                grouped_move_work::measured(|| manager.resync_dirty_peers_bounded());
            let builds = manager.adj_rib_out_commit_stats.resync_builds - builds_before;
            let rows = work.total("resync winner rows");
            assert_eq!(
                builds, 1,
                "K={client_count} tick {ticks}: exactly one ORR client resynced per turn"
            );
            assert_eq!(
                rows, PREFIXES,
                "K={client_count} tick {ticks}: exactly one client's winner rows walked per turn"
            );
            max_builds = max_builds.max(builds);
            max_rows = max_rows.max(rows);
            ticks += 1;
            assert_eq!(
                backlog,
                !manager.dirty_peers.is_empty(),
                "K={client_count} tick {ticks}: backlog stays true while ORR clients remain"
            );
            assert!(
                ticks <= client_count,
                "K={client_count}: bounded tick count"
            );
        }
        assert_eq!(ticks, client_count);
        for (peer, rx) in &mut receivers {
            let final_map = drain_final_unicast(rx);
            assert_eq!(final_map.len(), PREFIXES, "K={client_count} peer {peer}");
            assert!(
                final_map.values().all(|route| route.next_hop == orr_nh_y()),
                "K={client_count} peer {peer}: every prefix moved to NH-Y"
            );
        }
        (max_builds, max_rows, ticks)
    };

    let (builds_8, rows_8, ticks_8) = measure(8);
    let (builds_32, rows_32, ticks_32) = measure(32);
    assert_eq!(builds_8, 1);
    assert_eq!(builds_32, 1);
    assert_eq!(rows_8, PREFIXES);
    assert_eq!(rows_32, PREFIXES);
    assert_eq!(ticks_8, 8);
    assert_eq!(ticks_32, 32);
}

/// Paced ORR resyncs converge to the exact same per-client Adj-RIB-Out tables
/// as a synchronous one-turn resync over seeded scenarios containing an
/// ordinary route change, an ordinary withdrawal (delivered immediately while
/// dirty), a second topology change halfway, and a client disconnect halfway.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "oracle comparison drives both paced and one-turn managers through the same seeded sequence"
)]
fn orr_paced_resync_matches_one_turn_oracle_over_seeded_inputs() {
    const PREFIXES: usize = 12;
    let prefixes: Vec<Ipv4Prefix> = (0..PREFIXES)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, u8::try_from(i).unwrap(), 0), 24))
        .collect();
    let clients: Vec<_> = (0..8u8)
        .map(|i| {
            let vantage = if i % 2 == 0 {
                vantage_at_node_a()
            } else {
                vantage_at_node_b()
            };
            (peer_v4(Ipv4Addr::new(10, 20, 0, i + 1)), Some(vantage))
        })
        .collect();

    for seed in 0..16u64 {
        let mut rng = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let mut next = || {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            rng >> 33
        };

        let (mut paced, _tx_p, mut paced_rx) = setup_orr_pacing_manager(&clients, &prefixes, 128);
        let (mut oracle, _tx_o, mut oracle_rx) = setup_orr_pacing_manager(&clients, &prefixes, 128);

        let sync_oracle_all =
            |mgr: &mut RibManager, rxs: &mut [(PeerId, mpsc::Receiver<OutboundRouteUpdate>)]| {
                let dirty: HashSet<PeerId> = mgr.dirty_peers.iter().copied().collect();
                if !dirty.is_empty() {
                    mgr.distribute_scoped_resync(dirty, HashMap::new(), false);
                }
                assert!(mgr.dirty_peers.is_empty());
                for (_, rx) in rxs {
                    let _ = drain_final_unicast(rx);
                }
            };

        // Topology change #1 (flips A, B, or both).
        let topo1_kind = next() % 3;
        let make_topo1 = || match topo1_kind {
            0 => feed_update(vec![a_x_link(100)], vec![]),
            1 => feed_update(vec![b_y_link(100)], vec![]),
            _ => feed_update(vec![a_x_link(100), b_y_link(100)], vec![]),
        };
        paced.handle_update(make_topo1());
        oracle.handle_update(make_topo1());
        sync_oracle_all(&mut oracle, &mut oracle_rx);

        // Advance only 1 paced tick so most affected clients are still dirty.
        if !paced.dirty_peers.is_empty() {
            let _ = paced.resync_dirty_peers_bounded();
        }
        assert!(
            !paced.dirty_peers.is_empty(),
            "seed {seed}: paced manager must still have dirty ORR clients halfway"
        );
        for (_, rx) in &mut paced_rx {
            let _ = drain_final_unicast(rx);
        }

        // Mid-resync ordinary route change (new local-pref on one prefix).
        let change_idx = usize::try_from(next()).unwrap() % PREFIXES;
        let change_src = if next() % 2 == 0 {
            ORR_SRC_X
        } else {
            ORR_SRC_Y
        };
        let change_nh = if change_src == ORR_SRC_X {
            orr_nh_x()
        } else {
            orr_nh_y()
        };
        let mut changed_route = ibgp_route(prefixes[change_idx], change_src, change_nh);
        changed_route.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(200),
        ]);
        let make_change = || RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(change_src),
            announced: vec![changed_route.clone()],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        };
        paced.handle_update(make_change());
        drain_route_chunks(&mut paced);
        oracle.handle_update(make_change());
        drain_route_chunks(&mut oracle);
        // Drain deltas from the change before testing the withdrawal.
        for (_, rx) in &mut paced_rx {
            let _ = drain_final_unicast(rx);
        }

        // Mid-resync ordinary withdrawal of both candidates for a distinct prefix:
        // every still-dirty ORR client MUST receive the withdrawal immediately,
        // BEFORE its resync tick runs, while remaining dirty for the rest.
        let withdraw_idx = (change_idx + 1) % PREFIXES;
        let withdrawn_prefix = Prefix::V4(prefixes[withdraw_idx]);
        let dirty_before_withdraw: Vec<PeerId> = paced.dirty_peers.iter().copied().collect();
        for src in [ORR_SRC_X, ORR_SRC_Y] {
            let make_withdraw = || RibUpdate::RoutesReceived {
                session_id: 0,
                peer: peer_v4(src),
                announced: vec![],
                withdrawn: vec![(withdrawn_prefix, 0)],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            };
            paced.handle_update(make_withdraw());
            drain_route_chunks(&mut paced);
            oracle.handle_update(make_withdraw());
            drain_route_chunks(&mut oracle);
        }
        for &dirty_peer in &dirty_before_withdraw {
            assert!(
                paced.dirty_peers.contains(&dirty_peer),
                "seed {seed}: withdrawal delta must not clear dirty resync for {dirty_peer}"
            );
            let (_, rx) = paced_rx
                .iter_mut()
                .find(|(peer, _)| *peer == dirty_peer)
                .unwrap();
            let mut saw_withdraw = false;
            while let Ok(update) = rx.try_recv() {
                if update
                    .unicast_withdrawals()
                    .any(|&(prefix, _)| prefix == withdrawn_prefix)
                {
                    saw_withdraw = true;
                }
            }
            assert!(
                saw_withdraw,
                "seed {seed}: dirty ORR peer {dirty_peer} must receive withdrawal immediately before its tick"
            );
        }

        // Mid-resync disconnect of one still-dirty client.
        let drop_peer = dirty_before_withdraw[0];
        let make_drop = || RibUpdate::PeerDown {
            peer: drop_peer,
            session_id: 0,
        };
        paced.handle_update(make_drop());
        oracle.handle_update(make_drop());
        assert!(!paced.dirty_peers.contains(&drop_peer));

        // Mid-resync second topology change (partial or full flip/restore).
        let topo2_kind = next() % 4;
        let make_topo2 = || match topo2_kind {
            0 => feed_update(vec![a_x_link(1)], vec![]),
            1 => feed_update(vec![b_y_link(1)], vec![]),
            2 => feed_update(vec![a_x_link(50), b_y_link(50)], vec![]),
            _ => feed_update(vec![], vec![a_x_link(1).key()]),
        };
        paced.handle_update(make_topo2());
        oracle.handle_update(make_topo2());
        sync_oracle_all(&mut oracle, &mut oracle_rx);

        // Drain all paced ticks to quiescence.
        let mut ticks = 0usize;
        while !paced.dirty_peers.is_empty() {
            let _ = paced.resync_dirty_peers_bounded();
            ticks += 1;
            assert!(
                ticks <= clients.len() * 2,
                "seed {seed}: paced resync must terminate"
            );
        }
        assert!(oracle.dirty_peers.is_empty());

        for (peer, _) in &clients {
            if *peer == drop_peer {
                continue;
            }
            assert_eq!(
                orr_peer_exports(&paced, *peer),
                orr_peer_exports(&oracle, *peer),
                "seed {seed}: peer {peer} final Adj-RIB-Out differs from one-turn oracle"
            );
        }
        for (_, rx) in &mut oracle_rx {
            let _ = drain_final_unicast(rx);
        }
    }
}

/// Through `run_actor`: under constant unicast updates every tick, every ORR
/// client finishes its paced resync at the backlog cadence without starvation,
/// and an ordinary withdrawal reaches every dirty ORR client immediately
/// before its resync tick fires.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end actor scenario checks immediate withdrawal delivery and constant-input completion"
)]
async fn orr_paced_resync_finishes_under_constant_input_and_delivers_withdrawals_promptly() {
    let (tx, handle) = orr_rr_manager().await;
    let clients: Vec<PeerId> = (0..8u8)
        .map(|i| peer_v4(Ipv4Addr::new(10, 30, 0, i + 1)))
        .collect();
    let mut receivers = Vec::with_capacity(clients.len());
    for &client in &clients {
        receivers.push((
            client,
            orr_client_peer_up(&tx, client, Some(vantage_at_node_a())).await,
        ));
    }

    let prefixes: Vec<Ipv4Prefix> = (0..16u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, i, 0), 24))
        .collect();
    for (src, nh) in [(ORR_SRC_X, orr_nh_x()), (ORR_SRC_Y, orr_nh_y())] {
        let routes = prefixes.iter().map(|&p| ibgp_route(p, src, nh)).collect();
        announce_unicast(&tx, src, routes).await;
    }
    let _ = query_best_routes(&tx).await;
    for (_, rx) in &mut receivers {
        let _ = drain_final_unicast(rx);
    }

    // Topology flip: marks all 8 clients dirty, schedules the 10 ms backlog tick.
    tx.send(feed_update(vec![a_x_link(100)], vec![]))
        .await
        .unwrap();
    let _ = query_orr_status(&tx).await;

    // Withdraw prefix 0 BEFORE advancing time: every dirty ORR client must
    // receive the withdrawal immediately at t = 0.
    let withdrawn = Prefix::V4(prefixes[0]);
    for src in [ORR_SRC_X, ORR_SRC_Y] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(src),
            announced: vec![],
            withdrawn: vec![(withdrawn, 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }
    let _ = query_orr_status(&tx).await;
    for (peer, rx) in &mut receivers {
        let mut saw_withdraw = false;
        while let Ok(update) = rx.try_recv() {
            if update.unicast_withdrawals().any(|&(p, _)| p == withdrawn) {
                saw_withdraw = true;
            }
            assert!(
                update.announce.is_empty(),
                "peer {peer} must not receive whole-table resync before its tick"
            );
        }
        assert!(
            saw_withdraw,
            "dirty ORR peer {peer} must receive withdrawal immediately before any resync tick"
        );
    }

    // Drive constant fresh unicast updates while advancing one backlog tick per
    // client; all 8 clients must finish within 8 backlog ticks (80 ms << 1 s).
    let start = tokio::time::Instant::now();
    let mut final_tables: Vec<HashMap<(Prefix, u32), Route>> =
        vec![HashMap::new(); receivers.len()];
    for step in 0..8u8 {
        let churn_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, step), 24);
        announce_unicast(
            &tx,
            ORR_SRC_X,
            vec![ibgp_route(churn_prefix, ORR_SRC_X, orr_nh_x())],
        )
        .await;
        tokio::time::advance(DIRTY_RESYNC_BACKLOG_INTERVAL).await;
        let _ = query_orr_status(&tx).await;
        for (idx, (_, rx)) in receivers.iter_mut().enumerate() {
            while let Ok(update) = rx.try_recv() {
                for route in update.announce.iter() {
                    final_tables[idx].insert((route.prefix, route.path_id), route.clone());
                }
                for &(prefix, path_id) in update.unicast_withdrawals() {
                    final_tables[idx].remove(&(prefix, path_id));
                }
            }
        }
    }
    assert!(
        tokio::time::Instant::now() - start < Duration::from_secs(1),
        "all 8 clients must finish on the backlog cadence, not the 1s ordinary retry"
    );

    drop(tx);
    handle.await.unwrap();

    for (idx, (peer, _)) in receivers.iter().enumerate() {
        assert!(
            !final_tables[idx].contains_key(&(withdrawn, 0)),
            "peer {peer}: withdrawn prefix must remain absent"
        );
        for &p in &prefixes[1..] {
            assert_eq!(
                final_tables[idx]
                    .get(&(Prefix::V4(p), 0))
                    .map(|route| route.next_hop),
                Some(orr_nh_y()),
                "peer {peer}: prefix {p} must have moved to NH-Y under constant input"
            );
        }
    }
}

/// Through `run_actor`: a full ORR client channel neither blocks healthy ORR
/// clients at the backlog cadence nor causes the actor to spin at 10 ms once
/// only the full client remains dirty; once drained, it recovers on the
/// ordinary retry tick.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end actor scenario sets up healthy and full clients, verifies non-spinning, and tests recovery"
)]
async fn orr_paced_resync_skips_full_client_without_spinning_and_recovers() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(128);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        metrics.clone(),
    );
    // The budget is wall-clock time: on a busy host it can end a tick early.
    manager.flush_poll_budget = std::time::Duration::MAX;
    let handle = tokio::spawn(manager.run());

    tx.send(registering_peer_up(peer_v4(ORR_FEED), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, ORR_FEED).await;
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        register_orr_source(&tx, source).await;
    }

    let c0 = peer_v4(Ipv4Addr::new(10, 40, 0, 1));
    let c_full = peer_v4(Ipv4Addr::new(10, 40, 0, 2));
    let c2 = peer_v4(Ipv4Addr::new(10, 40, 0, 3));
    let mut out0 = orr_client_peer_up(&tx, c0, Some(vantage_at_node_a())).await;
    // Register c_full with a 1-slot outbound channel.
    let (full_tx, mut out_full) = mpsc::channel(1);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: c_full,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: full_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_a()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = query_orr_status(&tx).await;
    // Drain initial EoR from c_full so initial route staging fits, then leave
    // that 1-slot channel occupied so it is full when the topology flips.
    let _ = drain_final_unicast(&mut out_full);
    let mut out2 = orr_client_peer_up(&tx, c2, Some(vantage_at_node_a())).await;

    announce_unicast(
        &tx,
        ORR_SRC_X,
        vec![ibgp_route(orr_prefix(), ORR_SRC_X, orr_nh_x())],
    )
    .await;
    let _ = query_best_routes(&tx).await;
    // Drain c0 and c2, but DO NOT drain out_full (its 1-slot channel is now full!).
    let _ = drain_final_unicast(&mut out0);
    let _ = drain_final_unicast(&mut out2);
    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y())],
    )
    .await;
    let _ = query_best_routes(&tx).await;
    let _ = drain_final_unicast(&mut out0);
    let _ = drain_final_unicast(&mut out2);

    // Flip topology: all 3 clients become dirty.
    tx.send(feed_update(vec![a_x_link(100)], vec![]))
        .await
        .unwrap();
    let _ = query_orr_status(&tx).await;

    // Healthy clients c0 and c2 finish within 2 backlog ticks (20 ms),
    // skipping full c_full without blocking.
    advance_orr_resync_ticks(&tx, 2).await;
    assert_eq!(
        drain_final_unicast(&mut out0)
            .get(&orr_prefix_key())
            .map(|route| route.next_hop),
        Some(orr_nh_y()),
        "healthy client c0 must finish on the backlog cadence"
    );
    assert_eq!(
        drain_final_unicast(&mut out2)
            .get(&orr_prefix_key())
            .map(|route| route.next_hop),
        Some(orr_nh_y()),
        "healthy client c2 must not be blocked by full client c_full"
    );

    // Draining out0 and out2 drops their whole-table operation latches, which
    // notifies the shared `outbound_latch_released` signal once. Synchronize so
    // the actor processes the latch wake and arms its single backlog probe,
    // advance one tick for that probe to settle, then verify that with ONLY
    // full c_full left dirty, advancing 500 ms (50 backlog intervals, < 1 s)
    // fires zero resync ticks.
    let _ = query_orr_status(&tx).await;
    advance_orr_resync_ticks(&tx, 1).await;
    let ticks_before_idle = total_dirty_resync_ticks(&metrics);
    tokio::time::advance(Duration::from_millis(500)).await;
    let _ = query_orr_status(&tx).await;
    assert_eq!(
        total_dirty_resync_ticks(&metrics),
        ticks_before_idle,
        "only a full ORR client remains dirty: must not spin at the 10 ms backlog cadence"
    );

    // A status query can be answered before a due retry if attribute
    // cleanup yields first. Wait for the retry itself on the one-slot writer.
    let _ = drain_final_unicast(&mut out_full);
    let retry = tokio::time::timeout(DIRTY_RESYNC_INTERVAL, out_full.recv())
        .await
        .expect("the ordinary retry tick must deliver within 1 s")
        .expect("full client channel must remain open");
    let key = orr_prefix_key();
    assert!(
        !retry
            .unicast_withdrawals()
            .any(|withdrawn| *withdrawn == key)
    );
    assert_eq!(
        retry
            .announce
            .iter()
            .rfind(|route| (route.prefix, route.path_id) == key)
            .map(|route| route.next_hop),
        Some(orr_nh_y()),
        "full ORR client recovers once its channel has room"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Through `run_actor`: when an ORR client owes End-of-RIB at the time of a
/// topology change and ordinary route deltas/withdrawals arrive before its
/// resync tick, End-of-RIB never precedes the routes it covers, and arrives
/// cleanly once the paced resync commits.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end actor scenario verifies owed End-of-RIB ordering across mid-resync deltas and resync commit"
)]
async fn orr_paced_resync_with_owed_eor_never_sends_eor_before_its_routes() {
    let (tx, rx) = mpsc::channel(128);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        let mut registration = registering_peer_up(peer_v4(source), 0);
        if let RibUpdate::PeerUp {
            is_ebgp, peer_asn, ..
        } = &mut registration
        {
            *is_ebgp = false;
            *peer_asn = 65000;
        }
        manager.handle_update(registration);
    }
    manager.handle_update(registering_peer_up(peer_v4(ORR_FEED), 0));
    manager.handle_update(feed_update(
        crate::orr::fixtures::square_topology(ORR_FEED),
        vec![],
    ));

    let p_keep = orr_prefix();
    let p_drop = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24);
    for (src, nh) in [(ORR_SRC_X, orr_nh_x()), (ORR_SRC_Y, orr_nh_y())] {
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(src),
            announced: vec![ibgp_route(p_keep, src, nh), ibgp_route(p_drop, src, nh)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }

    // Register an ORR client with a 2-slot channel that is occupied at PeerUp
    // so its initial dump fails and leaves End-of-RIB owed + client dirty.
    let client = peer_v4(Ipv4Addr::new(10, 50, 0, 1));
    let (client_tx, mut out_rx) = mpsc::channel(2);
    client_tx.try_send(OutboundRouteUpdate::default()).unwrap();
    client_tx.try_send(OutboundRouteUpdate::default()).unwrap();
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: client_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_a()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    assert!(manager.dirty_peers.contains(&client));
    assert!(
        manager
            .eor_pending(client)
            .contains(&(Afi::Ipv4, Safi::Unicast))
    );

    // Free both channel slots (capacity == 2 allows parked_delta while reserving
    // one slot for the resync tick) and hand the manager to `run_actor`.
    let _ = out_rx.try_recv().unwrap();
    let _ = out_rx.try_recv().unwrap();
    let handle = tokio::spawn(manager.run());

    // Topology change + ordinary announcement and withdrawal arrive while EoR
    // is still owed. The new route stages a non-empty delta immediately; it
    // must NOT carry premature End-of-RIB before the owed resync commits.
    let p_new = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 102, 0), 24);
    tx.send(feed_update(vec![a_x_link(100)], vec![]))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_Y),
        announced: vec![ibgp_route(p_new, ORR_SRC_Y, orr_nh_y())],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    for src in [ORR_SRC_X, ORR_SRC_Y] {
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(src),
            announced: vec![],
            withdrawn: vec![(Prefix::V4(p_drop), 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }
    let _ = query_orr_status(&tx).await;

    // A non-empty delta went out for p_new, and it carried NO premature EoR!
    let mut saw_new_before_tick = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            update.end_of_rib.is_empty(),
            "End-of-RIB must never be emitted on a delta before the owed resync commits"
        );
        if update
            .announce
            .iter()
            .any(|route| route.prefix == Prefix::V4(p_new))
        {
            saw_new_before_tick = true;
        }
    }
    assert!(
        saw_new_before_tick,
        "ordinary route delta must reach the dirty ORR client before its resync tick"
    );

    // Advance one backlog tick (10 ms): on this 2-slot channel with 1 slot
    // reserved for the resync, EoR piggybacks on the resync envelope after the
    // route.
    advance_orr_resync_ticks(&tx, 1).await;
    drop(tx);
    handle.await.unwrap();

    let mut saw_keep_before_or_with_eor = false;
    let mut eor_count = 0usize;
    while let Ok(update) = out_rx.try_recv() {
        for route in update.announce.iter() {
            assert_eq!(
                eor_count, 0,
                "route {} arrived after End-of-RIB",
                route.prefix
            );
            if route.prefix == Prefix::V4(p_keep) {
                assert_eq!(route.next_hop, orr_nh_y());
                saw_keep_before_or_with_eor = true;
            }
            assert_ne!(
                route.prefix,
                Prefix::V4(p_drop),
                "withdrawn prefix must not be announced"
            );
        }
        if update.end_of_rib.contains(&(Afi::Ipv4, Safi::Unicast)) {
            assert!(
                saw_keep_before_or_with_eor,
                "End-of-RIB preceded the route it covers"
            );
            eor_count += 1;
        }
    }
    assert!(saw_keep_before_or_with_eor);
    assert_eq!(eor_count, 1, "exactly one End-of-RIB delivered");
}

/// Repeated topology changes mid-resync must not reset the round-robin cursor
/// and starve later clients behind already-served peers.
#[test]
fn orr_paced_resync_second_topology_change_does_not_starve_unserved_clients() {
    let prefixes = [orr_prefix()];
    let clients: Vec<_> = (0..4u8)
        .map(|i| {
            (
                peer_v4(Ipv4Addr::new(10, 60, 0, i + 1)),
                Some(vantage_at_node_a()),
            )
        })
        .collect();
    let (mut manager, _tx, mut receivers) = setup_orr_pacing_manager(&clients, &prefixes, 64);

    let mut served_order = Vec::new();
    for (step, metric) in [100u32, 1, 100, 1].into_iter().enumerate() {
        // Every step flips topology before running 1 resync tick, re-marking
        // all 4 clients dirty; round-robin must still visit all 4 distinct
        // peers in 4 ticks rather than repeatedly resyncing only client 0.
        manager.handle_update(feed_update(vec![a_x_link(metric)], vec![]));
        assert_eq!(manager.dirty_peers.len(), 4);
        let _ = manager.resync_dirty_peers_bounded();
        let served = manager
            .dirty_resync_cursor
            .expect("tick must advance dirty_resync_cursor");
        assert!(
            !manager.dirty_peers.contains(&served),
            "step {step}: served peer {served} cleared"
        );
        served_order.push(served);
        for (_, rx) in &mut receivers {
            let _ = drain_final_unicast(rx);
        }
    }

    let expected: Vec<PeerId> = clients.iter().map(|(peer, _)| *peer).collect();
    assert_eq!(
        served_order, expected,
        "repeated mid-resync topology changes must visit every ORR client in round-robin order without starving later clients"
    );
}

/// Through `run_actor`: when a slow ORR client's channel is full, a withdrawal
/// fails, and the writer then frees one slot at a time while unrelated route
/// changes keep arriving, the unrelated change must not steal that last slot
/// from the pending resync tick; the tick runs at the 10 ms backlog cadence
/// and repairs the withdrawn route within a bounded number of ticks.
#[tokio::test(start_paused = true)]
async fn orr_full_client_failed_withdrawal_repairs_under_continuous_unrelated_changes() {
    let (tx, handle) = orr_rr_manager().await;
    let client = peer_v4(Ipv4Addr::new(10, 70, 0, 1));
    let (client_tx, mut out_rx) = mpsc::channel(2);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: client,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: client_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_a()),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = query_orr_status(&tx).await;
    // Drain initial EoR.
    let _ = out_rx.try_recv().unwrap();

    let p_withdraw = orr_prefix();
    let p_fill1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 110, 0), 24);
    let p_fill2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 111, 0), 24);
    announce_unicast(
        &tx,
        ORR_SRC_X,
        vec![ibgp_route(p_withdraw, ORR_SRC_X, orr_nh_x())],
    )
    .await;
    let _ = query_best_routes(&tx).await;
    // Client has admitted p_withdraw; drain so channel starts empty.
    let _ = out_rx.try_recv().unwrap();

    // Fill both slots of the 2-slot channel with unread updates (capacity == 0).
    for p in [p_fill1, p_fill2] {
        announce_unicast(&tx, ORR_SRC_X, vec![ibgp_route(p, ORR_SRC_X, orr_nh_x())]).await;
        let _ = query_best_routes(&tx).await;
    }

    // Topology change marks the full ORR client dirty; then withdraw p_withdraw
    // while the channel is full so the withdrawal fails and waits on resync.
    tx.send(feed_update(vec![a_x_link(100)], vec![]))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        announced: vec![],
        withdrawn: vec![(Prefix::V4(p_withdraw), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    // Let the initial 1 s retry arm settle with channel still full.
    tokio::time::advance(DIRTY_RESYNC_INTERVAL).await;
    let _ = query_orr_status(&tx).await;

    // Now free exactly ONE slot per step and immediately send a new unrelated
    // route change before each 10 ms backlog tick. Without reserving one slot
    // for the resync, each unrelated change steals the freed slot and the
    // failed withdrawal is never repaired.
    let start = tokio::time::Instant::now();
    let mut saw_withdraw = false;
    for step in 0..4u8 {
        // Free 1 slot (capacity goes 0 -> 1).
        let msg = out_rx.try_recv().expect("channel holds queued envelope");
        if msg
            .unicast_withdrawals()
            .any(|&(prefix, _)| prefix == Prefix::V4(p_withdraw))
        {
            saw_withdraw = true;
            break;
        }
        // Send an unrelated route change immediately while capacity == 1.
        let p_other = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114 + step, 0), 24);
        announce_unicast(
            &tx,
            ORR_SRC_X,
            vec![ibgp_route(p_other, ORR_SRC_X, orr_nh_x())],
        )
        .await;
        let _ = query_orr_status(&tx).await;
        // Advance only 10 ms (backlog cadence, NOT 1 s!).
        tokio::time::advance(DIRTY_RESYNC_BACKLOG_INTERVAL).await;
        let _ = query_orr_status(&tx).await;
    }
    while let Ok(msg) = out_rx.try_recv() {
        if msg
            .unicast_withdrawals()
            .any(|&(prefix, _)| prefix == Prefix::V4(p_withdraw))
        {
            saw_withdraw = true;
        }
    }
    assert!(
        saw_withdraw,
        "failed withdrawal must be repaired within bounded 10 ms ticks under continuous unrelated changes"
    );
    assert!(
        tokio::time::Instant::now() - start < Duration::from_secs(1),
        "repair must run at the 10 ms backlog cadence once a slot opens, not wait for the 1 s retry"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Across 32 dirty ORR clients held in fixed mixed channel states (2 free
/// slots, 1 free slot, full 0 slots, and a live whole-table operation), an
/// ordinary route change and withdrawal turn does zero whole-table builds.
#[test]
fn orr_32_dirty_clients_mixed_full_and_free_do_zero_whole_table_builds_on_route_change() {
    let prefixes: Vec<Ipv4Prefix> = (0..16u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, i, 0), 24))
        .collect();
    let clients: Vec<_> = (0..32u8)
        .map(|i| {
            (
                peer_v4(Ipv4Addr::new(10, 80, 0, i + 1)),
                Some(vantage_at_node_a()),
            )
        })
        .collect();
    // 2-slot channels so we can put each client into a distinct capacity state.
    let (mut manager, _tx, mut receivers) = setup_orr_pacing_manager(&clients, &prefixes, 2);

    // Put clients into 4 mixed states before the topology flip + route change:
    //   i % 4 == 0: 2 free slots (takes parked_delta)
    //   i % 4 == 1: 1 free slot (defers to tick, never builds whole table)
    //   i % 4 == 2: 0 free slots / full (defers to tick, never builds whole table)
    //   i % 4 == 3: live whole-table operation (defers to tick, never builds)
    let mut live_ops = Vec::new();
    for (idx, (peer, _)) in clients.iter().enumerate() {
        let tx = manager.outbound_peers.get(peer).unwrap().clone();
        match idx % 4 {
            0 => assert_eq!(tx.capacity(), 2),
            1 => {
                tx.try_send(OutboundRouteUpdate::default()).unwrap();
                assert_eq!(tx.capacity(), 1);
            }
            2 => {
                tx.try_send(OutboundRouteUpdate::default()).unwrap();
                tx.try_send(OutboundRouteUpdate::default()).unwrap();
                assert_eq!(tx.capacity(), 0);
            }
            _ => {
                let op = manager.begin_outbound_operation(*peer, 1).unwrap();
                assert!(manager.outbound_operation_live(*peer));
                live_ops.push(op);
            }
        }
    }

    // Topology flip marks all 32 clients dirty.
    manager.handle_update(feed_update(vec![a_x_link(100)], vec![]));
    assert_eq!(manager.dirty_peers.len(), 32);

    // One ordinary route change + withdrawal turn must do ZERO whole-table builds.
    let builds_before = manager.adj_rib_out_commit_stats.resync_builds;
    let p_new = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 115, 1), 24);
    let ((), work) = grouped_move_work::measured(|| {
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(ORR_SRC_X),
            announced: vec![ibgp_route(p_new, ORR_SRC_X, orr_nh_x())],
            withdrawn: vec![(Prefix::V4(prefixes[0]), 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    });
    assert_eq!(
        manager.adj_rib_out_commit_stats.resync_builds - builds_before,
        0,
        "route change with 32 mixed dirty ORR clients must trigger zero whole-table builds"
    );
    assert_eq!(
        work.total("resync winner rows"),
        0,
        "route change with 32 mixed dirty ORR clients must walk zero resync winner rows"
    );
    assert_eq!(manager.dirty_peers.len(), 32);

    // Clients with >= 2 free slots received the delta while keeping 1 slot free.
    for (idx, (peer, _)) in clients.iter().enumerate() {
        if idx % 4 == 0 {
            let tx = manager.outbound_peers.get(peer).unwrap();
            assert_eq!(
                tx.capacity(),
                1,
                "parked_delta must leave at least 1 slot free for the resync tick"
            );
        }
    }
    drop(live_ops);
    for (_, rx) in &mut receivers {
        let _ = drain_final_unicast(rx);
    }
}

/// A dirty ORR peer's `parked_delta` cuts staging at its remaining outbound
/// row credit (no credit overrun even on a larger change batch), creates no
/// spurious `PeerOwing` entries, and lets the next resync tick deliver the
/// unstaged prefixes cleanly.
#[test]
fn orr_parked_delta_respects_remaining_outbound_row_credit() {
    let prefixes = [orr_prefix()];
    let client = peer_v4(Ipv4Addr::new(10, 90, 0, 1));
    let clients = [(client, Some(vantage_at_node_a()))];
    let (mut manager, _tx, mut receivers) = setup_orr_pacing_manager(&clients, &prefixes, 64);
    manager.outbound_row_credit_override = Some(4);

    // Topology flip marks the client dirty.
    manager.handle_update(feed_update(vec![a_x_link(100)], vec![]));
    assert!(manager.dirty_peers.contains(&client));

    // Send a 16-prefix change batch while dirty: parked_delta must stage at
    // most the remaining 4 rows of credit, with zero PeerOwing state created.
    let batch: Vec<Route> = (0..16u8)
        .map(|i| {
            ibgp_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 116 + i, 0), 24),
                ORR_SRC_Y,
                orr_nh_y(),
            )
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_Y),
        announced: batch,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    assert!(
        !manager.owing_peers.contains(&client),
        "dirty ORR peer must not accumulate spurious PeerOwing state from a cut parked_delta"
    );
    let mut delta_rows = 0usize;
    while let Ok(u) = receivers[0].1.try_recv() {
        delta_rows += u.announce.len() + u.unicast_withdrawals().count();
    }
    assert!(
        (1..=4).contains(&delta_rows),
        "parked_delta must respect remaining row credit (4), staged {delta_rows} rows"
    );

    // Next resync tick delivers all 17 prefixes cleanly (1 original + 16 new).
    let _ = manager.resync_dirty_peers_bounded();
    assert!(manager.dirty_peers.is_empty());
    assert_eq!(orr_peer_exports(&manager, client).len(), 17);
}

/// A dirty ORR peer that is already `selection_partial_caught_up` for open
/// families while another family (IPv6) is selection-held is skipped by the
/// resync tick (`dirty_unit_due == false`). It must not take `parked_delta`'s
/// row-credit cut without `mark_owed`, or withdrawals past the cut would wait
/// until the held family releases.
fn setup_orr_v6_hold_manager(
    waiter: PeerId,
    v6: (Afi, Safi),
    client: PeerId,
    prefixes: &[Ipv4Prefix],
) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![v6],
        }],
    });
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        let mut reg = registering_peer_up(peer_v4(source), 0);
        if let RibUpdate::PeerUp {
            is_ebgp, peer_asn, ..
        } = &mut reg
        {
            *is_ebgp = false;
            *peer_asn = 65000;
        }
        manager.handle_update(reg);
    }
    manager.handle_update(registering_peer_up(peer_v4(ORR_FEED), 0));
    manager.handle_update(feed_update(
        crate::orr::fixtures::square_topology(ORR_FEED),
        vec![],
    ));
    let (client_tx, out_rx) = mpsc::channel(64);
    let mut up = registering_peer_up(client, 1);
    if let RibUpdate::PeerUp {
        is_ebgp,
        peer_asn,
        route_reflector_client,
        orr_vantage,
        sendable_families,
        outbound_tx,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *peer_asn = 65000;
        *route_reflector_client = true;
        *orr_vantage = Some(vantage_at_node_a());
        *sendable_families = vec![(Afi::Ipv4, Safi::Unicast), v6];
        *outbound_tx = client_tx;
    }
    manager.handle_update(up);
    let mut v6_route = ibgp_route(prefixes[0], ORR_SRC_X, orr_nh_x());
    v6_route.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8::".parse().unwrap(),
        32,
    ));
    v6_route.next_hop = IpAddr::V6("2001:db8::1".parse().unwrap());
    let mut announced: Vec<_> = prefixes
        .iter()
        .map(|&p| ibgp_route(p, ORR_SRC_X, orr_nh_x()))
        .collect();
    announced.push(v6_route);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    (manager, out_rx)
}

#[test]
fn orr_partial_caught_up_dirty_peer_under_selection_hold_does_not_drop_withdrawals() {
    let waiter = peer_v4(Ipv4Addr::new(10, 91, 0, 9));
    let v6 = (Afi::Ipv6, Safi::Unicast);
    let client = peer_v4(Ipv4Addr::new(10, 91, 0, 1));
    let prefixes: Vec<Ipv4Prefix> = (0..16u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(203, 0, 140 + i, 0), 24))
        .collect();
    let (mut manager, mut out_rx) = setup_orr_v6_hold_manager(waiter, v6, client, &prefixes);
    let _ = drain_final_unicast(&mut out_rx);
    assert_eq!(orr_peer_exports(&manager, client).len(), 17);

    super::arm_selection_waiter(&mut manager, waiter, &[v6]);
    manager.handle_update(feed_update(vec![a_x_link(100)], vec![]));
    let _ = manager.resync_dirty_peers_bounded();
    let _ = drain_final_unicast(&mut out_rx);
    assert!(manager.dirty_peers.contains(&client));
    assert!(manager.selection_partial_caught_up(client));
    assert!(!manager.dirty_unit_due(client));

    manager.outbound_row_credit_override = Some(4);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        announced: vec![],
        withdrawn: prefixes.iter().map(|&p| (Prefix::V4(p), 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut withdrawn_sent = 0usize;
    for _ in 0..4 {
        while let Ok(u) = out_rx.try_recv() {
            withdrawn_sent += u.unicast_withdrawals().count();
        }
        let _ = manager.resync_dirty_peers_bounded();
    }
    while let Ok(u) = out_rx.try_recv() {
        withdrawn_sent += u.unicast_withdrawals().count();
    }
    assert!(manager.selection_deferred(v6));
    assert_eq!(withdrawn_sent, 16);
    assert_eq!(
        orr_peer_exports(&manager, client).len(),
        1,
        "only the frozen IPv6 route may remain in Adj-RIB-Out while IPv6 stays held"
    );
}

/// A parked unicast delta for a dirty ORR peer with > `CHUNK_ROWS` rows must
/// not split across the final reserved channel slot (`tx.capacity() == 2`),
/// leaving at least one slot free for the resync tick.
#[test]
fn orr_large_parked_delta_preserves_resync_slot_headroom() {
    let client = peer_v4(Ipv4Addr::new(10, 92, 0, 1));
    let prefixes: Vec<Ipv4Prefix> = (0..1050u16)
        .map(|i| {
            Ipv4Prefix::new(
                Ipv4Addr::new(
                    198,
                    18 + u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    0,
                ),
                24,
            )
        })
        .collect();
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let (client_tx, mut out_rx) = mpsc::channel(2);
    let mut up = registering_peer_up(client, 1);
    if let RibUpdate::PeerUp {
        is_ebgp,
        peer_asn,
        route_reflector_client,
        orr_vantage,
        sendable_families,
        outbound_tx,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *peer_asn = 65000;
        *route_reflector_client = true;
        *orr_vantage = Some(vantage_at_node_a());
        *sendable_families = vec![(Afi::Ipv4, Safi::Unicast)];
        *outbound_tx = client_tx;
    }
    manager.handle_update(up);
    let _ = drain_final_unicast(&mut out_rx);

    // Seed 1,050 prefixes from X in two chunks so the 2-slot channel drains.
    for chunk in prefixes.chunks(600) {
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(ORR_SRC_X),
            announced: chunk
                .iter()
                .map(|&p| ibgp_route(p, ORR_SRC_X, orr_nh_x()))
                .collect(),
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        let _ = drain_final_unicast(&mut out_rx);
    }
    assert_eq!(manager.outbound_peers[&client].capacity(), 2);

    manager.handle_update(feed_update(vec![a_x_link(100)], vec![]));
    assert!(manager.dirty_peers.contains(&client));

    // An enhanced-refresh EoRR sweep withdraws all 1,050 unrefreshed prefixes
    // in one parked delta (> CHUNK_ROWS = 1,024). Chunking must not take the
    // final reserved slot.
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });

    assert_eq!(
        manager.outbound_peers[&client].capacity(),
        1,
        "large parked delta must leave one slot free for the resync tick"
    );
    let _ = manager.resync_dirty_peers_bounded();
    assert!(
        !manager.dirty_peers.contains(&client),
        "resync tick must fit in the reserved slot without waiting for the writer to drain"
    );
}

/// Steady labeled-unicast churn toward a slow dirty ORR client with only one
/// free channel slot left must defer via `outbound_preflight_refused` so the
/// pending resync tick keeps its reserved slot and repairs both the missed
/// unicast withdrawal and the labeled change.
#[test]
fn orr_mixed_family_churn_preserves_resync_slot_and_repairs_unicast_withdrawal() {
    let client = peer_v4(Ipv4Addr::new(10, 93, 0, 1));
    let unicast_p = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 180, 0), 24);
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let (client_tx, mut out_rx) = mpsc::channel(2);
    let mut up = registering_peer_up(client, 1);
    if let RibUpdate::PeerUp {
        is_ebgp,
        peer_asn,
        route_reflector_client,
        orr_vantage,
        sendable_families,
        outbound_tx,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *peer_asn = 65000;
        *route_reflector_client = true;
        *orr_vantage = Some(vantage_at_node_a());
        *sendable_families = vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::LabeledUnicast),
        ];
        *outbound_tx = client_tx;
    }
    manager.handle_update(up);
    let _ = drain_final_unicast(&mut out_rx);

    // Export one unicast route from X, drain the channel, then mark client dirty.
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        announced: vec![ibgp_route(unicast_p, ORR_SRC_X, orr_nh_x())],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let _ = drain_final_unicast(&mut out_rx);
    assert_eq!(manager.outbound_peers[&client].capacity(), 2);

    manager.handle_update(feed_update(vec![a_x_link(100)], vec![]));
    assert!(manager.dirty_peers.contains(&client));

    // Occupy 1 of the 2 slots so only the 1 reserved resync slot remains, then
    // withdraw the unicast route (deferred because capacity < 2) and send
    // steady labeled-unicast changes. None may consume the reserved slot.
    let fill = manager.outbound_peers[&client].try_send(OutboundRouteUpdate::default());
    assert!(fill.is_ok());
    assert_eq!(manager.outbound_peers[&client].capacity(), 1);

    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        announced: vec![],
        withdrawn: vec![(Prefix::V4(unicast_p), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(orr_peer_exports(&manager, client).len(), 1);

    for step in 1..=3u8 {
        manager.handle_update(RibUpdate::LabeledRoutesReceived {
            session_id: 0,
            peer: peer_v4(ORR_SRC_Y),
            announced: vec![labeled_route_at(ORR_SRC_Y, orr_nh_y(), 100 + step)],
            withdrawn: vec![],
        });
    }
    assert_eq!(
        manager.outbound_peers[&client].capacity(),
        1,
        "labeled-unicast churn must leave the reserved resync slot free"
    );

    // The resync tick uses the reserved slot without waiting for the writer to
    // drain, delivering the missed unicast withdrawal and all labeled routes.
    let _ = manager.resync_dirty_peers_bounded();
    assert!(!manager.dirty_peers.contains(&client));
    assert_eq!(orr_peer_exports(&manager, client).len(), 0);
    let mut unicast_withdrawn = 0usize;
    let mut labeled_announced = 0usize;
    while let Ok(u) = out_rx.try_recv() {
        unicast_withdrawn += u.unicast_withdrawals().count();
        labeled_announced += u.labeled_announce.len();
    }
    assert_eq!(unicast_withdrawn, 1);
    assert_eq!(labeled_announced, 3);
}

#[derive(Default)]
struct ReleaseWireSummary {
    unicast: std::collections::HashMap<Prefix, IpAddr>,
    bgpls_announces: usize,
    labeled_announces: usize,
    bgpls_eors: usize,
    labeled_eors: usize,
    bgpls_borrs: usize,
    bgpls_eorrs: usize,
    bgpls_eor_before_routes: bool,
    borr_before_bgpls_eor: bool,
    labeled_eor_before_routes: bool,
}

impl ReleaseWireSummary {
    fn drain(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>, target_nh: IpAddr) {
        const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
        const LU: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
        while let Ok(u) = rx.try_recv() {
            for &(afi, safi, sub) in &u.refresh_markers {
                if (afi, safi) == BGPLS && sub == rustbgpd_wire::RouteRefreshSubtype::BoRR {
                    if self.bgpls_eors == 0 {
                        self.borr_before_bgpls_eor = true;
                    }
                    self.bgpls_borrs += 1;
                }
            }
            for (p, _) in u.unicast_withdrawals() {
                self.unicast.remove(p);
            }
            for r in u.announce.iter() {
                if self.bgpls_eors > 0 && r.next_hop == target_nh {
                    self.bgpls_eor_before_routes = true;
                }
                self.unicast.insert(r.prefix, r.next_hop);
            }
            if !u.bgpls_announce.is_empty() {
                if self.bgpls_eors > 0 && self.bgpls_borrs == 0 {
                    self.bgpls_eor_before_routes = true;
                }
                self.bgpls_announces += u.bgpls_announce.len();
            }
            if !u.labeled_announce.is_empty() {
                if self.labeled_eors > 0 {
                    self.labeled_eor_before_routes = true;
                }
                self.labeled_announces += u.labeled_announce.len();
            }
            for &(afi, safi, sub) in &u.refresh_markers {
                if (afi, safi) == BGPLS && sub == rustbgpd_wire::RouteRefreshSubtype::EoRR {
                    self.bgpls_eorrs += 1;
                }
            }
            for &fam in &u.end_of_rib {
                if fam == BGPLS {
                    self.bgpls_eors += 1;
                } else if fam == LU {
                    self.labeled_eors += 1;
                }
            }
        }
    }
}

fn setup_bgpls_release_manager(
    waiters: &[(PeerId, Vec<(Afi, Safi)>)],
    prefixes: &[Ipv4Prefix],
    send_deferred_topo: bool,
) -> RibManager {
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    let (_tx, rx) = mpsc::channel(64);
    let feed = peer_v4(ORR_FEED);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: waiters
            .iter()
            .map(|(peer, families)| SelectionDeferralWaiterConfig {
                peer: (*peer).into(),
                families: families.clone(),
            })
            .collect(),
    });
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        let mut reg = registering_peer_up(peer_v4(source), 0);
        if let RibUpdate::PeerUp {
            is_ebgp, peer_asn, ..
        } = &mut reg
        {
            *is_ebgp = false;
            *peer_asn = 65000;
        }
        manager.handle_update(reg);
    }
    let feed_families = waiters
        .iter()
        .find(|(p, _)| *p == feed)
        .map_or_else(|| vec![BGPLS], |(_, f)| f.clone());
    for update in receive_only_waiter(feed, 1, &feed_families) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(BGPLS));

    for (src, nh) in [(ORR_SRC_X, orr_nh_x()), (ORR_SRC_Y, orr_nh_y())] {
        if prefixes.is_empty() {
            continue;
        }
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(src),
            announced: prefixes.iter().map(|&p| ibgp_route(p, src, nh)).collect(),
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    if send_deferred_topo {
        let mut topo = crate::orr::fixtures::square_topology(ORR_FEED);
        topo.push(a_x_link(100));
        let mut bgpls_up = feed_update(topo, vec![]);
        if let RibUpdate::BgpLsRoutesReceived { session_id, .. } = &mut bgpls_up {
            *session_id = 1;
        }
        manager.handle_update(bgpls_up);
        assert!(manager.ribs[&feed].bgpls_len() > 0);
    }
    manager
}

fn setup_dormant_bgpls_manager(feed: PeerId, prefixes: &[Ipv4Prefix]) -> RibManager {
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: feed.into(),
            families: vec![BGPLS],
        }],
    });
    let mut src_up = registering_peer_up(peer_v4(ORR_SRC_X), 0);
    if let RibUpdate::PeerUp {
        is_ebgp, peer_asn, ..
    } = &mut src_up
    {
        *is_ebgp = false;
        *peer_asn = 65000;
    }
    manager.handle_update(src_up);
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        announced: prefixes
            .iter()
            .map(|&p| ibgp_route(p, ORR_SRC_X, orr_nh_x()))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    manager
}

fn connect_release_client(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    vantage: Option<IpAddr>,
    families: Vec<(Afi, Safi)>,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(capacity);
    let mut up = registering_peer_up(peer, session_id);
    if let RibUpdate::PeerUp {
        is_ebgp,
        peer_asn,
        route_reflector_client,
        orr_vantage,
        sendable_families,
        outbound_tx,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *peer_asn = 65000;
        *route_reflector_client = true;
        *orr_vantage = vantage;
        *sendable_families = families;
        *outbound_tx = tx;
    }
    manager.handle_update(up);
    rx
}

/// Releasing a selection-deferred BGP-LS family must not synchronously rebuild
/// all `K` affected BGP-LS-negotiating ORR clients in one actor turn; work per
/// turn must stay flat across `K = 8` and `K = 32` with each client's BGP-LS
/// End-of-RIB emitted once and strictly behind its routes.
#[test]
fn orr_bgpls_selection_release_work_per_turn_is_flat_across_8_and_32_clients() {
    const PREFIXES: usize = 48;
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    let prefixes: Vec<Ipv4Prefix> = (0..PREFIXES)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, u8::try_from(i).unwrap(), 0), 24))
        .collect();
    let feed = peer_v4(ORR_FEED);

    for client_count in [8usize, 32] {
        let mut manager = setup_bgpls_release_manager(&[(feed, vec![BGPLS])], &prefixes, true);
        let mut clients = Vec::with_capacity(client_count);
        for i in 0..client_count {
            let peer = peer_v4(Ipv4Addr::new(10, 77, 0, u8::try_from(i + 1).unwrap()));
            let mut rx = connect_release_client(
                &mut manager,
                peer,
                u64::try_from(i + 10).unwrap(),
                Some(vantage_at_node_a()),
                vec![V4, BGPLS],
                64,
            );
            assert_eq!(drain_final_unicast(&mut rx).len(), PREFIXES);
            assert!(manager.eor_pending(peer).contains(&BGPLS));
            clients.push((peer, rx, ReleaseWireSummary::default()));
        }

        let builds_before = manager.adj_rib_out_commit_stats.resync_builds;
        let ((), release_work) = grouped_move_work::measured(|| {
            manager.handle_update(RibUpdate::EndOfRib {
                peer: feed,
                session_id: 1,
                afi: Afi::BgpLs,
                safi: Safi::BgpLs,
            });
        });
        assert_eq!(
            manager.adj_rib_out_commit_stats.resync_builds - builds_before,
            0,
            "K={client_count}: BGP-LS release turn must not synchronously resync ORR clients"
        );
        assert_eq!(
            release_work.total("resync winner rows"),
            0,
            "K={client_count}: BGP-LS release turn must walk zero ORR resync rows"
        );
        assert_eq!(manager.dirty_peers.len(), client_count);

        let mut ticks = 0usize;
        while !manager.dirty_peers.is_empty() {
            let b = manager.adj_rib_out_commit_stats.resync_builds;
            let (backlog, work) =
                grouped_move_work::measured(|| manager.resync_dirty_peers_bounded());
            assert_eq!(manager.adj_rib_out_commit_stats.resync_builds - b, 1);
            assert_eq!(work.total("resync winner rows"), PREFIXES);
            ticks += 1;
            assert_eq!(backlog, !manager.dirty_peers.is_empty());
        }
        assert_eq!(ticks, client_count);
        while manager.marker_release_pending() || manager.marker_retry_pending() {
            let _ = manager.retry_eor_markers_bounded();
        }
        for (peer, rx, wire) in &mut clients {
            wire.drain(rx, orr_nh_y());
            assert_eq!(wire.unicast.len(), PREFIXES, "K={client_count} {peer}");
            assert!(wire.unicast.values().all(|nh| *nh == orr_nh_y()));
            assert!(wire.bgpls_announces > 0);
            assert_eq!(wire.bgpls_eors, 1);
            assert!(!wire.bgpls_eor_before_routes);
            assert!(!manager.eor_pending(*peer).contains(&BGPLS));
        }
    }
}

/// Non-ORR dirty peers still take the synchronous pass in
/// `run_released_selection_resyncs`, with the same result as on main, while
/// ORR-bound dirty peers stay paced to the per-client tick.
#[test]
fn orr_selection_release_leaves_non_orr_dirty_peer_synchronous() {
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    let prefixes: Vec<Ipv4Prefix> = (0..8u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 10 + i, 0), 24))
        .collect();
    let feed = peer_v4(ORR_FEED);
    let mut manager = setup_bgpls_release_manager(&[(feed, vec![BGPLS])], &prefixes, true);

    let ordinary = peer_v4(Ipv4Addr::new(10, 78, 0, 1));
    let mut ordinary_rx =
        connect_release_client(&mut manager, ordinary, 10, None, vec![V4, BGPLS], 64);
    let _ = drain_final_unicast(&mut ordinary_rx);
    assert!(manager.mark_outbound_dirty(ordinary));

    let mut orr_clients = Vec::new();
    for i in 0..4u8 {
        let peer = peer_v4(Ipv4Addr::new(10, 78, 0, 10 + i));
        let mut rx = connect_release_client(
            &mut manager,
            peer,
            u64::from(20 + i),
            Some(vantage_at_node_a()),
            vec![V4, BGPLS],
            64,
        );
        let _ = drain_final_unicast(&mut rx);
        orr_clients.push((peer, rx));
    }

    let before = manager.adj_rib_out_commit_stats.resync_builds;
    manager.handle_update(RibUpdate::EndOfRib {
        peer: feed,
        session_id: 1,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });
    assert_eq!(
        manager.adj_rib_out_commit_stats.resync_builds - before,
        1,
        "only the non-ORR dirty peer runs in the release turn"
    );
    assert!(!manager.dirty_peers.contains(&ordinary));
    assert!(!manager.eor_pending(ordinary).contains(&BGPLS));
    let mut ord_wire = ReleaseWireSummary::default();
    ord_wire.drain(&mut ordinary_rx, orr_nh_y());
    assert!(ord_wire.bgpls_announces > 0);
    assert_eq!(ord_wire.bgpls_eors, 1);
    assert!(!ord_wire.bgpls_eor_before_routes);

    assert_eq!(manager.dirty_peers.len(), 4);
    for (peer, _) in &orr_clients {
        assert!(manager.dirty_peers.contains(peer));
        assert!(manager.eor_pending(*peer).contains(&BGPLS));
    }
    while !manager.dirty_peers.is_empty() {
        let _ = manager.resync_dirty_peers_bounded();
    }
    for (peer, rx) in &mut orr_clients {
        let mut wire = ReleaseWireSummary::default();
        wire.drain(rx, orr_nh_y());
        assert_eq!(wire.bgpls_eors, 1, "peer {peer}");
        assert!(!wire.bgpls_eor_before_routes);
    }
}

/// BGP-LS End-of-RIB stays behind routes and is emitted exactly once in both
/// marker-first (Order A, peers 0..8) and resync-first (Order B, peers 8..10)
/// orders, with a full channel during release and with another family (IPv6)
/// still selection-held.
#[test]
fn orr_bgpls_release_eor_stays_behind_routes_in_both_orders_and_full_channel() {
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let prefixes: Vec<Ipv4Prefix> = (0..8u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 20 + i, 0), 24))
        .collect();
    let feed = peer_v4(ORR_FEED);
    let v6_waiter = peer_v4(Ipv4Addr::new(10, 79, 0, 99));
    let mut manager = setup_bgpls_release_manager(
        &[(feed, vec![BGPLS]), (v6_waiter, vec![V6])],
        &prefixes,
        true,
    );
    let mut v6_route = ibgp_route(prefixes[0], ORR_SRC_X, orr_nh_x());
    v6_route.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8:79::".parse().unwrap(),
        48,
    ));
    v6_route.next_hop = IpAddr::V6("2001:db8:79::1".parse().unwrap());
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_X),
        announced: vec![v6_route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    // 10 ORR clients (> RESYNC_PEERS_PER_TICK=8): 0 full-channel, 1 & 9 dual-stack v6-held.
    let mut clients = Vec::new();
    for i in 0..10u8 {
        let peer = peer_v4(Ipv4Addr::new(10, 79, 0, 1 + i));
        let fams = if i == 1 || i == 9 {
            vec![V4, V6, BGPLS]
        } else {
            vec![V4, BGPLS]
        };
        let mut rx = connect_release_client(
            &mut manager,
            peer,
            u64::from(10 + i),
            Some(vantage_at_node_a()),
            fams,
            if i == 0 { 2 } else { 64 },
        );
        let _ = drain_final_unicast(&mut rx);
        clients.push((peer, rx, ReleaseWireSummary::default()));
    }
    super::arm_selection_waiter(&mut manager, v6_waiter, &[V6]);
    let c0 = clients[0].0;
    for _ in 0..2 {
        assert!(
            manager.outbound_peers[&c0]
                .try_send(OutboundRouteUpdate::default())
                .is_ok()
        );
    }
    assert_eq!(manager.outbound_peers[&c0].capacity(), 0);

    let before = manager.adj_rib_out_commit_stats.resync_builds;
    manager.handle_update(RibUpdate::EndOfRib {
        peer: feed,
        session_id: 1,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds - before, 0);
    // Clients 8 & 9 remain in `eor.releasing`; run data-only ticks first (Order B).
    for _ in 0..12 {
        let _ = manager.resync_dirty_peers(false);
    }
    {
        let (_, rx0, wire0) = &mut clients[0];
        wire0.drain(rx0, orr_nh_y());
        assert_eq!(wire0.bgpls_eors, 0);
    }
    for _ in 0..16 {
        let _ = manager.resync_dirty_peers_bounded();
        let _ = manager.retry_eor_markers_bounded();
        let (_, rx0, wire0) = &mut clients[0];
        wire0.drain(rx0, orr_nh_y());
    }
    assert!(manager.selection_deferred(V6));
    assert!(manager.selection_partial_caught_up(clients[1].0));
    assert!(manager.selection_partial_caught_up(clients[9].0));
    for (idx, (peer, rx, wire)) in clients.iter_mut().enumerate() {
        wire.drain(rx, orr_nh_y());
        assert_eq!(wire.unicast.len(), prefixes.len(), "client {idx} ({peer})");
        assert!(wire.unicast.values().all(|nh| *nh == orr_nh_y()));
        assert!(wire.bgpls_announces > 0, "client {idx}");
        assert_eq!(
            wire.bgpls_eors, 1,
            "client {idx} must get exactly one BGP-LS EoR"
        );
        assert!(
            !wire.bgpls_eor_before_routes,
            "client {idx} EoR overtook routes"
        );
        assert!(!manager.eor_pending(*peer).contains(&BGPLS), "client {idx}");
    }
}

/// Collision-failback `Stage` followed by `Release { already_staged: true }`:
/// neither ORR client resyncs synchronously during `Stage`; one client finishes
/// its tick during `Stage` and one finishes after `Release`, and both receive
/// updated routes before exactly one BGP-LS End-of-RIB on the wire.
#[test]
fn orr_bgpls_collision_stage_then_release_keeps_eor_behind_routes() {
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    let prefixes: Vec<Ipv4Prefix> = (0..8u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 30 + i, 0), 24))
        .collect();
    let feed = peer_v4(ORR_FEED);
    let survivor = peer_v4(Ipv4Addr::new(10, 80, 0, 99));
    let mut manager = setup_bgpls_release_manager(
        &[(feed, vec![BGPLS]), (survivor, vec![BGPLS])],
        &prefixes,
        true,
    );
    for sid in [20u64, 21] {
        for update in receive_only_waiter(survivor, sid, &[BGPLS]) {
            manager.handle_update(update);
        }
    }
    manager.handle_update(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 21,
    });

    let (c_early, c_late) = (
        peer_v4(Ipv4Addr::new(10, 80, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 80, 0, 2)),
    );
    let mut rx_early = connect_release_client(
        &mut manager,
        c_early,
        10,
        Some(vantage_at_node_a()),
        vec![V4, BGPLS],
        64,
    );
    let mut rx_late = connect_release_client(
        &mut manager,
        c_late,
        11,
        Some(vantage_at_node_a()),
        vec![V4, BGPLS],
        64,
    );
    let _ = (
        drain_final_unicast(&mut rx_early),
        drain_final_unicast(&mut rx_late),
    );

    // Feed EoR triggers `Stage { family: BGPLS }` (convergence still held by survivor).
    let before = manager.adj_rib_out_commit_stats.resync_builds;
    manager.handle_update(RibUpdate::EndOfRib {
        peer: feed,
        session_id: 1,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds - before, 0);
    assert!(!manager.selection_deferred(BGPLS) && manager.selection_convergence_held(BGPLS));
    assert_eq!(manager.dirty_peers.len(), 2);

    // Tick 1 resyncs `c_early` during Stage (routes admitted, 0 EoR); `c_late` stays dirty.
    let _ = manager.resync_dirty_peers_bounded();
    assert!(!manager.dirty_peers.contains(&c_early) && manager.dirty_peers.contains(&c_late));
    let (mut w_early, mut w_late) = (ReleaseWireSummary::default(), ReleaseWireSummary::default());
    w_early.drain(&mut rx_early, orr_nh_y());
    w_late.drain(&mut rx_late, orr_nh_y());
    assert_eq!(
        (w_early.unicast.len(), w_early.bgpls_eors, w_late.bgpls_eors),
        (prefixes.len(), 0, 0)
    );
    assert!(w_early.unicast.values().all(|nh| *nh == orr_nh_y()) && w_early.bgpls_announces > 0);

    // Survivor completes refresh -> `Release { already_staged: true }` arrives before c_late's tick.
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer: survivor,
        session_id: 20,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer: survivor,
        session_id: 20,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });
    w_early.drain(&mut rx_early, orr_nh_y());
    w_late.drain(&mut rx_late, orr_nh_y());
    assert_eq!((w_early.bgpls_eors, w_late.bgpls_eors), (1, 0));
    assert!(manager.dirty_peers.contains(&c_late));

    // Tick 2 admits `c_late`'s routes first, then exactly one BGP-LS EoR.
    let _ = manager.resync_dirty_peers_bounded();
    w_late.drain(&mut rx_late, orr_nh_y());
    assert!(!manager.dirty_peers.contains(&c_late));
    assert_eq!(
        (w_late.unicast.len(), w_late.bgpls_eors),
        (prefixes.len(), 1)
    );
    assert!(w_late.unicast.values().all(|nh| *nh == orr_nh_y()) && w_late.bgpls_announces > 0);
    assert!(!w_early.bgpls_eor_before_routes && !w_late.bgpls_eor_before_routes);
}

/// Mid-drain disconnect, a second non-unicast selection release (labeled
/// unicast), and both held and mid-drain ROUTE-REFRESH requests keep ORR
/// resyncs paced 1/tick with exact `EoR` and refresh ordering.
#[test]
fn orr_bgpls_release_disconnect_second_release_and_refresh_mid_drain() {
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const LU: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
    let prefixes: Vec<Ipv4Prefix> = (0..8u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 40 + i, 0), 24))
        .collect();
    let feed = peer_v4(ORR_FEED);
    let mut manager = setup_bgpls_release_manager(&[(feed, vec![BGPLS, LU])], &prefixes, true);
    manager.handle_update(RibUpdate::LabeledRoutesReceived {
        session_id: 0,
        peer: peer_v4(ORR_SRC_Y),
        announced: vec![labeled_route_at(ORR_SRC_Y, orr_nh_y(), 41)],
        withdrawn: vec![],
    });
    let mut peers: Vec<_> = (0..4u8)
        .map(|i| {
            let peer = peer_v4(Ipv4Addr::new(10, 81, 0, 1 + i));
            let mut rx = connect_release_client(
                &mut manager,
                peer,
                u64::from(10 + i),
                Some(vantage_at_node_a()),
                vec![V4, BGPLS, LU],
                64,
            );
            let _ = drain_final_unicast(&mut rx);
            (peer, rx, ReleaseWireSummary::default())
        })
        .collect();
    let (c_drop, c_ref_held, c_ref_mid) = (peers[0].0, peers[1].0, peers[2].0);
    let refresh = |m: &mut RibManager, peer, session_id| {
        m.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer,
            session_id,
            afi: Afi::BgpLs,
            safi: Safi::BgpLs,
        });
    };
    let eor = |m: &mut RibManager, (afi, safi)| {
        m.handle_update(RibUpdate::EndOfRib {
            peer: feed,
            session_id: 1,
            afi,
            safi,
        });
    };
    refresh(&mut manager, c_ref_held, 11);

    let b1 = manager.adj_rib_out_commit_stats.resync_builds;
    eor(&mut manager, BGPLS);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds - b1, 0);
    assert_eq!(manager.dirty_peers.len(), 4);

    manager.handle_update(RibUpdate::PeerDown {
        peer: c_drop,
        session_id: 10,
    });
    assert!(!manager.dirty_peers.contains(&c_drop));
    refresh(&mut manager, c_ref_mid, 12);
    let b2 = manager.adj_rib_out_commit_stats.resync_builds;
    eor(&mut manager, LU);
    assert_eq!(
        manager.adj_rib_out_commit_stats.resync_builds - b2,
        0,
        "second non-unicast release must not sweep dirty ORR peers synchronously"
    );
    assert_eq!(manager.dirty_peers.len(), 3);

    for _ in 0..3 {
        let b = manager.adj_rib_out_commit_stats.resync_builds;
        let _ = manager.resync_dirty_peers_bounded();
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds - b, 1);
    }
    assert_eq!(manager.dirty_peers.len(), 0);
    for (idx, (peer, rx, wire)) in peers.iter_mut().enumerate().skip(1) {
        wire.drain(rx, orr_nh_y());
        assert_eq!(wire.unicast.len(), prefixes.len(), "peer {peer}");
        assert_eq!((wire.labeled_announces, wire.labeled_eors), (1, 1));
        assert!(wire.unicast.values().all(|nh| *nh == orr_nh_y()) && wire.bgpls_announces > 0);
        assert!(!wire.bgpls_eor_before_routes && !wire.labeled_eor_before_routes);
        assert!(!wire.borr_before_bgpls_eor);
        assert_eq!(wire.bgpls_eors, if idx == 2 { 2 } else { 1 }, "peer {peer}");
        if idx == 1 || idx == 2 {
            assert_eq!((wire.bgpls_borrs, wire.bgpls_eorrs), (1, 1), "peer {peer}");
        }
    }
}

/// A force-only ORR peer (`force_outbound_peers` without `dirty_peers`) is
/// promoted to dirty on selection release without losing its force bit, both
/// when it owes the family's End-of-RIB and when its initial End-of-RIB was
/// already sent before the hold armed, so its bounded resync tick still resends
/// unchanged rows before any owed BGP-LS End-of-RIB.
#[test]
fn orr_force_only_peer_promoted_on_selection_release_resends_unchanged_rows() {
    const BGPLS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    let prefixes: Vec<Ipv4Prefix> = (0..8u8)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 50 + i, 0), 24))
        .collect();
    let feed = peer_v4(ORR_FEED);
    let mut manager = setup_dormant_bgpls_manager(feed, &prefixes);

    // `c_no_eor` connects while the gate is dormant (initial BGP-LS EoR already sent).
    let (c_no_eor, c_with_eor) = (
        peer_v4(Ipv4Addr::new(10, 82, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 82, 0, 2)),
    );
    let mut rx_no_eor = connect_release_client(
        &mut manager,
        c_no_eor,
        10,
        Some(vantage_at_node_a()),
        vec![V4, BGPLS],
        64,
    );
    assert_eq!(drain_final_unicast(&mut rx_no_eor).len(), prefixes.len());
    assert!(!manager.eor_pending(c_no_eor).contains(&BGPLS));

    for update in receive_only_waiter(feed, 77, &[BGPLS]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(BGPLS));
    let mut rx_with_eor = connect_release_client(
        &mut manager,
        c_with_eor,
        11,
        Some(vantage_at_node_a()),
        vec![V4, BGPLS],
        64,
    );
    assert_eq!(drain_final_unicast(&mut rx_with_eor).len(), prefixes.len());
    assert!(manager.eor_pending(c_with_eor).contains(&BGPLS));

    for peer in [c_no_eor, c_with_eor] {
        manager.force_outbound_peers.insert(peer);
    }
    let before = manager.adj_rib_out_commit_stats.resync_builds;
    manager.handle_update(RibUpdate::EndOfRib {
        peer: feed,
        session_id: 77,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    });
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds - before, 0);
    for peer in [c_no_eor, c_with_eor] {
        assert!(
            manager.dirty_peers.contains(&peer),
            "force-only ORR peer must be promoted to dirty"
        );
        assert!(
            manager.force_outbound_peers.contains(&peer),
            "promotion must keep force_outbound_peers"
        );
    }
    for _ in 0..2 {
        let b = manager.adj_rib_out_commit_stats.resync_builds;
        let _ = manager.resync_dirty_peers_bounded();
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds - b, 1);
    }
    for (peer, rx, expect_eor) in [
        (c_no_eor, &mut rx_no_eor, 0usize),
        (c_with_eor, &mut rx_with_eor, 1),
    ] {
        assert!(
            !manager.dirty_peers.contains(&peer) && !manager.force_outbound_peers.contains(&peer)
        );
        let (mut resent, mut eors) = (0usize, 0usize);
        while let Ok(u) = rx.try_recv() {
            assert_eq!(eors, 0, "BGP-LS EoR must not precede resent unicast rows");
            resent += u.announce.len();
            eors += u.end_of_rib.iter().filter(|f| **f == BGPLS).count();
        }
        assert_eq!(
            resent,
            prefixes.len(),
            "force promotion must resend all unchanged rows"
        );
        assert_eq!(eors, expect_eor);
    }
}

/// An RR client's `PeerUp` with an ORR vantage, for a table that may already
/// hold routes.
fn orr_joiner(peer: PeerId, vantage: IpAddr) -> (RibUpdate, mpsc::Receiver<OutboundRouteUpdate>) {
    let (outbound_tx, out) = mpsc::channel(64);
    let up = RibUpdate::PeerUp {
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
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage),
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    };
    (up, out)
}

/// A selection hold can start after the family's rows were already in use:
/// a neighbor outside the restart roster feeds the topology before the first
/// roster session arms the gate. The held topology then leaves the ORR cache
/// at once, so a client bound before the hold, and two that join during it
/// with a cached and a new vantage, all use the ordinary best path until the
/// release, and their own vantage's best after it.
#[tokio::test(start_paused = true)]
async fn a_selection_hold_that_starts_late_hides_the_topology_from_every_client() {
    let family = (Afi::BgpLs, Safi::BgpLs);
    let waiter = peer_v4(Ipv4Addr::new(10, 9, 9, 8));
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    let handle = tokio::spawn(manager.run());
    for source in [ORR_SRC_X, ORR_SRC_Y] {
        register_orr_source(&tx, source).await;
    }
    tx.send(registering_peer_up(peer_v4(ORR_FEED), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, ORR_FEED).await;
    let client = |last| peer_v4(Ipv4Addr::new(10, 0, 0, last));
    let mut bound = orr_client_peer_up(&tx, client(2), Some(vantage_at_node_b())).await;
    announce_divergent_bests(&tx).await;
    let next_hop = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        drain_final_unicast(rx)
            .get(&orr_prefix_key())
            .map(|route| route.next_hop)
    };
    assert_eq!(next_hop(&mut bound), Some(orr_nh_y()));

    for update in receive_only_waiter(waiter, 1, &[family]) {
        tx.send(update).await.unwrap();
    }
    assert_eq!(query_orr_status(&tx).await.topology_nodes, 0);
    advance_orr_resync_ticks(&tx, 4).await;
    assert_eq!(next_hop(&mut bound), Some(orr_nh_x()));

    let (up, mut cached) = orr_joiner(client(3), vantage_at_node_b());
    tx.send(up).await.unwrap();
    let (up, mut new) = orr_joiner(client(4), vantage_at_node_a());
    tx.send(up).await.unwrap();
    let held = query_orr_status(&tx).await;
    assert_eq!(held.topology_nodes, 0);
    assert!(held.vantages.iter().all(|vantage| !vantage.resolved));
    advance_orr_resync_ticks(&tx, 4).await;
    assert_eq!(next_hop(&mut cached), Some(orr_nh_x()));
    assert_eq!(next_hop(&mut new), Some(orr_nh_x()));

    tx.send(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    })
    .await
    .unwrap();
    assert_eq!(query_orr_status(&tx).await.topology_nodes, 4);
    advance_orr_resync_ticks(&tx, 8).await;
    assert_eq!(next_hop(&mut bound), Some(orr_nh_y()));
    assert_eq!(next_hop(&mut cached), Some(orr_nh_y()));
    // Vantage A costs X lower too, so its best does not move.
    assert_eq!(next_hop(&mut new).unwrap_or(orr_nh_x()), orr_nh_x());

    drop(tx);
    handle.await.unwrap();
}

/// A client that joins after the topology moved ranks by the new costs: with
/// its vantage cached, and after the vantage's last client left before the
/// move, both while another vantage keeps the cache and when none does.
#[test]
fn an_orr_joiner_ranks_by_the_topology_as_it_is_now() {
    let sole = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let first_best = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        drain_final_unicast(rx)[&orr_prefix_key()].next_hop
    };
    for (left_before, other_vantage) in [(false, false), (true, true), (true, false)] {
        let mut burst = OrrClientBurst::new(64);
        assert_eq!(burst.announced_next_hops(), vec![orr_nh_x()]);
        let (up, _other) = orr_joiner(peer_v4(Ipv4Addr::new(10, 0, 0, 4)), vantage_at_node_b());
        if other_vantage {
            burst.manager.handle_update(up);
        }
        if left_before {
            burst.manager.handle_update(RibUpdate::PeerDown {
                peer: sole,
                session_id: 0,
            });
        }
        // A→X now costs more than A→Y.
        burst
            .manager
            .handle_update(feed_update(vec![a_x_link(100)], vec![]));
        let (up, mut out) = orr_joiner(peer_v4(Ipv4Addr::new(10, 0, 0, 3)), vantage_at_node_a());
        burst.manager.handle_update(up);
        assert_eq!(
            first_best(&mut out),
            orr_nh_y(),
            "vantage left before the change: {left_before}, another in use: {other_vantage}"
        );
    }
}

const HELD_FEED: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 8);
const BGP_LS: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);

/// The divergence scenario with ORR clients that come and go, driven without
/// the actor loop. BGP-LS selection waits for `waiters` once one connects.
struct OrrClients {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    outs: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    /// The session and vantage each client last came up with.
    clients: HashMap<PeerId, (u64, Option<IpAddr>)>,
}

impl OrrClients {
    fn new(waiters: &[Ipv4Addr]) -> Self {
        let (tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 255, 0, 1)),
            BgpMetrics::new(),
        )
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: waiters
                .iter()
                .map(|&waiter| SelectionDeferralWaiterConfig {
                    peer: peer_v4(waiter).into(),
                    families: vec![BGP_LS],
                })
                .collect(),
        });
        for source in [ORR_SRC_X, ORR_SRC_Y] {
            let mut up = registering_peer_up(peer_v4(source), 0);
            if let RibUpdate::PeerUp {
                is_ebgp, peer_asn, ..
            } = &mut up
            {
                *is_ebgp = false;
                *peer_asn = 65000;
            }
            manager.handle_update(up);
        }
        let mut fixture = Self {
            manager,
            tx,
            outs: Vec::new(),
            clients: HashMap::new(),
        };
        fixture.feeder_up(ORR_FEED, 0);
        for (source, next_hop) in [(ORR_SRC_X, orr_nh_x()), (ORR_SRC_Y, orr_nh_y())] {
            fixture.announce(source, 0, next_hop);
        }
        fixture
    }

    fn feeder_up(&mut self, feed: Ipv4Addr, session_id: u64) {
        let peer = peer_v4(feed);
        self.manager
            .handle_update(registering_peer_up(peer, session_id));
        self.manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            session_id,
            peer,
            announced: crate::orr::fixtures::square_topology(feed),
            withdrawn: vec![],
        });
    }

    fn announce(&mut self, source: Ipv4Addr, session_id: u64, next_hop: IpAddr) {
        self.manager.handle_update(RibUpdate::RoutesReceived {
            session_id,
            peer: peer_v4(source),
            announced: vec![ibgp_route(orr_prefix(), source, next_hop)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut self.manager);
    }

    /// Bring a client up. With `defer` its registration stays queued.
    fn client_up(&mut self, peer: PeerId, session: u64, vantage: Option<IpAddr>, defer: bool) {
        let (mut up, out) = orr_joiner(peer, vantage_at_node_a());
        if let RibUpdate::PeerUp {
            session_id,
            orr_vantage,
            ..
        } = &mut up
        {
            *session_id = session;
            *orr_vantage = vantage;
        }
        let threshold = self.manager.initial_dump_defer_min_routes;
        if defer {
            let (reply, _) = oneshot::channel();
            self.tx
                .try_send(RibUpdate::QueryLocRibCount { reply })
                .unwrap();
            self.manager.initial_dump_defer_min_routes = 0;
        }
        self.manager.handle_update(up);
        self.manager.initial_dump_defer_min_routes = threshold;
        while self.manager.try_recv_primary().is_some() {}
        self.outs.push(out);
        self.clients.insert(peer, (session, vantage));
    }

    /// End a client's session, or delete the neighbor.
    fn client_leaves(&mut self, peer: PeerId, deleted: bool) {
        let Some((session_id, _)) = self.clients.remove(&peer) else {
            return;
        };
        self.manager.handle_update(if deleted {
            RibUpdate::PeerDeleted {
                peer,
                label: None,
                keep_series: false,
            }
        } else {
            RibUpdate::PeerDown { peer, session_id }
        });
    }

    /// Connect the held feeder, which starts a hold.
    fn hold(&mut self, session_id: u64) {
        let peer = peer_v4(HELD_FEED);
        for update in receive_only_waiter(peer, session_id, &[BGP_LS]) {
            self.manager.handle_update(update);
        }
    }

    /// Deliver everything owed to the clients.
    fn settle(&mut self) {
        drain_source_departure(&mut self.manager);
        for _ in 0..64 {
            let more = self.manager.resync_dirty_peers_bounded();
            for out in &mut self.outs {
                while let Ok(update) = out.try_recv() {
                    drop(delivered(update));
                }
            }
            if !more && self.manager.dirty_peers.is_empty() {
                return;
            }
        }
        panic!("clients stay dirty: {:?}", self.manager.dirty_peers);
    }

    /// The next hop of the scenario prefix `peer` holds from us.
    fn sent(&self, peer: PeerId) -> Option<IpAddr> {
        let (prefix, path_id) = orr_prefix_key();
        self.manager
            .adj_ribs_out
            .get(&peer)?
            .get(&prefix, path_id)
            .map(|route| route.next_hop)
    }

    /// The bindings, the cache and what each client holds equal what the
    /// current sessions and topology give from an empty cache.
    fn check(&mut self, step: &str) {
        assert_eq!(self.manager.orr_rebuild_owed_updates, 0, "{step}");
        self.manager.assert_orr_cache_matches_rebuild();
        let cached = self.manager.orr.resolved.values();
        let unresolved = cached.filter(|resolved| !**resolved).count();
        let gauge = gauge_metric_value(&self.manager.metrics, "bgp_orr_unresolved_vantages", &[]);
        assert_eq!(gauge.to_string(), unresolved.to_string(), "{step}");
        for (peer, (_, vantage)) in &self.clients {
            let registered = self.manager.outbound_peers.contains_key(peer);
            assert_eq!(
                self.manager.peer_orr_vantage.get(peer),
                vantage.as_ref().filter(|_| registered),
                "{step}"
            );
        }
        self.settle();
        let clients: Vec<_> = self.manager.peer_orr_vantage.keys().copied().collect();
        let sent =
            |fixture: &Self| -> Vec<_> { clients.iter().map(|&peer| fixture.sent(peer)).collect() };
        let before = sent(self);
        *self.manager.orr = crate::orr::OrrState::default();
        self.manager.recompute_orr_owned();
        for &peer in &clients {
            self.manager.mark_outbound_dirty(peer);
        }
        self.settle();
        assert_eq!(before, sent(self), "{step}: {clients:?}");
    }
}

/// Clients join, leave, reconnect with another vantage and are deleted while
/// queued, in random order with topology changes, a second feeder and a
/// selection hold. After every step the cache and each client's best path
/// equal those from an empty cache.
#[tokio::test(start_paused = true)]
async fn orr_cache_matches_an_empty_one_in_any_order_of_joins_leaves_and_changes() {
    let (mut replaced, mut left_queued, mut held) = (0, 0, 0);
    for seed in 1..=80_u64 {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut pick = |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from((state >> 7) % bound).unwrap()
        };
        let mut f = OrrClients::new(&[HELD_FEED]);
        let mut steps = Vec::new();
        for session in 10..34 {
            let peer = peer_v4([2, 3, 4, 5].map(|last| Ipv4Addr::new(10, 0, 0, last))[pick(4)]);
            let vantage = [
                Some(vantage_at_node_a()),
                Some(vantage_at_node_b()),
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
                None,
            ][pick(4)];
            let step = pick(11);
            steps.push((step, peer, vantage));
            match step {
                0..=2 => {
                    replaced += usize::from(f.clients.contains_key(&peer));
                    f.client_up(peer, session, vantage, step == 2);
                }
                3 | 4 => {
                    let queued = f.manager.pending_initial_registrations.contains(&peer);
                    left_queued += usize::from(queued);
                    f.client_leaves(peer, step == 4);
                }
                5 => {
                    let link = a_x_link([1, 100][pick(2)]);
                    f.manager.handle_update(feed_update(vec![link], vec![]));
                }
                6 => {
                    // Node B's links carry the address of vantage B.
                    let links = crate::orr::fixtures::square_topology(ORR_FEED).split_off(2);
                    f.manager.handle_update(if pick(2) == 0 {
                        let keys = links.iter().map(crate::route::BgpLsRibRoute::key);
                        feed_update(vec![], keys.collect())
                    } else {
                        feed_update(links, vec![])
                    });
                }
                7 if f.manager.current_session_id(peer_v4(HELD_FEED)).is_none() => {
                    f.hold(session);
                    held += usize::from(f.manager.selection_deferred(BGP_LS));
                }
                8 => f.manager.expire_selection_deferral(),
                9 => {
                    let feed = Ipv4Addr::new(10, 9, 9, 7);
                    let peer = peer_v4(feed);
                    if let Some(session_id) = f.manager.current_session_id(peer) {
                        f.manager
                            .handle_update(RibUpdate::PeerDown { peer, session_id });
                    } else {
                        f.feeder_up(feed, session);
                    }
                }
                _ => {
                    while !f.manager.pending_initial_registrations.is_empty() {
                        f.manager.advance_pending_initial_registration();
                    }
                }
            }
            f.check(&format!("seed {seed} {steps:?}"));
        }
    }
    assert!(
        replaced > 50 && left_queued > 5 && held > 20,
        "{replaced} {left_queued} {held}"
    );
}

/// A feeder's topology rows leave the cache of a bound client when a restart
/// does not retain them, and when End-of-RIB or the end of a refresh sweeps
/// them.
#[tokio::test(start_paused = true)]
async fn orr_cache_follows_the_restart_end_of_rib_and_refresh_sweeps() {
    let peer = peer_v4(ORR_FEED);
    let session_id = 0;
    let (afi, safi) = BGP_LS;
    let restart = |gr_families| RibUpdate::PeerGracefulRestart {
        peer,
        session_id,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families,
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    };
    for (sweep, updates) in [
        ("restart", vec![restart(vec![(Afi::Ipv4, Safi::Unicast)])]),
        (
            "End-of-RIB",
            vec![
                restart(vec![BGP_LS]),
                registering_peer_up(peer, session_id),
                RibUpdate::EndOfRib {
                    peer,
                    session_id,
                    afi,
                    safi,
                },
            ],
        ),
        (
            "refresh",
            vec![
                RibUpdate::BeginRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                },
                RibUpdate::EndRouteRefresh {
                    peer,
                    session_id,
                    afi,
                    safi,
                },
            ],
        ),
    ] {
        let mut f = OrrClients::new(&[]);
        let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
        f.client_up(client, 1, Some(vantage_at_node_b()), false);
        f.settle();
        assert_eq!(f.sent(client), Some(orr_nh_y()), "{sweep}");
        for update in updates {
            f.manager.handle_update(update);
        }
        f.settle();
        assert_eq!(f.manager.orr.topology.node_count(), 0, "{sweep}");
        assert_eq!(f.sent(client), Some(orr_nh_x()), "{sweep}");
    }
}

/// A client that sends the ordinary best path itself holds its vantage's
/// other path, so a hold withdraws it. While a collision refresh is open,
/// each reconnect of a held feeder ends the hold and starts it again.
#[tokio::test(start_paused = true)]
async fn a_repeated_hold_withdraws_the_vantage_best_from_the_ordinary_best_sender() {
    let survivor = Ipv4Addr::new(10, 9, 9, 6);
    let sender = Ipv4Addr::new(10, 0, 0, 1);
    let client = peer_v4(sender);
    let mut f = OrrClients::new(&[HELD_FEED, survivor]);
    f.client_up(client, 1, Some(vantage_at_node_a()), false);
    f.announce(sender, 1, orr_nh_x());
    let stage = f
        .manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .await_collision_failback_refresh(
            peer_v4(survivor),
            5,
            false,
            &HashSet::from([BGP_LS]),
            true,
            &f.manager.metrics,
        )
        .unwrap();
    f.manager
        .apply_selection_deferral_transitions(stage, "collision refresh");
    f.settle();
    assert_eq!(f.sent(client), Some(orr_nh_x()));
    for session_id in 20..23 {
        f.hold(session_id);
        f.settle();
        assert_eq!(f.sent(client), None, "held by session {session_id}");
        f.manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(HELD_FEED),
            session_id,
        });
        f.settle();
        assert_eq!(f.sent(client), Some(orr_nh_x()), "after {session_id}");
    }
}

#[tokio::test]
async fn plain_rr_reflects_both_unicast_paths_only_to_add_path_client() {
    let (tx, handle) = orr_rr_manager().await;
    let (out_tx, mut multi) = mpsc::channel(64);
    tx.send(super::orr_and_held_first_table::rr_client_peer_up(
        Ipv4Addr::new(10, 0, 0, 3),
        0,
        out_tx,
        ipv4_sendable(),
        None,
        add_path_limits([(Afi::Ipv4, Safi::Unicast)], 2),
        None,
    ))
    .await
    .unwrap();
    drain_eor(&mut multi).await;
    let mut single = orr_client_peer_up(&tx, peer_v4(Ipv4Addr::new(10, 0, 0, 4)), None).await;

    announce_divergent_bests(&tx).await;
    drop(tx);
    handle.await.unwrap();

    let prefix = Prefix::V4(orr_prefix());
    let paths = drain_final_unicast(&mut multi);
    assert_eq!(paths.len(), 2);
    for hop in [orr_nh_x(), orr_nh_y()] {
        assert!(
            paths
                .iter()
                .any(|((p, _), r)| *p == prefix && r.next_hop == hop)
        );
    }
    let paths = drain_final_unicast(&mut single);
    assert_eq!(paths.len(), 1);
    assert_eq!(
        paths.get(&(prefix, 0)).map(|r| r.next_hop),
        Some(orr_nh_x())
    );
}

#[tokio::test]
async fn ranked_orr_skips_suppressed_vantage_best() {
    let (tx, handle) = orr_rr_manager().await;
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 33));
    let (outbound_tx, mut rx) = mpsc::channel(32);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: Some(vantage_at_node_b()),
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits(ipv4_sendable(), 1),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    drain_eor(&mut rx).await;
    announce_divergent_bests(&tx).await;
    assert_eq!(
        drain_final_unicast(&mut rx)
            .values()
            .next()
            .unwrap()
            .next_hop,
        orr_nh_y()
    );
    announce_unicast(
        &tx,
        ORR_SRC_Y,
        vec![super::unicast::with_no_advertise(ibgp_route(
            orr_prefix(),
            ORR_SRC_Y,
            orr_nh_y(),
        ))],
    )
    .await;
    let _ = query_best_routes(&tx).await;
    let next = drain_final_unicast(&mut rx);
    assert_eq!(next.len(), 1);
    let x = next.values().next().unwrap();
    assert_eq!(x.next_hop, orr_nh_x());
    let (reply, ob) = oneshot::channel();
    tx.send(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix: x.prefix,
        rd: None,
        labeled: false,
        source: Some(crate::update::RouteSourceIdentity {
            peer: peer_v4(ORR_SRC_X),
            path_id: 0,
        }),
        reply,
    })
    .await
    .unwrap();
    let decision = ob.await.unwrap().unwrap();
    assert_eq!(decision.path_id, x.path_id);
    assert!(decision.already_advertised, "{decision:?}");
    tx.send(RibUpdate::PeerDown {
        peer: peer_v4(ORR_SRC_X),
        session_id: 0,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    assert!(
        rx.try_recv()
            .unwrap()
            .unicast_withdrawals()
            .any(|k| *k == (x.prefix, x.path_id))
    );
    drop(tx);
    handle.await.unwrap();
}
