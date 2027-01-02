use super::*;
use crate::attr_set::AttrSet;
use crate::best_path::{BestPathReason, MultipathEligibility, ValidationRanking};
use crate::test_support::peer_v4;

/// Helper: build an IPv6 route with specific peer, AS path, and
/// `LOCAL_PREF` for dual-stack Add-Path tests.
fn make_multipath_route_v6(
    prefix: Ipv6Prefix,
    peer: Ipv4Addr,
    next_hop: Ipv6Addr,
    asns: Vec<u32>,
    local_pref: u32,
) -> Route {
    Route {
        prefix: Prefix::V6(prefix),
        next_hop: IpAddr::V6(next_hop),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(asns)],
            }),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V4(peer)),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    }
}

#[tokio::test]
async fn multipath_send_advertises_multiple_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Inject two routes for the same prefix from different peers
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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

    // Register multi-path target (send_max=5)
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // Initial dump should contain both routes
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(
        update.announce.len(),
        2,
        "multi-path peer should receive 2 routes"
    );
    // path_ids should be 1-indexed rank
    let mut path_ids: Vec<u32> = update.announce.iter().map(|r| r.path_id).collect();
    path_ids.sort_unstable();
    assert_eq!(path_ids, vec![1, 2]);
    // Higher LOCAL_PREF route should be path_id 1 (best)
    let best = update.announce.iter().find(|r| r.path_id == 1).unwrap();
    assert_eq!(best.next_hop, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

    drop(tx);
    handle.await.unwrap();
}

#[expect(
    clippy::too_many_lines,
    reason = "one live session proves initial rank, payload replacement, explain, and withdrawal compaction"
)]
#[tokio::test]
async fn same_peer_add_path_rank_is_stable_across_order_and_replacement() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let source = peer_v4(Ipv4Addr::new(10, 0, 7, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 7, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);

    let mut path_7 = make_multipath_route(prefix, Ipv4Addr::new(10, 0, 7, 1), vec![65001], 100);
    path_7.path_id = 7;
    path_7.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    let mut path_9 = path_7.clone();
    path_9.path_id = 9;
    path_9.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![path_9.clone(), path_7.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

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
        add_path_send_families: add_path_limits(ipv4_sendable(), 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();

    let initial = fixture_update(out_rx.recv()).await;
    assert_eq!(initial.announce.len(), 2);
    assert_eq!(
        initial
            .announce
            .iter()
            .find(|route| route.path_id == 1)
            .unwrap()
            .next_hop,
        path_7.next_hop,
        "reverse insertion order must not assign rank 1 to path 9"
    );
    drain_eor(&mut out_rx).await;

    let explain = query_explain_best_path_for_peer(&tx, Prefix::V4(prefix), target)
        .await
        .unwrap();
    assert_eq!(explain.best.as_ref().unwrap().path_id, 7);
    assert_eq!(explain.best_reason, Some(BestPathReason::LowerPathId));
    assert_eq!(explain.best_reason_detail, "path_id 7 < 9");
    assert_eq!(
        explain.candidates[0].vs_best_reason,
        BestPathReason::LowerPathId
    );
    assert_eq!(explain.candidates[0].vs_best_detail, "path_id 9 > 7");
    assert_eq!(explain.candidates[0].advertised_path_id, 2);

    path_7.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![path_7.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    let replacement = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("replacement update must arrive")
        .expect("outbound channel must stay open");
    assert_eq!(replacement.announce.len(), 1);
    assert_eq!(replacement.announce[0].path_id, 1);
    assert_eq!(replacement.announce[0].next_hop, path_7.next_hop);
    assert_eq!(replacement.unicast_withdrawals().count(), 0);
    assert!(
        matches!(
            out_rx.try_recv().map(delivered),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "replacement must produce one exact outbound update"
    );

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), 7)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;
    let reranked = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("rerank update must arrive")
        .expect("outbound channel must stay open");
    assert!(
        reranked.announce.is_empty(),
        "surviving sibling keeps its existing outbound path ID without re-announcement"
    );
    assert_eq!(
        reranked.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 1)]
    );
    assert!(
        matches!(
            out_rx.try_recv().map(delivered),
            Err(mpsc::error::TryRecvError::Empty)
        ),
        "withdrawal must produce one exact withdrawal update"
    );

    drop(tx);
    handle.await.unwrap();
}

/// `NO_ADVERTISE` removes one Add-Path candidate before ranking and
/// export policy. Its path ID 1 is withdrawn even when policy would remove
/// the well-known community and permit the scoped route; the remaining
/// sibling keeps path ID 2.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario proves live and explain rank parity before and after policy"
)]
#[tokio::test]
async fn no_advertise_candidate_is_withdrawn_and_its_add_path_sibling_keeps_its_key() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let source_a = Ipv4Addr::new(10, 0, 1, 1);
    let source_b = Ipv4Addr::new(10, 0, 1, 2);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);

    for (source, local_pref) in [(source_a, 200), (source_b, 100)] {
        tx.send(registering_peer_up(peer_v4(source), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: vec![make_multipath_route(
                prefix,
                source,
                vec![u32::from(source.octets()[3]) + 65000],
                local_pref,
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
    }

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
        export_policy: Some(super::unicast::no_advertise_removal_chain(false)),
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits(ipv4_sendable(), 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    let initial = fixture_update(out_rx.recv()).await;
    assert_eq!(initial.announce.len(), 2);
    assert_eq!(
        initial
            .announce
            .iter()
            .find(|route| route.path_id == 1)
            .unwrap()
            .peer,
        peer_v4(source_a)
    );
    drain_eor(&mut out_rx).await;

    let scoped =
        super::unicast::with_no_advertise(make_multipath_route(prefix, source_a, vec![65001], 200));

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(source_a),
        announced: vec![scoped],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let _ = query_best_routes(&tx).await;

    let update = out_rx
        .try_recv()
        .map(delivered)
        .expect("withdrawal emitted after query synchronization");
    assert!(update.announce.is_empty(), "the sibling keeps its path ID");
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 1)]
    );
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "one delta is sufficient"
    );

    let advertised = collect_advertised_routes(&tx, target).await;
    assert_eq!(advertised.len(), 1);
    assert_eq!(advertised[0].peer, peer_v4(source_b));
    assert_eq!(advertised[0].path_id, 2);

    let explain = query_explain_best_path_for_peer(&tx, Prefix::V4(prefix), target)
        .await
        .expect("known Add-Path peer");
    let sibling = explain
        .candidates
        .iter()
        .find(|candidate| candidate.route.peer == peer_v4(source_b))
        .expect("runner-up is present in best-path explain");
    assert_eq!(
        sibling.advertised_path_id, 2,
        "ExplainBestPath applies pre-policy NO_ADVERTISE before key assignment"
    );

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: Some(super::unicast::no_advertise_addition_chain(false)),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(response.await.unwrap(), Ok(()));
    let _ = query_best_routes(&tx).await;

    let update = out_rx
        .try_recv()
        .map(delivered)
        .expect("policy-added NO_ADVERTISE withdraws the remaining rank");
    assert!(update.announce.is_empty());
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 2)]
    );
    let response = collect_advertised_routes(&tx, target).await;
    assert!(response.is_empty());

    let explain = query_explain_best_path_for_peer(&tx, Prefix::V4(prefix), target)
        .await
        .expect("known Add-Path peer");
    let sibling = explain
        .candidates
        .iter()
        .find(|candidate| candidate.route.peer == peer_v4(source_b))
        .expect("runner-up is present in best-path explain");
    assert_eq!(
        sibling.advertised_path_id, 0,
        "ExplainBestPath skips post-policy NO_ADVERTISE before key assignment"
    );

    // Post-policy NO_ADVERTISE suppression must surface through live
    // policy-filtered observability, not only export explain.
    let history = query_route_event_history(&tx, Some(target), Some(Afi::Ipv4), None, 10).await;
    let policy_filtered = history
        .iter()
        .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
        .collect::<Vec<_>>();
    assert_eq!(
        policy_filtered.len(),
        1,
        "policy-added NO_ADVERTISE emits one policy-filtered event"
    );
    assert_eq!(policy_filtered[0].peer, Some(peer_v4(source_b).addr()));
    assert_eq!(policy_filtered[0].target_peer, Some(target.addr()));
    assert_eq!(policy_filtered[0].prefix, Prefix::V4(prefix));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_respects_send_max() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let peer2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Inject 3 routes
    for (peer, peer_addr, asn, lp) in [
        (peer1, Ipv4Addr::new(10, 0, 0, 1), 65001, 200),
        (peer2, Ipv4Addr::new(10, 0, 0, 2), 65002, 150),
        (peer3, Ipv4Addr::new(10, 0, 0, 3), 65003, 100),
    ] {
        tx.send(registering_peer_up(PeerId::from_addr(peer), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: PeerId::from_addr(peer),
            announced: vec![make_multipath_route(prefix, peer_addr, vec![asn], lp)],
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

    // Register target with send_max=2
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 2),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let update = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("initial Add-Path dump within 2s")
        .map(delivered)
        .unwrap();
    assert_eq!(
        update.announce.len(),
        2,
        "send_max=2 should limit to 2 routes"
    );
    // Should be the top 2 by LOCAL_PREF (200 and 150)
    let next_hops: Vec<IpAddr> = update.announce.iter().map(|r| r.next_hop).collect();
    assert!(next_hops.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(next_hops.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_split_horizon() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Register multi-path target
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    drain_eor(&mut out_rx).await;

    // Inject route from peer1 and target (target's own route)
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: target,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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

    assert_eq!(query_received_routes(&tx, target).await.len(), 1);
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(
        update.announce.len(),
        1,
        "split-horizon should exclude target's own route"
    );
    assert_eq!(
        update.announce[0].next_hop,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    );

    assert!(
        out_rx.try_recv().is_err(),
        "the target's own candidate stays suppressed"
    );
    drop(tx);
    handle.await.unwrap();
}

/// The Add-Path initial dump applies the same split horizon: a deferred
/// registration accepts the target's own route before its dump runs, and
/// the dump must not echo that path back.
#[test]
fn multipath_initial_dump_split_horizon_after_deferred_registration() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    register_test_peer(&mut manager, peer1, 0);

    // Queued work defers the target's outbound registration.
    let (reply, _response) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    manager.initial_dump_defer_min_routes = 0;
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
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    assert!(manager.pending_initial_registrations.contains(&target));

    for (peer, next_hop, asn, local_pref) in [
        (peer1, Ipv4Addr::new(10, 0, 0, 1), 65001, 200),
        (target, Ipv4Addr::new(10, 0, 0, 2), 65002, 100),
    ] {
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer,
            announced: vec![make_multipath_route(
                prefix,
                next_hop,
                vec![asn],
                local_pref,
            )],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    assert_eq!(manager.ribs[&target].len(), 1, "the own route is accepted");
    assert!(out_rx.try_recv().is_err(), "nothing sent before the dump");

    manager.advance_pending_initial_registration();
    let mut next_hops = Vec::new();
    while let Ok(update) = out_rx.try_recv() {
        next_hops.extend(
            delivered(update)
                .announce
                .iter()
                .map(|route| route.next_hop),
        );
    }
    assert_eq!(
        next_hops,
        [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        "the initial dump must exclude the target's own path"
    );
}

#[tokio::test]
async fn multipath_withdrawal_on_candidate_removal() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Register multi-path target first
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Inject 2 routes
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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
    let update = fixture_update(out_rx.recv()).await;
    // Should now have an announcement for the second path
    assert!(!update.announce.is_empty());

    // Now withdraw peer2's route
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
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
    let update = fixture_update(out_rx.recv()).await;
    // Should have a withdrawal for the removed path
    assert!(
        update.unicast_withdrawals().next().is_some(),
        "removing a candidate should produce a withdrawal"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn single_best_peer_unaffected_by_multipath_config() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Inject 2 routes
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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

    // Register single-best target (send_max=0)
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

    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(
        update.announce.len(),
        1,
        "single-best peer should get only 1 route"
    );
    assert_eq!(
        update.announce[0].path_id, 0,
        "single-best peer should get path_id=0"
    );
    assert_eq!(
        update.announce[0].next_hop,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        "single-best peer should get the best route"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_peer_down_cleans_up_state() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 1));

    // Register multi-path target
    let (out_tx, _out_rx) = mpsc::channel(64);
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // Peer goes down
    tx.send(RibUpdate::PeerDown {
        peer: target,
        session_id: 0,
    })
    .await
    .unwrap();

    // Re-register as single-best (send_max=0) — should work fine,
    // state was properly cleaned up
    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65001],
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

    let (reconnect_tx, mut reconnect_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: reconnect_tx,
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

    let update = fixture_update(reconnect_rx.recv()).await;
    assert_eq!(update.announce.len(), 1);
    assert_eq!(update.announce[0].path_id, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_incremental_route_addition() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Register multi-path target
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Add first route
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1, "first route announced");
    assert_eq!(update.announce[0].path_id, 1);

    // Add second route — should get an incremental update
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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
    let update = fixture_update(out_rx.recv()).await;
    // The new route should be announced (path_id 2)
    let new_announcements: Vec<_> = update
        .announce
        .iter()
        .filter(|r| r.next_hop == IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        .collect();
    assert!(
        !new_announcements.is_empty(),
        "second route should be announced incrementally"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_mixed_peers_single_and_multi() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source1, 0)).await.unwrap();
    let source2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(source2, 0)).await.unwrap();
    let multi_target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let single_target = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Inject 2 routes
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source2,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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

    // Register multi-path target
    let (multi_tx, mut multi_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: multi_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: multi_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    // Register single-best target
    let (single_tx, mut single_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: single_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: single_tx,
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

    // Multi-path target gets 2 routes
    let multi_update = fixture_update(multi_rx.recv()).await;
    assert_eq!(multi_update.announce.len(), 2);

    // Single-best target gets 1 route
    let single_update = fixture_update(single_rx.recv()).await;
    assert_eq!(single_update.announce.len(), 1);
    assert_eq!(single_update.announce[0].path_id, 0);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_ipv6_advertises_multiple_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);

    let mk = |peer_addr: Ipv4Addr, asn: u32, local_pref: u32| Route {
        prefix: Prefix::V6(prefix),
        next_hop: "2001:db8::1".parse().unwrap(),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer_addr),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![asn])],
            }),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V4(peer_addr)),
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
        peer: peer1,
        announced: vec![mk(Ipv4Addr::new(10, 0, 0, 1), 65001, 200)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![mk(Ipv4Addr::new(10, 0, 0, 2), 65002, 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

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
        sendable_families: vec![(Afi::Ipv6, Safi::Unicast)],
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits([(Afi::Ipv6, Safi::Unicast)], 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(
        update.announce.len(),
        2,
        "IPv6 multi-path peer should receive both routes"
    );
    let mut path_ids: Vec<u32> = update.announce.iter().map(|r| r.path_id).collect();
    path_ids.sort_unstable();
    assert_eq!(path_ids, vec![1, 2]);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_partial_negotiation_ipv4_only() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix4 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let prefix6 = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![
            make_multipath_route(prefix4, Ipv4Addr::new(10, 0, 0, 1), vec![65001], 200),
            make_multipath_route_v6(
                prefix6,
                Ipv4Addr::new(10, 0, 0, 1),
                "2001:db8::1".parse().unwrap(),
                vec![65001],
                200,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![
            make_multipath_route(prefix4, Ipv4Addr::new(10, 0, 0, 2), vec![65002], 100),
            make_multipath_route_v6(
                prefix6,
                Ipv4Addr::new(10, 0, 0, 2),
                "2001:db8::2".parse().unwrap(),
                vec![65002],
                100,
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::Unicast)], 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    let v4_routes: Vec<_> = update
        .announce
        .iter()
        .filter(|r| r.prefix == Prefix::V4(prefix4))
        .collect();
    let v6_routes: Vec<_> = update
        .announce
        .iter()
        .filter(|r| r.prefix == Prefix::V6(prefix6))
        .collect();
    assert_eq!(v4_routes.len(), 2, "IPv4 should use multi-path send");
    assert_eq!(v6_routes.len(), 1, "IPv6 should fall back to single-best");
    let mut v4_path_ids: Vec<u32> = v4_routes.iter().map(|r| r.path_id).collect();
    v4_path_ids.sort_unstable();
    assert_eq!(v4_path_ids, vec![1, 2]);
    assert_eq!(v6_routes[0].path_id, 0);
    drain_eor(&mut out_rx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_partial_negotiation_ipv6_only() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix4 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let prefix6 = Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 48);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![
            make_multipath_route(prefix4, Ipv4Addr::new(10, 0, 0, 1), vec![65001], 200),
            make_multipath_route_v6(
                prefix6,
                Ipv4Addr::new(10, 0, 0, 1),
                "2001:db8::1".parse().unwrap(),
                vec![65001],
                200,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![
            make_multipath_route(prefix4, Ipv4Addr::new(10, 0, 0, 2), vec![65002], 100),
            make_multipath_route_v6(
                prefix6,
                Ipv4Addr::new(10, 0, 0, 2),
                "2001:db8::2".parse().unwrap(),
                vec![65002],
                100,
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits([(Afi::Ipv6, Safi::Unicast)], 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    let v4_routes: Vec<_> = update
        .announce
        .iter()
        .filter(|r| r.prefix == Prefix::V4(prefix4))
        .collect();
    let v6_routes: Vec<_> = update
        .announce
        .iter()
        .filter(|r| r.prefix == Prefix::V6(prefix6))
        .collect();
    assert_eq!(v4_routes.len(), 1, "IPv4 should fall back to single-best");
    assert_eq!(v6_routes.len(), 2, "IPv6 should use multi-path send");
    assert_eq!(v4_routes[0].path_id, 0);
    let mut v6_path_ids: Vec<u32> = v6_routes.iter().map(|r| r.path_id).collect();
    v6_path_ids.sort_unstable();
    assert_eq!(v6_path_ids, vec![1, 2]);
    drain_eor(&mut out_rx).await;

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "large end-to-end test covering many route-refresh edge cases"
)]
async fn route_refresh_partial_negotiation_respects_family_mode() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix4 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 10, 0), 24);
    let prefix6 = Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 48);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![
            make_multipath_route(prefix4, Ipv4Addr::new(10, 0, 0, 1), vec![65001], 200),
            make_multipath_route_v6(
                prefix6,
                Ipv4Addr::new(10, 0, 0, 1),
                "2001:db8::1".parse().unwrap(),
                vec![65001],
                200,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![
            make_multipath_route(prefix4, Ipv4Addr::new(10, 0, 0, 2), vec![65002], 100),
            make_multipath_route_v6(
                prefix6,
                Ipv4Addr::new(10, 0, 0, 2),
                "2001:db8::2".parse().unwrap(),
                vec![65002],
                100,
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
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::Unicast)], 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    let _ = fixture_update(out_rx.recv()).await;
    drain_eor(&mut out_rx).await;

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let update = fixture_update(out_rx.recv()).await;
    let v4_routes: Vec<_> = update
        .announce
        .iter()
        .filter(|r| r.prefix == Prefix::V4(prefix4))
        .collect();
    assert_eq!(v4_routes.len(), 2, "IPv4 refresh should be multi-path");
    let mut v4_path_ids: Vec<u32> = v4_routes.iter().map(|r| r.path_id).collect();
    v4_path_ids.sort_unstable();
    assert_eq!(v4_path_ids, vec![1, 2]);
    assert_eq!(update.end_of_rib, vec![(Afi::Ipv4, Safi::Unicast)]);

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    })
    .await
    .unwrap();
    let update = fixture_update(out_rx.recv()).await;
    let v6_routes: Vec<_> = update
        .announce
        .iter()
        .filter(|r| r.prefix == Prefix::V6(prefix6))
        .collect();
    assert_eq!(v6_routes.len(), 1, "IPv6 refresh should be single-best");
    assert_eq!(v6_routes[0].path_id, 0);
    assert_eq!(update.end_of_rib, vec![(Afi::Ipv6, Safi::Unicast)]);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn multipath_send_max_one_uses_path_id_one() {
    // send_max=1 should behave like single-best but with path_id=1 (not 0).
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 1),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.announce.len(), 1, "send_max=1 sends only one route");
    assert_eq!(
        update.announce[0].path_id, 1,
        "multi-path peer uses path_id=1 not 0"
    );
    assert_eq!(
        update.announce[0].next_hop,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        "should be the best route"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "multipath policy-filter scenario keeps both peers and assertions together"
)]
async fn multipath_policy_filtered_events_for_denied_candidates() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};

    // Deny all prefixes in 192.168.0.0/16
    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16);
    let export_policy = PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: Some(Prefix::V4(denied_prefix)),
            ge: None,
            le: Some(32),
            action: PolicyAction::Deny,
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
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }]);

    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        Some(export_policy),
        None,
        metrics.clone(),
    );
    let handle = tokio::spawn(manager.run());

    let peer1 = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

    // Register multi-path target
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
        add_path_send_families: add_path_limits(ipv4_sendable(), 5),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;

    // Inject 2 routes for the denied prefix
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            vec![65001],
            200,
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
    // Two distribution passes (one evaluation, then two): without this
    // barrier the queued messages coalesce into one window.
    let _ = query_best_routes(&tx).await;
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_multipath_route(
            prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            vec![65002],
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

    // Force serialization — query to ensure all RoutesReceived processed
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: full_snapshot_query_deadline(),
        reply: reply_tx,
    })
    .await
    .unwrap();
    let _ = reply_rx.await;

    // No outbound updates should have been sent (all denied)
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "all candidates denied by export policy — nothing sent"
    );
    let history = query_route_event_history(&tx, Some(target), Some(Afi::Ipv4), None, 10).await;
    let policy_filtered = history
        .iter()
        .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
        .collect::<Vec<_>>();
    assert_eq!(policy_filtered.len(), 2);
    assert!(policy_filtered.iter().all(|event| {
        event.target_peer == Some(target.addr())
            && event.prefix == Prefix::V4(prefix)
            && event.reason == "policy_denied"
    }));
    assert!(
        (policy_metric_value(&metrics, "10.0.0.3", "inline", "export", "deny") - 3.0).abs()
            < f64::EPSILON
    );
    let stats = query_neighbor_policy_stats(&tx, target).await;
    assert_eq!(stats.export_policy_routes_permitted, 0);
    assert_eq!(stats.export_policy_routes_denied, 3);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_groups_equal_cost_ecmp() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    // Two equal-cost eBGP paths (empty attrs ⇒ same LP/AS/origin/MED/class).
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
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
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![make_route(prefix, Ipv4Addr::new(10, 0, 0, 2))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let cands = query_fib_install_candidates(&tx, 2).await;
    assert_eq!(cands.len(), 1);
    let c = &cands[0];
    let nhs: Vec<IpAddr> = c.next_hops.iter().map(|n| n.next_hop).collect();
    assert_eq!(nhs.len(), 2, "both equal-cost next-hops installed");
    // best (lower peer addr tiebreak) is index 0
    assert_eq!(c.next_hops[0].next_hop, c.best.next_hop);
    assert!(nhs.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(nhs.contains(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_preserve_link_local_next_hop_scope() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let scope = NextHopScope {
        interface: Arc::from("eth1"),
        ifindex: 7,
    };
    let route = Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V6("fe80::1".parse().unwrap()),
        link_local_next_hop: Some("fe80::1".parse().unwrap()),
        next_hop_scope: Some(Box::new(scope.clone())),
        peer: PeerId::from_addr(IpAddr::V6("fe80::2".parse().unwrap())),
        attributes: AttrSet::new(vec![]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V6("fe80::2".parse().unwrap())),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };
    tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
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

    let cands = query_fib_install_candidates(&tx, 1).await;
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].best.next_hop_scope.as_deref(), Some(&scope));
    assert_eq!(cands[0].next_hops[0].next_hop_scope, Some(scope));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_keep_same_link_local_on_distinct_ifindexes() {
    // ADR-0069: two equal-cost routes whose next-hop is the same fe80::/10
    // address but reached over different interfaces are distinct forwarding
    // next-hops. The ECMP dedup keys on (next-hop, ifindex), so both must
    // install as ECMP rather than collapsing to one path on the bare address.
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let shared_nh = IpAddr::V6("fe80::1".parse().unwrap());
    let make_scoped = |ifname: &'static str, ifindex: u32, peer: &str| Route {
        prefix: Prefix::V4(prefix),
        next_hop: shared_nh,
        link_local_next_hop: Some("fe80::1".parse().unwrap()),
        next_hop_scope: Some(Box::new(NextHopScope {
            interface: Arc::from(ifname),
            ifindex,
        })),
        peer: PeerId::from_addr(IpAddr::V6(peer.parse().unwrap())),
        attributes: AttrSet::new(vec![]),
        received_at: crate::route::ReceivedAt::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: session_router_id(IpAddr::V6(peer.parse().unwrap())),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: crate::route::AspaContextId::DEFAULT,
    };
    for route in [
        make_scoped("eth1", 7, "fe80::2"),
        make_scoped("eth2", 9, "fe80::3"),
    ] {
        tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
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
    }

    let cands = query_fib_install_candidates(&tx, 2).await;
    assert_eq!(cands.len(), 1, "one prefix");
    let mut ifindexes: Vec<u32> = cands[0]
        .next_hops
        .iter()
        .filter_map(|nh| nh.next_hop_scope.as_ref().map(|scope| scope.ifindex))
        .collect();
    ifindexes.sort_unstable();
    assert_eq!(
        ifindexes,
        vec![7, 9],
        "same fe80:: next-hop on two ifindexes must install as two ECMP paths"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_multipath_relax_groups_different_as_paths() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let peer1 = Ipv4Addr::new(1, 0, 0, 1);
    let peer2 = Ipv4Addr::new(1, 0, 0, 2);
    // Same AS_PATH *length* (2), different ASNs: strict refuses to group, relax
    // (ADR-0066 multipath-relax) groups them as ECMP.

    tx.send(registering_peer_up(peer_v4(peer1), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(peer1),
        announced: vec![make_route_with_as_path(prefix, peer1, vec![65001, 65010])],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(registering_peer_up(peer_v4(peer2), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(peer2),
        announced: vec![make_route_with_as_path(prefix, peer2, vec![65001, 65020])],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Strict: exact AS_PATH required → only the best installs (1 next-hop).
    let strict = query_fib_install_candidates_relax(&tx, 2, false).await;
    assert_eq!(strict.len(), 1);
    assert_eq!(
        strict[0].next_hops.len(),
        1,
        "strict mode: different AS_PATHs do not group"
    );

    // Relax: equal-length AS_PATHs co-install (2 next-hops).
    let relaxed = query_fib_install_candidates_relax(&tx, 2, true).await;
    assert_eq!(relaxed.len(), 1);
    assert_eq!(
        relaxed[0].next_hops.len(),
        2,
        "multipath-relax: equal-length AS_PATHs group as ECMP"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Attach a Link Bandwidth Extended Community (bytes/second) to a route.
fn make_route_with_link_bw(
    prefix: Ipv4Prefix,
    peer: Ipv4Addr,
    asns: Vec<u32>,
    bw: Option<f32>,
) -> Route {
    let mut route = make_route_with_as_path(prefix, peer, asns);
    if let Some(bw) = bw {
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::ExtendedCommunities(vec![
                ExtendedCommunity::link_bandwidth(65001, bw),
            ]));
        });
    }
    route
}

#[tokio::test]
async fn fib_install_candidates_weighted_proportional_to_link_bandwidth() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let peer1 = Ipv4Addr::new(1, 0, 0, 1); // best (lowest BGP Identifier), 40G
    let peer2 = Ipv4Addr::new(1, 0, 0, 2); // sibling, 10G
    for (peer, bw) in [(peer1, 40e9), (peer2, 10e9)] {
        tx.send(registering_peer_up(peer_v4(peer), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(peer),
            announced: vec![make_route_with_link_bw(
                prefix,
                peer,
                vec![65001, 65010],
                Some(bw),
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
    }

    // Weighting on: 40G best maps to 256, the 10G sibling to 64 (ratio 1:4).
    let weighted = query_fib_install_candidates_weighted(&tx, 2, true).await;
    assert_eq!(weighted.len(), 1);
    let nhs = &weighted[0].next_hops;
    assert_eq!(nhs.len(), 2);
    assert_eq!(nhs[0].next_hop, IpAddr::V4(peer1));
    assert_eq!(nhs[0].weight, 256);
    assert_eq!(nhs[1].next_hop, IpAddr::V4(peer2));
    assert_eq!(nhs[1].weight, 64);

    // Weighting off: same group, every next-hop equal-cost (weight 1).
    let equal = query_fib_install_candidates_weighted(&tx, 2, false).await;
    assert!(equal[0].next_hops.iter().all(|nh| nh.weight == 1));

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_weighted_all_or_nothing_on_missing_bandwidth() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let peer1 = Ipv4Addr::new(1, 0, 0, 1);
    let peer2 = Ipv4Addr::new(1, 0, 0, 2);
    // peer1 carries a Link Bandwidth community; peer2 does not.

    tx.send(registering_peer_up(peer_v4(peer1), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(peer1),
        announced: vec![make_route_with_link_bw(
            prefix,
            peer1,
            vec![65001, 65010],
            Some(40e9),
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

    tx.send(registering_peer_up(peer_v4(peer2), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(peer2),
        announced: vec![make_route_with_link_bw(
            prefix,
            peer2,
            vec![65001, 65010],
            None,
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

    // A single path missing the community ⇒ the whole prefix stays equal-cost.
    let weighted = query_fib_install_candidates_weighted(&tx, 2, true).await;
    assert_eq!(weighted[0].next_hops.len(), 2);
    assert!(
        weighted[0].next_hops.iter().all(|nh| nh.weight == 1),
        "all-or-nothing: one missing bandwidth disables weighting for the group"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_respects_max_paths() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    for (peer, nh) in [
        (
            IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            Ipv4Addr::new(10, 0, 0, 1),
        ),
        (
            IpAddr::V4(Ipv4Addr::new(1, 0, 0, 2)),
            Ipv4Addr::new(10, 0, 0, 2),
        ),
    ] {
        tx.send(registering_peer_up(PeerId::from_addr(peer), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: PeerId::from_addr(peer),
            announced: vec![make_route(prefix, nh)],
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

    // max_paths=1 ⇒ single best next-hop only (today's behavior).
    let cands = query_fib_install_candidates(&tx, 1).await;
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].next_hops.len(), 1);
    assert_eq!(cands[0].next_hops[0].next_hop, cands[0].best.next_hop);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_dedupes_same_next_hop_before_cap() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let shared_nh = Ipv4Addr::new(10, 0, 0, 9);
    // Two peers advertising the SAME next-hop ⇒ collapses to one ECMP member.
    let peer1 = peer_v4(Ipv4Addr::new(1, 0, 0, 1));
    tx.send(registering_peer_up(peer1, 0)).await.unwrap();
    let peer2 = peer_v4(Ipv4Addr::new(1, 0, 0, 2));
    tx.send(registering_peer_up(peer2, 0)).await.unwrap();
    let mut r1 = make_route(prefix, shared_nh);
    set_peer(&mut r1, peer1);
    let mut r2 = make_route(prefix, shared_nh);
    set_peer(&mut r2, peer2);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer1,
        announced: vec![r1],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer2,
        announced: vec![r2],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let cands = query_fib_install_candidates(&tx, 2).await;
    assert_eq!(cands.len(), 1);
    assert_eq!(
        cands[0].next_hops.len(),
        1,
        "same next-hop deduped before cap"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fib_install_candidates_excludes_non_equal_cost() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    // peer2 has higher LOCAL_PREF ⇒ it is the sole best; peer1 is not equal-cost.

    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(1, 0, 0, 1)), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(1, 0, 0, 1)),
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 1), 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(1, 0, 0, 2)), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(1, 0, 0, 2)),
        announced: vec![make_route_with_lp(prefix, Ipv4Addr::new(1, 0, 0, 2), 200)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let cands = query_fib_install_candidates(&tx, 4).await;
    assert_eq!(cands.len(), 1);
    assert_eq!(
        cands[0].next_hops.len(),
        1,
        "lower-LP path is not co-installed"
    );
    assert_eq!(cands[0].best.peer, peer_v4(Ipv4Addr::new(1, 0, 0, 2)));

    drop(tx);
    handle.await.unwrap();
}

struct ReproCommunityCeiling(usize);

impl crate::update::ExactExportSnapshot for ReproCommunityCeiling {
    fn owner_id(&self) -> u64 {
        77
    }

    fn generation(&self) -> u64 {
        0
    }

    fn probe_announcement(
        &self,
        candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        let crate::update::ExactExportCandidate::Unicast { route, .. } = candidate else {
            unreachable!("unicast only")
        };
        if route.communities().len() > self.0 {
            return Err(crate::update::ExactExportError::new(
                crate::update::ExactExportErrorCode::MessageTooLong,
                "over the community ceiling",
            ));
        }
        Ok(crate::update::ExactExportResult {
            encoded_len: 64,
            max_len: 4_096,
            generation: 0,
        })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl crate::update::ExactExportEncoder for ReproCommunityCeiling {
    fn owner_id(&self) -> u64 {
        77
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(Self(self.0))
    }
}

fn setup_repro_manager(
    target: PeerId,
    sources: &[PeerId],
    encoder: Option<Arc<dyn crate::update::ExactExportEncoder>>,
) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    for &src in sources {
        manager.handle_update(registering_peer_up(src, 0));
    }
    let (out_tx, mut out_rx) = mpsc::channel(32);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::new(10, 0, 1, 3),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits(ipv4_sendable(), 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    if let Some(enc) = encoder {
        manager.peer_export_encoders.insert(target, enc);
    }
    while out_rx.try_recv().is_ok() {}
    (manager, out_rx)
}

fn make_key_stability_path(
    prefix: Ipv4Prefix,
    src_ip: Ipv4Addr,
    path_id: u32,
    nh_last: u8,
    lp: u32,
    comms: &[u32],
) -> Route {
    let mut r = make_multipath_route(prefix, src_ip, vec![65_001], lp);
    r.path_id = path_id;
    r.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, nh_last));
    if !comms.is_empty() {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(comms.to_vec()));
        });
    }
    r
}

#[test]
fn same_peer_add_path_survivors_keep_keys_across_withdrawal_and_rank_swap() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let source_ip = Ipv4Addr::new(10, 0, 1, 1);
    let source = peer_v4(source_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    // (a) One path leaves: survivor keeps key 2 (withdraw 1 only), even when
    // the survivor's attributes change in the same update.
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[source], None);
        let p7 = make_key_stability_path(prefix, source_ip, 7, 7, 200, &[]);
        let p9 = make_key_stability_path(prefix, source_ip, 9, 9, 100, &[]);
        manager.handle_update(test_routes_received(source, vec![p7, p9.clone()]));
        drain_route_chunks(&mut manager);
        let init = out_rx.try_recv().unwrap();
        assert_eq!(init.announce.len(), 2);
        assert_eq!(
            init.announce
                .iter()
                .find(|r| r.next_hop == p9.next_hop)
                .unwrap()
                .path_id,
            2
        );
        let p9_changed = make_key_stability_path(prefix, source_ip, 9, 9, 150, &[65_001]);
        let mut wd = test_routes_received(source, vec![p9_changed]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut wd {
            withdrawn.push((Prefix::V4(prefix), 7));
        }
        manager.handle_update(wd);
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert_eq!(
            upd.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(prefix), 1)]
        );
        assert_eq!(upd.announce.len(), 1);
        assert_eq!(upd.announce[0].path_id, 2);
        assert_eq!(upd.announce[0].next_hop, p9.next_hop);
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 2),
            9
        );

        // Slot 1 is free, but replacing the survivor in one pass reuses
        // slot 2 rather than withdrawing it and announcing on slot 1.
        let next = make_key_stability_path(prefix, source_ip, 11, 11, 100, &[]);
        let next_hop = next.next_hop;
        let mut replace = test_routes_received(source, vec![next]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut replace {
            withdrawn.push((Prefix::V4(prefix), 9));
        }
        manager.handle_update(replace);
        drain_route_chunks(&mut manager);
        let update = out_rx.try_recv().unwrap();
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert_eq!(update.announce[0].next_hop, next_hop);
        assert_eq!(update.announce[0].path_id, 2);
    }

    // (b) Two paths swap rank: both keep their keys (only changed path announces).
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[source], None);
        let p7 = make_key_stability_path(prefix, source_ip, 7, 7, 200, &[]);
        let p9 = make_key_stability_path(prefix, source_ip, 9, 9, 100, &[]);
        manager.handle_update(test_routes_received(source, vec![p7, p9]));
        drain_route_chunks(&mut manager);
        let _ = out_rx.try_recv().unwrap();
        let p9_higher = make_key_stability_path(prefix, source_ip, 9, 9, 300, &[]);
        manager.handle_update(test_routes_received(source, vec![p9_higher.clone()]));
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert_eq!(upd.unicast_withdrawals().count(), 0);
        assert_eq!(upd.announce.len(), 1, "only the changed path announces");
        assert_eq!(upd.announce[0].path_id, 2);
        assert_eq!(upd.announce[0].next_hop, p9_higher.next_hop);
    }
}

#[test]
fn same_peer_add_path_rejected_rank_one_stays_silent_on_later_passes() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let source_ip = Ipv4Addr::new(10, 0, 1, 1);
    let other_ip = Ipv4Addr::new(10, 0, 1, 2);
    let source = peer_v4(source_ip);
    let other = peer_v4(other_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    // (c) Exact-export probe rejects rank-1 path: after pass 1 admits sendable
    // sibling O at key 2, later passes over the prefix send nothing at all.
    let (mut manager, mut out_rx) = setup_repro_manager(
        target,
        &[source, other],
        Some(Arc::new(ReproCommunityCeiling(2))),
    );
    let rejected = make_key_stability_path(prefix, source_ip, 7, 7, 200, &[1, 2, 3]);
    let sendable = make_key_stability_path(prefix, source_ip, 9, 9, 100, &[]);
    manager.handle_update(test_routes_received(
        source,
        vec![rejected, sendable.clone()],
    ));
    drain_route_chunks(&mut manager);
    let init = out_rx.try_recv().unwrap();
    assert_eq!(init.unicast_withdrawals().count(), 0);
    assert_eq!(init.announce.len(), 1);
    assert_eq!(init.announce[0].path_id, 2);
    assert_eq!(init.announce[0].next_hop, sendable.next_hop);

    let unrelated = make_key_stability_path(prefix, other_ip, 1, 50, 50, &[]);
    manager.handle_update(test_routes_received(other, vec![unrelated]));
    drain_route_chunks(&mut manager);
    while let Ok(upd) = out_rx.try_recv() {
        assert!(
            upd.announce.is_empty() && upd.unicast_withdrawals().next().is_none(),
            "pass 2 over the prefix must send no announcements or withdrawals"
        );
    }

    let mut wd_other = test_routes_received(other, vec![]);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut wd_other {
        withdrawn.push((Prefix::V4(prefix), 1));
    }
    manager.handle_update(wd_other);
    drain_route_chunks(&mut manager);
    while let Ok(upd) = out_rx.try_recv() {
        assert!(
            upd.announce.is_empty() && upd.unicast_withdrawals().next().is_none(),
            "pass 3 over the prefix must send no announcements or withdrawals"
        );
    }
}

#[test]
fn same_peer_add_path_identical_content_replacement_one_pass_and_two_passes() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let source_ip = Ipv4Addr::new(10, 0, 1, 1);
    let source = peer_v4(source_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let make_same = |path_id: u32| {
        let mut r = make_multipath_route(prefix, source_ip, vec![65_001], 200);
        r.path_id = path_id;
        r.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        r
    };

    // (a) Source replaces path ID 7 by 9 with identical content in ONE pass:
    // reuses outbound key 1, at most one repeated announcement, no withdrawal.
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[source], None);
        manager.handle_update(test_routes_received(source, vec![make_same(7)]));
        drain_route_chunks(&mut manager);
        let init = out_rx.try_recv().unwrap();
        assert_eq!(init.announce.len(), 1);
        assert_eq!(init.announce[0].path_id, 1);
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
            7
        );

        let mut replace = test_routes_received(source, vec![make_same(9)]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut replace {
            withdrawn.push((Prefix::V4(prefix), 7));
        }
        manager.handle_update(replace);
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert_eq!(upd.unicast_withdrawals().count(), 0);
        assert!(upd.announce.len() <= 1);
        assert_eq!(upd.announce[0].path_id, 1);
        assert!(matches!(
            out_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
            9
        );
    }

    // (b) Two passes, new path first: 9 takes key 2, then withdrawing 7 keeps
    // 9 at key 2 and withdraws only key 1.
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[source], None);
        manager.handle_update(test_routes_received(source, vec![make_same(7)]));
        drain_route_chunks(&mut manager);
        let _ = out_rx.try_recv().unwrap();

        manager.handle_update(test_routes_received(source, vec![make_same(9)]));
        drain_route_chunks(&mut manager);
        let add_9 = out_rx.try_recv().unwrap();
        assert_eq!(add_9.unicast_withdrawals().count(), 0);
        assert_eq!(add_9.announce.len(), 1);
        assert_eq!(add_9.announce[0].path_id, 2);

        let mut wd_7 = test_routes_received(source, vec![]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut wd_7 {
            withdrawn.push((Prefix::V4(prefix), 7));
        }
        manager.handle_update(wd_7);
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert!(upd.announce.is_empty());
        assert_eq!(
            upd.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(prefix), 1)]
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 2),
            9
        );
    }
}

fn explain_received_source(
    manager: &mut RibManager,
    target: PeerId,
    prefix: Ipv4Prefix,
    source: PeerId,
    path_id: u32,
) -> crate::update::ExplainAdvertisedRoute {
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
        peer: target,
        prefix: Prefix::V4(prefix),
        rd: None,
        labeled: false,
        source: Some(crate::update::RouteSourceIdentity {
            peer: source,
            path_id,
        }),
        reply,
    });
    rx.try_recv().unwrap().expect("ExplainAdvertisedRoute")
}

#[test]
fn received_add_path_source_id_commits_only_on_writer_success() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let source_ip = Ipv4Addr::new(10, 0, 1, 1);
    let source = peer_v4(source_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.handle_update(registering_peer_up(source, 0));
    let (out_tx, mut out_rx) = mpsc::channel(1);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::new(10, 0, 1, 3),
        outbound_tx: out_tx.clone(),
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_limits(ipv4_sendable(), 2),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while out_rx.try_recv().is_ok() {}

    let make = |path_id: u32| make_key_stability_path(prefix, source_ip, path_id, 7, 200, &[]);
    manager.handle_update(test_routes_received(source, vec![make(7)]));
    drain_route_chunks(&mut manager);
    let _ = out_rx.try_recv().unwrap();
    assert_eq!(
        manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
        7
    );

    // Fill the writer channel so the commit of path_id 7 -> 9 is refused.
    let permit = out_tx.clone().try_reserve_owned().unwrap();
    let mut replace = test_routes_received(source, vec![make(9)]);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut replace {
        withdrawn.push((Prefix::V4(prefix), 7));
    }
    manager.handle_update(replace);
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
        7,
        "refused writer must leave recorded source path ID unchanged"
    );
    let before = explain_received_source(&mut manager, target, prefix, source, 9);
    assert_eq!(before.path_id, 1);
    assert!(
        !before.already_advertised,
        "explain must not report already_advertised while key 1 still belongs to source 7"
    );
    assert_eq!(
        before
            .gates
            .iter()
            .find(|g| g.gate == "adj_rib_out")
            .map(|g| g.code),
        Some("staged_announce")
    );

    // Free writer and retry dirty peer: commit succeeds and records 9.
    drop(permit);
    manager.resync_dirty_peers_bounded();
    let upd = out_rx.try_recv().unwrap();
    assert_eq!(upd.announce.len(), 1);
    assert_eq!(upd.announce[0].path_id, 1);
    assert_eq!(
        manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
        9
    );
    let after = explain_received_source(&mut manager, target, prefix, source, 9);
    assert_eq!(after.path_id, 1);
    assert!(
        after.already_advertised,
        "explain must report already_advertised once retry commits source 9"
    );
    assert_eq!(
        after
            .gates
            .iter()
            .find(|g| g.gate == "adj_rib_out")
            .map(|g| g.code),
        Some("already_advertised")
    );
}

#[test]
fn received_add_path_equal_ids_reuse_and_zero_toggle() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let first_ip = Ipv4Addr::new(10, 0, 1, 1);
    let second_ip = Ipv4Addr::new(10, 0, 1, 2);
    let first = peer_v4(first_ip);
    let second = peer_v4(second_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let make = |ip, id, nh, lp| make_key_stability_path(prefix, ip, id, nh, lp, &[]);

    // 1. Two source peers with equal path IDs (7) stay independent.
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[first, second], None);
        manager.handle_update(test_routes_received(first, vec![make(first_ip, 7, 1, 200)]));
        drain_route_chunks(&mut manager);
        let _ = out_rx.try_recv().unwrap();
        manager.handle_update(test_routes_received(
            second,
            vec![make(second_ip, 7, 2, 100)],
        ));
        drain_route_chunks(&mut manager);
        assert_eq!(out_rx.try_recv().unwrap().announce[0].path_id, 2);
        let mut wd = test_routes_received(first, vec![]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut wd {
            withdrawn.push((Prefix::V4(prefix), 7));
        }
        manager.handle_update(wd);
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert!(upd.announce.is_empty());
        assert_eq!(
            upd.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(prefix), 1)]
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 2),
            7
        );
    }

    // 2. Path ID reused for a different route updates key 1 in place; sibling stays at key 2.
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[first], None);
        manager.handle_update(test_routes_received(
            first,
            vec![make(first_ip, 7, 1, 200), make(first_ip, 9, 2, 150)],
        ));
        drain_route_chunks(&mut manager);
        let _ = out_rx.try_recv().unwrap();
        manager.handle_update(test_routes_received(first, vec![make(first_ip, 7, 77, 50)]));
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert_eq!(upd.unicast_withdrawals().count(), 0);
        assert_eq!(upd.announce.len(), 1);
        assert_eq!(upd.announce[0].path_id, 1);
        assert_eq!(
            upd.announce[0].next_hop,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))
        );
    }

    // 3. Source peer starts and stops sending Add-Path (ID 0 <-> non-zero).
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[first], None);
        manager.handle_update(test_routes_received(first, vec![make(first_ip, 0, 1, 200)]));
        drain_route_chunks(&mut manager);
        assert_eq!(out_rx.try_recv().unwrap().announce[0].path_id, 1);
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
            0
        );
        let mut to_add_path = test_routes_received(
            first,
            vec![make(first_ip, 7, 1, 200), make(first_ip, 9, 2, 100)],
        );
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut to_add_path {
            withdrawn.push((Prefix::V4(prefix), 0));
        }
        manager.handle_update(to_add_path);
        drain_route_chunks(&mut manager);
        assert_eq!(out_rx.try_recv().unwrap().unicast_withdrawals().count(), 0);
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
            7
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 2),
            9
        );
        let mut to_single = test_routes_received(first, vec![make(first_ip, 0, 1, 200)]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut to_single {
            withdrawn.push((Prefix::V4(prefix), 7));
            withdrawn.push((Prefix::V4(prefix), 9));
        }
        manager.handle_update(to_single);
        drain_route_chunks(&mut manager);
        let back = out_rx.try_recv().unwrap();
        assert_eq!(
            back.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(prefix), 2)]
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
            0
        );
    }
}

#[test]
fn received_add_path_source_flap_and_gr_stale() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let source_ip = Ipv4Addr::new(10, 0, 1, 1);
    let source = peer_v4(source_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let make = |id, nh, lp| make_key_stability_path(prefix, source_ip, id, nh, lp, &[]);

    let (mut manager, mut out_rx) = setup_repro_manager(target, &[source], None);
    manager.handle_update(test_routes_received(
        source,
        vec![make(7, 1, 200), make(9, 2, 100)],
    ));
    drain_route_chunks(&mut manager);
    let _ = out_rx.try_recv().unwrap();

    // GR restart keeps stale routes; source returns and refreshes only path 9,
    // then End-of-RIB sweeps stale path 7 -> survivor 9 keeps key 2.
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: source,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 120,
        gr_families: ipv4_sendable(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    manager.handle_update(registering_peer_up(source, 1));
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 1,
        announced: vec![make(9, 2, 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    while let Ok(upd) = out_rx.try_recv() {
        assert_eq!(upd.unicast_withdrawals().count(), 0);
        for r in upd.announce.iter() {
            if r.next_hop == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)) {
                assert_eq!(r.path_id, 2);
            }
        }
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    drain_route_chunks(&mut manager);
    let sweep = out_rx.try_recv().unwrap();
    assert!(sweep.announce.is_empty());
    assert_eq!(
        sweep.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 1)]
    );
    assert_eq!(
        manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 2),
        9
    );

    // Full source flap (PeerDown -> PeerUp -> returns with same path IDs 7 and 9).
    manager.handle_update(RibUpdate::PeerDown {
        peer: source,
        session_id: 1,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(
        out_rx
            .try_recv()
            .unwrap()
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 2)]
    );
    manager.handle_update(registering_peer_up(source, 2));
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 2,
        announced: vec![make(7, 1, 200), make(9, 2, 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    assert_eq!(out_rx.try_recv().unwrap().announce.len(), 2);
    assert_eq!(
        manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 1),
        7
    );
    assert_eq!(
        manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(prefix), 2),
        9
    );
}

#[test]
fn received_add_path_filters_drop_matching_source_ids_for_exact_export_and_prefix_limit() {
    use crate::manager::tests::lifecycle::test_routes_received;

    let source_ip = Ipv4Addr::new(10, 0, 1, 1);
    let source = peer_v4(source_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let p1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let p2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24);
    let p3 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 102, 0), 24);
    let make = |pfx: Ipv4Prefix, path_id: u32, comms: &[u32]| {
        let mut r = make_multipath_route(pfx, source_ip, vec![65_001], 200);
        r.path_id = path_id;
        r.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(path_id).unwrap()));
        if !comms.is_empty() {
            AttrSet::edit(&mut r.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(comms.to_vec()));
            });
        }
        r
    };

    // 1. Exact-export filter drops middle row P2 (source ID 22): P1 keeps 11 and P3 keeps 33.
    {
        let (mut manager, mut out_rx) =
            setup_repro_manager(target, &[source], Some(Arc::new(ReproCommunityCeiling(2))));
        manager.handle_update(test_routes_received(
            source,
            vec![
                make(p1, 11, &[]),
                make(p2, 22, &[1, 2, 3]), // rejected by ReproCommunityCeiling(2)
                make(p3, 33, &[]),
            ],
        ));
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert_eq!(upd.announce.len(), 2);
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(p1), 1),
            11
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(p3), 1),
            33,
            "dropping middle row P2 must drop its source ID 22 so P3 commits 33"
        );
    }

    // 2. Outbound prefix limit drops middle row from a batch: surviving rows keep their own IDs.
    {
        let (mut manager, mut out_rx) = setup_repro_manager(target, &[source], None);
        // Install an outbound IPv4 prefix limit of 2 on target.
        let cfg = super::outbound_prefix_limits::limit_config(&[(target, Some(2), None)], &[]);
        super::outbound_prefix_limits::prepare(&mut manager, 1, cfg).unwrap();
        super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
        // Pre-admit p1 (id=11) and p3 (id=33) so the limit of 2 is full, then send
        // one batch updating [p1 (id=41), p2 (id=22, blocked new prefix!), p3 (id=43)].
        manager.handle_update(test_routes_received(
            source,
            vec![make(p1, 11, &[]), make(p3, 33, &[])],
        ));
        drain_route_chunks(&mut manager);
        let _ = out_rx.try_recv().unwrap();
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(p1), 1),
            11
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(p3), 1),
            33
        );
        // Replace p1's ID 11->41, attempt new middle prefix p2 (ID 22, blocked by limit 2),
        // and replace p3's ID 33->43 in one batch.
        let mut batch = test_routes_received(
            source,
            vec![make(p1, 41, &[]), make(p2, 22, &[]), make(p3, 43, &[])],
        );
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut batch {
            withdrawn.push((Prefix::V4(p1), 11));
            withdrawn.push((Prefix::V4(p3), 33));
        }
        manager.handle_update(batch);
        drain_route_chunks(&mut manager);
        let upd = out_rx.try_recv().unwrap();
        assert_eq!(upd.announce.len(), 2, "p2 must be blocked by limit 2");
        assert!(
            manager.adj_ribs_out[&target]
                .get(&Prefix::V4(p2), 1)
                .is_none()
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(p1), 1),
            41
        );
        assert_eq!(
            manager.adj_ribs_out[&target].received_export_source(&Prefix::V4(p3), 1),
            43,
            "blocking middle prefix p2 must drop its source ID 22 so p3 commits 43"
        );
    }
}

fn assert_add_path_mirrors_agree(
    manager: &mut RibManager,
    source: PeerId,
    target: PeerId,
    prefix: Ipv4Prefix,
    expected: &std::collections::BTreeMap<u32, u32>,
) {
    use std::collections::BTreeMap;

    let live: BTreeMap<u32, u32> = manager.adj_ribs_out[&target]
        .iter_prefix_with_received_source(&Prefix::V4(prefix))
        .map(|(r, src)| (src, r.path_id))
        .collect();
    assert_eq!(&live, expected, "live Adj-RIB-Out keys");

    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainBestPath {
        prefix: Prefix::V4(prefix),
        peer: Some(target),
        reply,
    });
    let best = rx.try_recv().unwrap().expect("ExplainBestPath");
    let best_keys: BTreeMap<u32, u32> = best
        .candidates
        .iter()
        .filter(|c| c.advertised_path_id != 0)
        .map(|c| (c.route.path_id, c.advertised_path_id))
        .collect();
    let mut expected_candidates = expected.clone();
    if let Some(winner) = best.best.as_ref() {
        expected_candidates.remove(&winner.path_id);
    }
    assert_eq!(
        best_keys, expected_candidates,
        "ExplainBestPath mirror disagrees"
    );

    for (&src_id, &out_key) in expected {
        let (reply, mut rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer: target,
            prefix: Prefix::V4(prefix),
            rd: None,
            labeled: false,
            source: Some(crate::update::RouteSourceIdentity {
                peer: source,
                path_id: src_id,
            }),
            reply,
        });
        let adv = rx.try_recv().unwrap().expect("ExplainAdvertisedRoute");
        assert_eq!(
            adv.path_id, out_key,
            "ExplainAdvertisedRoute mirror disagrees for source path_id {src_id}"
        );
    }
}

#[test]
fn received_multipath_blackhole_stays_blackholed_and_agrees_with_both_explain_mirrors() {
    use crate::manager::tests::lifecycle::test_routes_received;
    use std::collections::BTreeMap;

    let source_ip = Ipv4Addr::new(10, 0, 1, 1);
    let source = peer_v4(source_ip);
    let target = peer_v4(Ipv4Addr::new(10, 0, 1, 3));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let blackhole = rustbgpd_wire::COMMUNITY_BLACKHOLE;
    let make =
        |id, nh, lp, comms: &[u32]| make_key_stability_path(prefix, source_ip, id, nh, lp, comms);

    let (mut manager, mut out_rx) =
        setup_repro_manager(target, &[source], Some(Arc::new(ReproCommunityCeiling(2))));
    // Initial: AddPathKeys plans blackholing rows first, so BLACKHOLE p9 gets
    // key 1 and ordinary p7 gets key 2.
    manager.handle_update(test_routes_received(
        source,
        vec![make(7, 7, 200, &[]), make(9, 9, 100, &[blackhole])],
    ));
    drain_route_chunks(&mut manager);
    let _ = out_rx.try_recv().unwrap();
    let both = BTreeMap::from([(9, 1), (7, 2)]);
    assert_add_path_mirrors_agree(&mut manager, source, target, prefix, &both);

    // Raise p9 above p7: BLACKHOLE p9 keeps key 1, never withdrawn.
    manager.handle_update(test_routes_received(
        source,
        vec![make(9, 9, 300, &[blackhole])],
    ));
    drain_route_chunks(&mut manager);
    let swap = out_rx.try_recv().unwrap();
    assert_eq!(swap.unicast_withdrawals().count(), 0);
    assert_eq!(swap.announce.len(), 1);
    assert_eq!(swap.announce[0].path_id, 1);
    assert_add_path_mirrors_agree(&mut manager, source, target, prefix, &both);

    // Make p7 exact-export rejected: key 2 is withdrawn, BLACKHOLE p9 stays at key 1.
    manager.handle_update(test_routes_received(
        source,
        vec![make(7, 7, 400, &[blackhole, 1, 2])],
    ));
    drain_route_chunks(&mut manager);
    let rej = out_rx.try_recv().unwrap();
    assert_eq!(
        rej.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(Prefix::V4(prefix), 2)]
    );
    assert!(rej.announce.is_empty());
    let only_nine = BTreeMap::from([(9, 1)]);
    assert_add_path_mirrors_agree(&mut manager, source, target, prefix, &only_nine);

    // Withdraw rejected p7: BLACKHOLE p9 still stays at key 1 without withdrawal.
    let mut wd = test_routes_received(source, vec![]);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut wd {
        withdrawn.push((Prefix::V4(prefix), 7));
    }
    manager.handle_update(wd);
    drain_route_chunks(&mut manager);
    assert!(matches!(
        out_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_add_path_mirrors_agree(&mut manager, source, target, prefix, &only_nine);
}

/// `ExplainBestPath` reports the multipath cut under the ranking setting:
/// without ranking the two paths group on `AS_PATH` length, with ranking
/// their validation states part the group before the cut.
#[test]
fn explain_best_path_multipath_eligibility_follows_validation_ranking() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 24);
    let source_a = Ipv4Addr::new(192, 0, 2, 11);
    let source_b = Ipv4Addr::new(192, 0, 2, 12);
    for (ranking, best, multipath, reason) in [
        (
            ValidationRanking::Off,
            source_a,
            MultipathEligibility::RelaxOnly,
            BestPathReason::LowerBgpIdentifier,
        ),
        (
            ValidationRanking::On,
            source_b,
            MultipathEligibility::None,
            BestPathReason::RpkiPreference,
        ),
    ] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_validation_ranking(ranking);
        for source in [source_a, source_b] {
            register_test_peer(&mut manager, peer_v4(source), 0);
        }
        manager.handle_rpki_cache_update(
            std::sync::Arc::new(VrpTable::new(vec![VrpEntry {
                prefix: prefix.addr.into(),
                prefix_len: prefix.len,
                max_len: prefix.len,
                origin_asn: 65005,
            }])),
            None,
        );
        let a = make_multipath_route(prefix, source_a, vec![65001, 65003], 200);
        let b = make_multipath_route(prefix, source_b, vec![65001, 65005], 200);
        for (source, route) in [(source_a, a), (source_b, b)] {
            manager.handle_update(super::lifecycle::test_routes_received(
                peer_v4(source),
                vec![route],
            ));
        }
        drain_route_chunks(&mut manager);
        let (reply, mut explained) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainBestPath {
            prefix: Prefix::V4(prefix),
            peer: None,
            reply,
        });
        let explain = explained.try_recv().unwrap().unwrap();
        assert_eq!(
            explain.best.as_ref().map(|route| route.peer),
            Some(peer_v4(best)),
            "{ranking:?}"
        );
        let other = if best == source_a { source_b } else { source_a };
        let candidate = explain
            .candidates
            .iter()
            .find(|candidate| candidate.route.peer == peer_v4(other))
            .expect("the other path is a candidate");
        assert_eq!(candidate.multipath, multipath, "{ranking:?}");
        assert_eq!(candidate.vs_best_reason, reason, "{ranking:?}");
    }
}

// ── Outbound Route Filtering (ORF) — RFC 5291/5292 ──────────────────────
