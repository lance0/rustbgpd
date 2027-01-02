use super::*;
use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::test_support::peer_v4;

fn with_rtc_no_advertise(mut route: crate::route::RtcRibRoute) -> crate::route::RtcRibRoute {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
        ]));
    });
    route
}

fn with_rtc_no_export(mut route: crate::route::RtcRibRoute) -> crate::route::RtcRibRoute {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_EXPORT,
        ]));
    });
    route
}

fn rtc_no_advertise_policy(next_hop: IpAddr, add: bool) -> rustbgpd_policy::PolicyChain {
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
            match_next_hop: Some(next_hop),
            modifications: rustbgpd_policy::RouteModifications {
                communities_add: add
                    .then_some(rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
                    .into_iter()
                    .collect(),
                communities_remove: (!add)
                    .then_some(rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
                    .into_iter()
                    .collect(),
                ..rustbgpd_policy::RouteModifications::default()
            },
        }],
        // The locally originated default RTC NLRI has an unspecified next
        // hop, so this narrow fixture never changes or suppresses it.
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }])
}

/// Received RTC routes land in the typed Adj-RIB-In / Loc-RIB and are
/// queryable through `QueryRtcRoutesPage`.
#[tokio::test]
async fn rtc_routes_received_stored_and_queryable() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let stored = query_rtc_routes(&tx).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].nlri, route.nlri);
    assert_eq!(stored[0].peer, source);
    assert_eq!(stored[0].nlri.prefix_len, 96);

    drop(tx);
    handle.await.unwrap();
}

/// A withdraw for a stored RTC key removes it from the Loc-RIB.
#[tokio::test]
async fn rtc_withdraw_removes_route() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    assert_eq!(query_rtc_routes(&tx).await.len(), 1);

    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![key],
    })
    .await
    .unwrap();
    assert!(query_rtc_routes(&tx).await.is_empty());

    drop(tx);
    handle.await.unwrap();
}

/// A peer-advertised default (zero-length) RTC NLRI is a valid route
/// identity of its own.
#[tokio::test]
async fn rtc_default_nlri_stored() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let mut route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 0, 100);
    route.nlri = rustbgpd_wire::RtcNlri::DEFAULT;
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let stored = query_rtc_routes(&tx).await;
    assert_eq!(stored.len(), 1);
    assert!(stored[0].nlri.is_default());
    assert_eq!(stored[0].peer, source);

    drop(tx);
    handle.await.unwrap();
}

async fn announce_preferred_default(tx: &mpsc::Sender<RibUpdate>, addr: Ipv4Addr) {
    let mut route = make_rtc_rib_route(addr, 0, 200);
    route.nlri = rustbgpd_wire::RtcNlri::DEFAULT;
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(addr),
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
}

fn assert_local_default(update: &OutboundRouteUpdate) {
    assert_eq!(update.rtc_withdraw, []);
    assert_eq!(update.rtc_announce.len(), 1);
    let route = &update.rtc_announce[0];
    assert!(route.nlri.is_default());
    assert_eq!(route.origin_type, crate::route::RouteOrigin::Local);
}

#[tokio::test]
async fn preferred_default_does_not_withdraw_our_interest_or_share_the_peers_filter() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = Ipv4Addr::new(10, 0, 0, 1);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    let vpn = make_vpn_rib_route_with_rts(source, 60, vec![rt(100)]);
    let key = vpn.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![vpn],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let a = Ipv4Addr::new(10, 0, 0, 2);
    let b = Ipv4Addr::new(10, 0, 0, 3);
    let mut first = vpn_rtc_peer_up(&tx, peer_v4(a)).await;
    let mut second = vpn_rtc_peer_up(&tx, peer_v4(b)).await;
    drain_strict_vpn_rtc_initial_dump(&mut first).await;
    drain_strict_vpn_rtc_initial_dump(&mut second).await;

    for (addr, out) in [(a, &mut first), (b, &mut second)] {
        announce_preferred_default(&tx, addr).await;
        let update = next_update(out).await;
        assert!(update.rtc_withdraw.is_empty(), "lost our default to {addr}");
        assert!(update.rtc_announce.is_empty());
        assert_eq!(update.vpn_announce.len(), 1);
        assert_eq!(update.vpn_announce[0].key(), key);
    }

    // Only A stops receiving the VPN route. Both still have our wildcard.
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(a),
        announced: vec![],
        withdrawn: vec![crate::route::RtcRibRouteKey {
            nlri: rustbgpd_wire::RtcNlri::DEFAULT,
            path_id: 0,
        }],
    })
    .await
    .unwrap();
    let update = next_update(&mut first).await;
    assert_eq!(update.vpn_withdraw, vec![key]);
    assert_eq!(update.rtc_withdraw, []);
    assert!(update.rtc_announce.is_empty());
    let best = query_rtc_routes(&tx).await;
    assert_eq!(best[0].origin_type, crate::route::RouteOrigin::Local);
    assert!(first.try_recv().is_err());
    assert!(second.try_recv().is_err());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn preferred_default_already_present_when_local_default_originates() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // Register a receive-only source to exercise the reverse insertion order.
    let source = Ipv4Addr::new(10, 0, 0, 1);
    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    announce_preferred_default(&tx, source).await;
    assert_eq!(query_rtc_routes(&tx).await[0].peer, peer_v4(source));

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out = rtc_peer_up(&tx, target, true, false).await;
    assert_local_default(&next_update(&mut out).await);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn preferred_default_does_not_replace_local_default_on_refresh() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(addr);
    let mut out = rtc_peer_up(&tx, peer, false, false).await;
    drain_rtc_initial_dump(&mut out).await;
    announce_preferred_default(&tx, addr).await;
    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();
    let replay = next_update(&mut out).await;
    assert_local_default(&replay);
    assert_eq!(replay.end_of_rib, rtc_sendable());

    drop(tx);
    handle.await.unwrap();
}

/// RFC 4684 §3.2: RTC routes reflect between iBGP RR clients through the
/// shared reflection machinery (`ORIGINATOR_ID` / `CLUSTER_LIST` are
/// attached by transport's `prepare_outbound_attributes_rtc`, pinned in
/// the transport tests).
#[tokio::test]
async fn rtc_route_reflects_between_ibgp_clients_with_originator_and_cluster_list() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let client_a = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let client_b = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut a_rx = rtc_peer_up(&tx, client_a, false, true).await;
    drain_rtc_initial_dump(&mut a_rx).await;
    let mut b_rx = rtc_peer_up(&tx, client_b, false, true).await;
    drain_rtc_initial_dump(&mut b_rx).await;

    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: client_a,
        announced: vec![route.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let reflected = b_rx.recv().await.map(delivered).unwrap();
    assert_eq!(reflected.rtc_announce.len(), 1);
    assert_eq!(reflected.rtc_announce[0].key(), key);
    assert_eq!(
        reflected.rtc_announce[0].nlri, route.nlri,
        "membership NLRI must pass through reflection verbatim"
    );
    assert_eq!(
        reflected.rtc_announce[0].peer_router_id,
        route.peer_router_id
    );
    assert_eq!(
        reflected.rtc_announce[0].origin_type,
        crate::route::RouteOrigin::Ibgp,
        "reflected route keeps iBGP origin so transport attaches ORIGINATOR_ID/CLUSTER_LIST"
    );

    drop(tx);
    handle.await.unwrap();
}

/// RT-Constrain enforces RFC 1997 before and after export policy, withdraws
/// the exact prior Adj-RIB-Out identity, and re-announces after either scope is
/// removed without disturbing the locally originated default RTC NLRI.
///
/// Break-to-red: deleting the pre-policy guard lets the removal policy export
/// the source-scoped route; deleting the post-policy guard retains the route
/// when policy adds `NO_ADVERTISE`; deleting either existing-state withdrawal
/// leaves the exact key advertised; making suppression sticky prevents the two
/// recovery announcements.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered state-machine regression proves suppression, withdrawal, and recovery"
)]
async fn rtc_no_advertise_withdraws_exact_prior_and_recovers() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let source = Ipv4Addr::new(198, 51, 100, 10);
    let source_ip = peer_v4(source);
    tx.send(registering_peer_up(source_ip, 0)).await.unwrap();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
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
        export_policy: Some(rtc_no_advertise_policy(source_ip.addr(), false)),
        sendable_families: rtc_sendable(),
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
    drain_rtc_initial_dump(&mut out_rx).await;

    let route = make_rtc_rib_route(source, 442, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source_ip,
        announced: vec![route.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_rtc_routes(&tx).await;
    let initial = out_rx
        .try_recv()
        .map(delivered)
        .expect("plain RTC route must be announced");
    assert_eq!(initial.rtc_announce.len(), 1);
    assert_eq!(initial.rtc_announce[0].key(), key);

    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source_ip,
        announced: vec![with_rtc_no_advertise(route.clone())],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_rtc_routes(&tx).await;
    let source_scoped = out_rx
        .try_recv()
        .map(delivered)
        .expect("source NO_ADVERTISE must withdraw the prior RTC route");
    assert!(source_scoped.rtc_announce.is_empty());
    assert_eq!(source_scoped.rtc_withdraw, vec![key.clone()]);

    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source_ip,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_rtc_routes(&tx).await;
    let source_recovered = out_rx
        .try_recv()
        .map(delivered)
        .expect("plain RTC route must recover");
    assert_eq!(source_recovered.rtc_announce.len(), 1);
    assert_eq!(source_recovered.rtc_withdraw.len(), 0);

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: Some(rtc_no_advertise_policy(source_ip.addr(), true)),
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    let _ = query_rtc_routes(&tx).await;
    let policy_scoped = out_rx
        .try_recv()
        .map(delivered)
        .expect("policy-added NO_ADVERTISE must withdraw the RTC route");
    assert!(policy_scoped.rtc_announce.is_empty());
    assert_eq!(policy_scoped.rtc_withdraw, vec![key]);

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: Some(rtc_no_advertise_policy(source_ip.addr(), false)),
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    let _ = query_rtc_routes(&tx).await;
    let policy_recovered = out_rx
        .try_recv()
        .map(delivered)
        .expect("removing policy-added NO_ADVERTISE must re-announce RTC");
    assert_eq!(policy_recovered.rtc_announce.len(), 1);
    assert_eq!(policy_recovered.rtc_withdraw.len(), 0);
    assert!(
        out_rx.try_recv().map(delivered).is_err(),
        "default RTC must not churn"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Source-route RFC 1997 `NO_EXPORT` is suppressed toward an eBGP RTC peer
/// that honors RFC 1997 and delivered to one that leaves it transparent.
#[tokio::test]
async fn rtc_source_no_export_respects_interpret_rfc1997_toward_ebgp() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source_ip = Ipv4Addr::new(198, 51, 100, 10);
    let source = peer_v4(source_ip);
    tx.send(registering_peer_up(source, 0)).await.unwrap();

    let honor = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let mut honor_rx = rtc_peer_up(&tx, honor, true, false).await;
    drain_rtc_initial_dump(&mut honor_rx).await;

    let transparent = peer_v4(Ipv4Addr::new(192, 0, 2, 31));
    let (out_tx, mut transparent_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: false,
        session_id: 0,
        peer: transparent,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: rtc_sendable(),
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
    drain_rtc_initial_dump(&mut transparent_rx).await;

    let route = with_rtc_no_export(make_rtc_rib_route(source_ip, 442, 100));
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_rtc_routes(&tx).await;

    let update = transparent_rx
        .try_recv()
        .map(delivered)
        .expect("transparent eBGP RTC peer must receive the NO_EXPORT route");
    assert_eq!(update.rtc_announce.len(), 1);
    assert_eq!(update.rtc_announce[0].key(), key);
    assert_eq!(update.rtc_withdraw, []);
    assert!(
        honor_rx.try_recv().is_err(),
        "RFC 1997-honoring eBGP RTC peer must not receive the NO_EXPORT route"
    );

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9494 §4.3: an LLGR-stale RTC route is withdrawn from a non-LLGR
/// eBGP peer that had it, and never withdrawn from one that never did.
#[tokio::test]
async fn rtc_llgr_stale_suppressed_toward_non_llgr_ebgp_peer() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(&tx, target, rtc_sendable(), true, vec![], None).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_ip);
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(source_ip, 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let first = fixture_update(out_rx.recv()).await;
    assert_eq!(first.rtc_announce.len(), 1);
    assert_eq!(first.rtc_announce[0].key(), key);

    let family = vec![(Afi::Ipv4, Safi::RtConstrain)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    assert!(
        query_rtc_routes(&tx)
            .await
            .iter()
            .any(|r| r.key() == key && r.is_stale)
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(
        query_rtc_routes(&tx)
            .await
            .iter()
            .any(|r| r.key() == key && r.is_llgr_stale)
    );

    let withdrawn = fixture_update(out_rx.recv()).await;
    assert!(withdrawn.rtc_announce.is_empty());
    assert_eq!(
        withdrawn.rtc_withdraw,
        vec![key],
        "promotion must withdraw the previously advertised stale RTC route"
    );

    let late = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut late_rx = llgr_gate_peer_up(&tx, late, rtc_sendable(), true, vec![], None).await;
    let dump = fixture_update(late_rx.recv()).await;
    assert!(
        dump.rtc_announce
            .iter()
            .all(|route| route.nlri.is_default()),
        "a late non-LLGR eBGP peer gets only the local default"
    );
    assert!(
        dump.rtc_withdraw.is_empty(),
        "a never-advertised RTC route must not be withdrawn"
    );
    let eor = fixture_update(late_rx.recv()).await;
    assert_eq!(eor.end_of_rib, rtc_sendable());

    drop(tx);
    handle.await.unwrap();
}

/// An RTC export policy matching an AS-path regex needs the rendered path
/// string; the matching route must be denied rather than evaluated against "".
#[tokio::test]
async fn rtc_export_policy_as_path_regex_filters_by_path_string() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source_ip = Ipv4Addr::new(198, 51, 100, 10);
    let source = peer_v4(source_ip);
    tx.send(registering_peer_up(source, 0)).await.unwrap();

    let mut target_rx = rtc_rr_client_up_with_export(
        &tx,
        Ipv4Addr::new(192, 0, 2, 30),
        super::policy::deny_as_path_65200(),
    )
    .await;

    let mut route = make_rtc_rib_route(source_ip, 442, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65100, 65200])],
        }));
    });
    let allowed = make_rtc_rib_route(source_ip, 443, 100);
    let key = allowed.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route, allowed],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let update = fixture_update(target_rx.recv()).await;
    assert_eq!(update.rtc_announce.len(), 1);
    assert_eq!(update.rtc_announce[0].key(), key);

    drop(tx);
    handle.await.unwrap();
}

/// Split horizon: an RTC route is never echoed back to its source.
#[tokio::test]
async fn rtc_route_not_reflected_to_source_peer() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let mut source_rx = rtc_peer_up(&tx, source, false, true).await;
    drain_rtc_initial_dump(&mut source_rx).await;

    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let echo = tokio::time::timeout(Duration::from_millis(50), source_rx.recv()).await;
    assert!(
        echo.is_err(),
        "RTC routes must not be reflected back to the source peer"
    );

    drop(tx);
    handle.await.unwrap();
}

/// RFC 4456: an iBGP route learned from a non-client is reflected to
/// clients only — another non-client must not receive it.
#[tokio::test]
async fn rtc_route_suppressed_nonclient_to_nonclient() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let non_client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut source_rx = rtc_peer_up(&tx, source, false, false).await;
    drain_rtc_initial_dump(&mut source_rx).await;
    let mut non_client_rx = rtc_peer_up(&tx, non_client, false, false).await;
    drain_rtc_initial_dump(&mut non_client_rx).await;

    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let echo = tokio::time::timeout(Duration::from_millis(50), non_client_rx.recv()).await;
    assert!(
        echo.is_err(),
        "non-client iBGP RTC route must not be reflected to another non-client"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A peer that comes up after RTC state converged must receive the full
/// SAFI-132 table (peer routes + local default) in its initial dump,
/// followed by the SAFI-132 `EoR` — without any GR involvement (RFC 4684
/// §5: RTC `EoR` SHOULD be sent regardless of GR).
#[tokio::test]
async fn send_initial_table_includes_rtc_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, true, false).await;

    let update = fixture_update(out_rx.recv()).await;
    assert!(update.announce.is_empty());
    assert!(
        update.rtc_announce.iter().any(|r| r.key() == key),
        "initial dump must carry the converged RTC table"
    );
    assert!(
        update.rtc_announce.iter().any(|r| r.nlri.is_default()),
        "initial dump must carry the locally-originated default"
    );
    assert_eq!(update.rtc_withdraw.len(), 0);

    // EoR pin: emitted for (IPv4, RtConstrain) with no GR state at all.
    let eor = fixture_update(out_rx.recv()).await;
    assert_eq!(eor.end_of_rib, rtc_sendable());

    drop(tx);
    handle.await.unwrap();
}

/// The first RTC-capable peer-up lazily originates the local default NLRI
/// (wildcard RT interest) and delivers it in that peer's initial dump.
#[tokio::test]
async fn peer_up_with_rtc_family_originates_default_rtc_to_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, peer, true, false).await;

    let update = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(update.rtc_announce.len(), 1);
    let default = &update.rtc_announce[0];
    assert!(default.nlri.is_default());
    assert_eq!(default.origin_type, crate::route::RouteOrigin::Local);
    assert!(
        default.next_hop.is_unspecified(),
        "local default stores an unspecified next-hop; transport emits the session-local address"
    );
    // AS_PATH is well-known mandatory even when empty: without it, RFC 7606
    // peers treat-as-withdraw the default-RTC UPDATE and never send the RR
    // their VPN routes (M75 regression).
    assert!(
        default
            .attributes
            .iter()
            .any(|attr| matches!(attr, rustbgpd_wire::PathAttribute::AsPath(_))),
        "locally-originated default RTC NLRI must carry an (empty) AS_PATH"
    );

    let eor = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(eor.end_of_rib, rtc_sendable());

    let stored = query_rtc_routes(&tx).await;
    assert_eq!(stored.len(), 1);
    assert!(stored[0].nlri.is_default());

    drop(tx);
    handle.await.unwrap();
}

/// A peer without the RTC family must not trigger default origination.
#[tokio::test]
async fn default_rtc_not_originated_to_non_rtc_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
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

    assert!(
        query_rtc_routes(&tx).await.is_empty(),
        "default RTC origination is lazy: no RTC peer, no default"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Repeated RTC peer-ups (flap or additional peers) must not duplicate the
/// local default NLRI.
#[tokio::test]
async fn default_rtc_origination_idempotent_across_peer_ups() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, peer, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    tx.send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .await
    .unwrap();

    // Same peer returns; a second RTC peer joins too.
    let mut out_rx = rtc_peer_up(&tx, peer, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;
    let second = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut second_rx = rtc_peer_up(&tx, second, true, false).await;
    drain_rtc_initial_dump(&mut second_rx).await;

    let stored = query_rtc_routes(&tx).await;
    assert_eq!(
        stored.len(),
        1,
        "default origination must be idempotent across peer-ups"
    );
    assert!(stored[0].nlri.is_default());

    drop(tx);
    handle.await.unwrap();
}

/// LAN-190 §B: the locally-originated default RTC NLRI is intentionally
/// retained when the LAST RTC peer drops — it lives in the synthetic
/// `LOCAL_PEER` RIB, which peer teardown never touches — and is
/// re-advertised for free when an RTC peer returns. No withdraw is emitted.
#[tokio::test]
async fn default_rtc_retained_after_last_rtc_peer_drops_and_readvertised_on_return() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // The only RTC peer comes up: default is originated and advertised.
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, peer, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    // The last (and only) RTC peer drops.
    tx.send(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    })
    .await
    .unwrap();

    // The default RTC NLRI is retained, not withdrawn: still originated with
    // no RTC peer remaining.
    let stored = query_rtc_routes(&tx).await;
    assert_eq!(stored.len(), 1, "default RTC NLRI must be retained");
    assert!(stored[0].nlri.is_default());
    assert_eq!(stored[0].origin_type, crate::route::RouteOrigin::Local);

    // An RTC peer returns: the retained default is re-advertised in its
    // initial dump — no re-origination churn, the entry was never dropped.
    let mut return_rx = rtc_peer_up(&tx, peer, true, false).await;
    let dump = return_rx.recv().await.map(delivered).unwrap();
    assert!(
        dump.rtc_announce.iter().any(|r| r.nlri.is_default()),
        "returning RTC peer must receive the retained default NLRI"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Peer teardown removes the departed peer's RTC routes and withdraws them
/// from remaining peers.
#[tokio::test]
async fn peer_down_withdraws_rtc_routes_from_other_peers() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.rtc_announce.len(), 1);

    tx.send(RibUpdate::PeerDown {
        peer: source,
        session_id: 0,
    })
    .await
    .unwrap();

    let withdraw = fixture_update(out_rx.recv()).await;
    assert!(withdraw.rtc_announce.is_empty());
    assert_eq!(withdraw.rtc_withdraw, vec![key]);

    // Only the local default survives (LOCAL_PEER is not a session).
    let remaining = query_rtc_routes(&tx).await;
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].nlri.is_default());

    drop(tx);
    handle.await.unwrap();
}

/// A peer whose GR capability does NOT list (IPv4, `RtConstrain`) must have
/// its RTC routes withdrawn on GR entry — RFC 4724 retains only families in
/// the advertised capability.
#[tokio::test]
async fn rtc_gr_family_not_in_capability_is_withdrawn() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.rtc_announce.len(), 1);

    // GR entry with only unicast in the capability: SAFI 132 is not
    // covered, so the peer's RTC routes are withdrawn, not marked stale.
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

    let withdraw = fixture_update(out_rx.recv()).await;
    assert_eq!(
        withdraw.rtc_withdraw,
        vec![key],
        "GR entry must withdraw RTC routes absent from the capability"
    );

    let remaining = query_rtc_routes(&tx).await;
    assert_eq!(
        remaining.len(),
        1,
        "only the local default survives GR entry"
    );
    assert!(remaining[0].nlri.is_default());

    drop(tx);
    handle.await.unwrap();
}

/// A peer entering GR with (IPv4, `RtConstrain`) in its capability keeps its
/// RTC routes as stale: they keep their rank in the Loc-RIB
/// and are NOT withdrawn from other RTC peers.
#[tokio::test]
async fn rtc_gr_marks_stale_without_demotion() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.rtc_announce.len(), 1);

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::RtConstrain)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    let retained = query_rtc_routes(&tx).await;
    let stale_route = retained
        .iter()
        .find(|r| r.key() == key)
        .expect("GR-covered RTC route must be retained in the Loc-RIB");
    assert!(stale_route.is_stale, "retained RTC route must be stale");

    // No withdraw may reach the other RTC peer during the retention window
    // (a benign re-announce of the unchanged route is tolerated).
    while let Ok(Some(update)) =
        tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await
    {
        assert!(
            update.rtc_withdraw.is_empty(),
            "GR-preserved RTC routes must not be withdrawn from other peers"
        );
    }

    drop(tx);
    handle.await.unwrap();
}

/// End-of-RIB after re-establishment clears the re-advertised RTC route's
/// stale flag and removes (and withdraws downstream) interest that was not
/// re-advertised (RFC 4724 §4.1).
#[tokio::test]
async fn rtc_gr_eor_clears_stale() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let dropped = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 200, 100);
    let kept_key = kept.key();
    let dropped_key = dropped.key();

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept.clone(), dropped],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.rtc_announce.len(), 2);

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::RtConstrain)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Only `kept` is re-advertised before End-of-RIB.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();

    let after_eor = query_rtc_routes(&tx).await;
    assert!(
        after_eor.iter().all(|r| r.key() != dropped_key),
        "the non-readvertised stale RTC route must be removed at End-of-RIB"
    );
    let kept_route = after_eor
        .iter()
        .find(|r| r.key() == kept_key)
        .expect("re-advertised RTC route survives EoR");
    assert!(!kept_route.is_stale, "EoR must clear the stale flag");

    drop(tx);
    handle.await.unwrap();
}

/// GR timer expiry without LLGR purges the stale RTC routes and withdraws
/// them from other peers.
#[tokio::test]
async fn rtc_gr_timer_sweeps_stale_routes() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::RtConstrain)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    let retained = query_rtc_routes(&tx).await;
    assert!(retained.iter().any(|r| r.key() == key && r.is_stale));

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let after_sweep = query_rtc_routes(&tx).await;
    assert!(
        after_sweep.iter().all(|r| r.key() != key),
        "GR timer expiry must sweep stale RTC routes"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A second GR entry while RTC routes are still stale deletes them
/// (RFC 4724 §4.1: no retention across consecutive restarts) and the
/// deletion is withdrawn from other RTC peers.
#[tokio::test]
async fn rtc_gr_consecutive_restart_deletes_stale_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let key = route.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.rtc_announce.len(), 1);

    let gr_entry = || RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::RtConstrain)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    };
    tx.send(gr_entry()).await.unwrap();
    let retained = query_rtc_routes(&tx).await;
    assert!(retained.iter().any(|r| r.key() == key && r.is_stale));

    tx.send(gr_entry()).await.unwrap();
    let after_second = query_rtc_routes(&tx).await;
    assert!(
        after_second.iter().all(|r| r.key() != key),
        "a route still stale at the next restart must be deleted"
    );
    // Skip any benign re-announce staged by the first GR entry; the
    // deletion itself must surface as a downstream withdraw.
    loop {
        let update = fixture_update(out_rx.recv()).await;
        if update.rtc_withdraw.is_empty() {
            continue;
        }
        assert_eq!(
            update.rtc_withdraw,
            vec![key],
            "the consecutive-restart deletion must be withdrawn downstream"
        );
        break;
    }

    drop(tx);
    handle.await.unwrap();
}

/// A plain ROUTE-REFRESH request for (IPv4, `RtConstrain`) must replay the
/// staged RTC routes between the BoRR/EoRR markers.
#[tokio::test]
async fn route_refresh_rtc_re_advertises_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, true, false).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();

    let update = out_rx.recv().await.map(delivered).unwrap();
    assert!(
        update.rtc_announce.iter().any(|r| r.nlri.is_default()),
        "refresh replay must re-send the local default"
    );
    assert_eq!(update.end_of_rib, rtc_sendable());
    assert_eq!(
        update.refresh_markers,
        vec![
            (
                Afi::Ipv4,
                Safi::RtConstrain,
                rustbgpd_wire::RouteRefreshSubtype::BoRR
            ),
            (
                Afi::Ipv4,
                Safi::RtConstrain,
                rustbgpd_wire::RouteRefreshSubtype::EoRR
            ),
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

// --- RFC 4684 VPN reflection filter (RT-Constrain membership) ---

/// An RT membership route from `peer` carrying an arbitrary NLRI.
fn make_rtc_rib_route_with_nlri(
    peer: Ipv4Addr,
    nlri: rustbgpd_wire::RtcNlri,
) -> crate::route::RtcRibRoute {
    let mut route = make_rtc_rib_route(peer, 0, 100);
    route.nlri = nlri;
    route
}

/// SAFI 132 negotiated + no RTC interest received ⇒ NO VPN routes advertised
/// (the strict rule) — the initial dump stages zero VPN routes.
#[tokio::test]
async fn vpn_not_advertised_to_rtc_peer_with_empty_membership() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_vpn_rib_route_with_rts(
            Ipv4Addr::new(10, 0, 0, 1),
            60,
            vec![rt(100)],
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = vpn_rtc_peer_up(&tx, target).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    drop(tx);
    handle.await.unwrap();
}

/// LAN-190 §E: `rtc_export_filter` resolves the RFC 4684 VPN outbound filter
/// directly. Two contracts pinned: (1) an RTC-negotiated peer with no
/// membership recorded resolves to the STRICT EMPTY filter (advertise
/// nothing), never fail-open; (2) the filter keys off the `sendable`
/// ARGUMENT, so a stale `peer_sendable_families` entry is harmless — a
/// sendable set lacking RTC resolves to `None` (unfiltered) even when a
/// membership is still recorded for the peer.
#[test]
fn rtc_export_filter_strict_empty_and_argument_driven() {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let sendable_rtc = vec![crate::route::RtcRibRouteKey::afi_safi()];
    let sendable_no_rtc = vec![(Afi::Ipv4, Safi::Unicast)];

    // (1) RTC negotiated, no membership recorded → strict empty, not fail-open.
    assert_eq!(
        manager.rtc_export_filter(peer, Some(&sendable_rtc)),
        Some(RtcMembership::default()),
        "no membership must resolve to strict empty, not fail-open"
    );

    // A recorded membership is returned verbatim.
    let membership = RtcMembership::from_entries(true, Vec::new());
    manager.peer_rt_membership.insert(peer, membership.clone());
    let first = manager
        .rtc_export_filter(peer, Some(&sendable_rtc))
        .unwrap();
    let second = manager
        .rtc_export_filter(peer, Some(&sendable_rtc))
        .unwrap();
    assert!(
        first.shares_storage(&second),
        "filter clones must share indexed membership"
    );
    assert_eq!(first, membership);

    // (2) Argument-driven: a sendable set lacking RTC (or absent) resolves
    // to None even though a membership is still recorded for the peer.
    assert_eq!(
        manager.rtc_export_filter(peer, Some(&sendable_no_rtc)),
        None
    );
    assert_eq!(manager.rtc_export_filter(peer, None), None);
}

/// Staging for a peer that did not negotiate `(IPv4, RtConstrain)` must
/// neither withdraw rows it never advertised nor keep rows it has.
#[test]
fn rtc_stage_withdraws_only_previously_advertised_keys_for_unsendable_peer() {
    let source_ip = Ipv4Addr::new(198, 51, 100, 10);
    let route = make_rtc_rib_route(source_ip, 100, 100);
    let key = route.key();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let mut loc_rib = LocRib::new();
    loc_rib.insert_rtc(route.clone());
    let mut rib_out = AdjRibOut::new(target);
    let keys = HashSet::from([key.clone()]);
    let peer_is_rr_client = HashMap::new();
    let sendable = vec![(Afi::Ipv4, Safi::Unicast)];
    let metrics = BgpMetrics::new();
    let mut policy_stats = NeighborPolicyStats::default();
    let mut partition = crate::manager::distribution::ExportIntern::default();
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::stage_rtc_routes_with_checkpoint(
        &loc_rib,
        &rib_out,
        &peer_is_rr_client,
        &keys,
        target,
        Some(65000),
        None,
        true,
        crate::Rfc1997Export::Enforce,
        false,
        None,
        Some(&sendable),
        None,
        None,
        &metrics,
        &mut policy_stats,
        "peer",
        &mut announce,
        &mut withdraw,
        false,
        &mut partition,
        None,
        &mut || {},
    );
    assert!(announce.is_empty());
    assert!(
        withdraw.is_empty(),
        "unsendable peer had nothing to withdraw"
    );

    rib_out.insert_rtc(route);
    RibManager::stage_rtc_routes_with_checkpoint(
        &loc_rib,
        &rib_out,
        &peer_is_rr_client,
        &keys,
        target,
        Some(65000),
        None,
        true,
        crate::Rfc1997Export::Enforce,
        false,
        None,
        Some(&sendable),
        None,
        None,
        &metrics,
        &mut policy_stats,
        "peer",
        &mut announce,
        &mut withdraw,
        false,
        &mut partition,
        None,
        &mut || {},
    );
    assert!(announce.is_empty());
    assert_eq!(withdraw, vec![key], "unsendable peer must lose its old row");
}

/// When a matching RTC NLRI arrives, the withheld VPN route is announced as a
/// minimal delta — no session reset, and already-correct Adj-RIB-Out state is
/// not re-sent.
#[tokio::test]
async fn vpn_advertised_after_matching_rtc_nlri_arrives_without_reset() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route_a = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let route_b = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 61, vec![rt(200)]);
    let key_a = route_a.key();
    let key_b = route_b.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route_a, route_b],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;
    let memberships = async |peer| {
        let (reply, rx) = oneshot::channel();
        tx.send(RibUpdate::QueryPeerOutboundState { peer, reply })
            .await
            .unwrap();
        rx.await.unwrap().rtc_memberships
    };
    // Negotiated without interest is not the same as not negotiated.
    assert_eq!(memberships(peer_v4(target)).await, Some(0));
    assert_eq!(memberships(source).await, None);

    send_rtc_interest(&tx, target, &[100]).await;
    let first = fixture_update(out_rx.recv()).await;
    assert_eq!(memberships(peer_v4(target)).await, Some(1));
    assert_eq!(first.vpn_announce.len(), 1);
    assert_eq!(first.vpn_announce[0].key(), key_a);
    assert_eq!(first.vpn_withdraw.len(), 0);

    // Widening the membership announces ONLY the newly-covered route — the
    // already-advertised one is suppressed by the Adj-RIB-Out equality check.
    send_rtc_interest(&tx, target, &[200]).await;
    let second = fixture_update(out_rx.recv()).await;
    assert_eq!(second.vpn_announce.len(), 1);
    assert_eq!(second.vpn_announce[0].key(), key_b);
    assert_eq!(second.vpn_withdraw.len(), 0);

    // The same target from another origin AS is one more membership received,
    // but no new filter entry.
    let mut other_origin = make_rtc_rib_route(target, 200, 100);
    other_origin.nlri.origin_as += 1;
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![other_origin],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    assert_eq!(memberships(peer_v4(target)).await, Some(3));

    drop(tx);
    handle.await.unwrap();
}

/// Withdrawing the covering RTC NLRI withdraws the VPN route from that peer.
#[tokio::test]
async fn vpn_withdrawn_when_rtc_nlri_withdrawn() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 62, vec![rt(100)]);
    let vpn_key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    // The receiving leaf originates interest in another leaf's RT:
    // membership origin AS 65000 differs from RT administrator 65001.
    let interest = make_rtc_rib_route_with_nlri(
        target,
        rustbgpd_wire::RtcNlri::new(65000, rt(100).as_u64(), 96).unwrap(),
    );
    let interest_key = interest.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![interest],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = next_update(&mut out_rx).await;
    assert_eq!(announced.vpn_announce.len(), 1);

    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![],
        withdrawn: vec![interest_key],
    })
    .await
    .unwrap();
    let withdrawn = next_update(&mut out_rx).await;
    assert!(withdrawn.vpn_announce.is_empty());
    assert_eq!(withdrawn.vpn_withdraw, vec![vpn_key]);

    drop(tx);
    handle.await.unwrap();
}

/// The zero-length default NLRI is wildcard interest: every VPN route passes,
/// including one with no Route Target extended community at all.
#[tokio::test]
async fn default_rtc_nlri_matches_all_vpn_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]),
            // No extended communities at all — only default interest covers it.
            make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 61, 100, 100),
        ],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![make_rtc_rib_route_with_nlri(
            target,
            rustbgpd_wire::RtcNlri::DEFAULT,
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(
        update.vpn_announce.len(),
        2,
        "default RTC NLRI must admit every VPN route"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A /48 membership NLRI (origin AS + RT type/subtype bytes) admits the whole
/// two-octet-AS RT family regardless of local admin, while an RT of a
/// different type encoding stays filtered — prefix matching is masked, not
/// exact.
#[tokio::test]
async fn rtc_prefix_match_gates_by_masked_bits() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let covered_a = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let covered_b = make_vpn_rib_route_with_rts(
        Ipv4Addr::new(10, 0, 0, 1),
        61,
        vec![ExtendedCommunity::new(0x0002_FDEA_0000_03E7)],
    );
    // Type 0x01 (IPv4-administrator) Route Target: outside the /48's
    // type/subtype bits, so it must stay filtered.
    let uncovered = make_vpn_rib_route_with_rts(
        Ipv4Addr::new(10, 0, 0, 1),
        62,
        vec![ExtendedCommunity::new(0x0102_0A00_0001_0064)],
    );
    let covered_keys: HashSet<_> = [covered_a.key(), covered_b.key()].into();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![covered_a, covered_b, uncovered],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    // /48 = origin AS 65000 (32 bits) + RT type 0x00 / subtype 0x02 (16 bits).
    let nlri = rustbgpd_wire::RtcNlri::new(65000, 0x0002_0000_0000_0000, 48).unwrap();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![make_rtc_rib_route_with_nlri(target, nlri)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let update = fixture_update(out_rx.recv()).await;
    let announced_keys: HashSet<_> = update
        .vpn_announce
        .iter()
        .map(crate::route::VpnRibRoute::key)
        .collect();
    assert_eq!(
        announced_keys, covered_keys,
        "the /48 must admit two-octet-AS RTs across administrators and nothing else"
    );

    drop(tx);
    handle.await.unwrap();
}

/// One membership gates BOTH `VPNv4` and `VPNv6` keys.
#[tokio::test]
async fn rtc_filter_applies_to_both_vpnv4_and_vpnv6() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let v4_covered = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let v6_covered = make_vpn6_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 1, vec![rt(100)]);
    let v4_other = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 61, vec![rt(200)]);
    let v6_other = make_vpn6_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 2, vec![rt(200)]);
    let covered_keys: HashSet<_> = [v4_covered.key(), v6_covered.key()].into();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![v4_covered, v6_covered, v4_other, v6_other],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    send_rtc_interest(&tx, target, &[100]).await;
    let update = fixture_update(out_rx.recv()).await;
    let announced_keys: HashSet<_> = update
        .vpn_announce
        .iter()
        .map(crate::route::VpnRibRoute::key)
        .collect();
    assert_eq!(
        announced_keys, covered_keys,
        "the RTC gate must admit the matching VPNv4 AND VPNv6 routes only"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A peer that did NOT negotiate SAFI 132 keeps today's unfiltered VPN
/// reflection — the regression guard for the `None`-filter path.
#[tokio::test]
async fn non_rtc_peer_reflection_unchanged() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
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

    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.vpn_announce.len(), 1);
    assert_eq!(update.vpn_announce[0].key(), key);

    drop(tx);
    handle.await.unwrap();
}

/// A VPN route with several Route Targets passes when ANY of them matches
/// the peer's membership.
#[tokio::test]
async fn route_with_any_matching_rt_passes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(555), rt(100)]);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    send_rtc_interest(&tx, target, &[100]).await;
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.vpn_announce.len(), 1);
    assert_eq!(update.vpn_announce[0].key(), key);

    drop(tx);
    handle.await.unwrap();
}

/// Membership derives from the peer's OWN Adj-RIB-In — all paths, never the
/// Loc-RIB best: when two peers advertise the same RTC NLRI, the tiebreak
/// loser's interest still opens its VPN filter.
#[tokio::test]
async fn membership_rebuilt_from_all_adjribin_paths_not_locrib_best() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let winner = Ipv4Addr::new(10, 0, 0, 2);
    let loser = Ipv4Addr::new(10, 0, 0, 3);
    let mut winner_rx = vpn_rtc_peer_up(&tx, peer_v4(winner)).await;
    drain_strict_vpn_rtc_initial_dump(&mut winner_rx).await;
    let mut loser_rx = vpn_rtc_peer_up(&tx, peer_v4(loser)).await;
    drain_strict_vpn_rtc_initial_dump(&mut loser_rx).await;

    // Winner's copy of the NLRI takes the Loc-RIB tiebreak (higher LOCAL_PREF)
    // and gets reflected to the loser.
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(winner),
        announced: vec![make_rtc_rib_route(winner, 100, 200)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let winner_vpn = fixture_update(winner_rx.recv()).await;
    assert_eq!(winner_vpn.vpn_announce.len(), 1);
    let reflected = fixture_update(loser_rx.recv()).await;
    assert_eq!(reflected.rtc_announce.len(), 1);

    // The loser advertises the SAME NLRI with a losing LOCAL_PREF: the
    // Loc-RIB best is unchanged, but the loser's own membership must still
    // open — the filter reads the peer's Adj-RIB-In, not the Loc-RIB.
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(loser),
        announced: vec![make_rtc_rib_route(loser, 100, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let loser_vpn = fixture_update(loser_rx.recv()).await;
    assert_eq!(
        loser_vpn.vpn_announce.len(),
        1,
        "tiebreak-losing RTC path must still open the loser's VPN filter"
    );
    assert_eq!(loser_vpn.vpn_announce[0].key(), key);

    // Filtering best routes by source hides a valid subscription.
    let best = query_rtc_routes(&tx).await;
    assert!(best.iter().all(|route| route.peer != peer_v4(loser)));
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryRtcRoutesPage {
        scope: RouteQueryScope::Received {
            peer: Some(peer_v4(loser)),
        },
        filter: None,
        after: None,
        expected_version: None,
        page_size: 10,
        reply,
    })
    .await
    .unwrap();
    let received = response.await.unwrap().unwrap().routes;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].peer, peer_v4(loser));
    assert!(
        best.iter()
            .any(|route| route.peer == peer_v4(winner) && route.nlri == received[0].nlri)
    );

    drop(tx);
    handle.await.unwrap();
}

/// An enhanced-refresh `EoRR` sweep that removes an unreplaced RTC route must
/// shrink the peer's membership and withdraw the now-uncovered VPN route.
#[tokio::test]
async fn rtc_refresh_eorr_sweep_restages_vpn() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route_a = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let route_b = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 61, vec![rt(200)]);
    let key_b = route_b.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route_a, route_b],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    send_rtc_interest(&tx, target, &[100, 200]).await;
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.vpn_announce.len(), 2);

    tx.send(RibUpdate::BeginRouteRefresh {
        peer: peer_v4(target),
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();
    // Only the RT:100 interest is re-announced inside the window; RT:200
    // stays marked stale.
    send_rtc_interest(&tx, target, &[100]).await;
    tx.send(RibUpdate::EndRouteRefresh {
        peer: peer_v4(target),
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();

    let swept = fixture_update(out_rx.recv()).await;
    assert!(swept.vpn_announce.is_empty());
    assert_eq!(
        swept.vpn_withdraw,
        vec![key_b],
        "the EoRR sweep must withdraw the VPN route whose RTC interest was not replayed"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A peer whose GR capability omits SAFI 132 has its RTC interest withdrawn
/// on GR entry, so it re-establishes with a strict empty membership and only
/// receives VPN routes once its interest re-arrives.
#[tokio::test]
async fn gr_reestablish_without_rtc_in_capability_starts_strict() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;
    send_rtc_interest(&tx, target, &[100]).await;
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.vpn_announce.len(), 1);

    // GR capability covers only VPN — the peer's RTC interest is NOT
    // retained (RFC 4724: only families in the capability are preserved).
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(target),
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Re-establish: the strict initial dump proves the membership did not
    // survive the restart — no VPN routes until the interest re-arrives.
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    send_rtc_interest(&tx, target, &[100]).await;
    let reannounced = fixture_update(out_rx.recv()).await;
    assert_eq!(reannounced.vpn_announce.len(), 1);
    assert_eq!(reannounced.vpn_announce[0].key(), key);

    drop(tx);
    handle.await.unwrap();
}

/// A peer whose GR capability covers SAFI 132 keeps its RT interest as stale
/// through the restart window: the re-establish initial dump serves VPN
/// routes immediately from the preserved membership (no wait for the
/// interest to re-arrive), and the End-of-RIB sweep of interest the peer did
/// NOT re-advertise withdraws the corresponding VPN routes.
#[tokio::test]
async fn rtc_gr_preserves_vpn_membership_through_restart_window() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route_a = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let route_b = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 61, vec![rt(200)]);
    let key_a = route_a.key();
    let key_b = route_b.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route_a, route_b],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;
    send_rtc_interest(&tx, target, &[100, 200]).await;
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.vpn_announce.len(), 2);

    // GR capability covers both VPN and RTC: the peer's RT interest is
    // preserved as stale.
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(target),
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv4, Safi::RtConstrain)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    // Re-establish: VPN routes flow in the INITIAL dump, filtered by the
    // stale membership — before any RTC re-advertisement arrives.
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    let dump = fixture_update(out_rx.recv()).await;
    let dumped: Vec<_> = dump.vpn_announce.iter().map(VpnRibRoute::key).collect();
    assert!(
        dumped.contains(&key_a) && dumped.contains(&key_b),
        "the initial dump must serve VPN routes from the GR-preserved membership, got {dumped:?}"
    );
    // The retained membership is already known, so the VPN End-of-RIB is
    // not held for the peer's RT membership End-of-RIB.
    let eor = fixture_update(out_rx.recv()).await;
    assert_eq!(eor.end_of_rib, vpn_rtc_sendable());

    // The peer re-advertises interest in RT 100 only; RT 200 stays stale.
    send_rtc_interest(&tx, target, &[100]).await;
    // End-of-RIB for SAFI 132 sweeps the non-readvertised interest —
    // membership shrinks and the uncovered VPN route is withdrawn.
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: peer_v4(target),
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();

    loop {
        let update = fixture_update(out_rx.recv()).await;
        if update.vpn_withdraw.is_empty() {
            continue;
        }
        assert_eq!(
            update.vpn_withdraw,
            vec![key_b.clone()],
            "the EoR sweep must withdraw the VPN route whose stale interest was not re-advertised"
        );
        assert!(update.vpn_announce.is_empty());
        break;
    }

    drop(tx);
    handle.await.unwrap();
}

/// The initial table dump to an RTC peer stages zero VPN routes, and the
/// table flows as soon as matching interest arrives — no flap needed.
#[tokio::test]
async fn initial_dump_to_rtc_peer_stages_no_vpn_then_flows_on_interest() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    send_rtc_interest(&tx, target, &[100]).await;
    let update = fixture_update(out_rx.recv()).await;
    assert_eq!(update.vpn_announce.len(), 1);
    assert_eq!(update.vpn_announce[0].key(), key);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn strict_empty_join_stages_group_vpn_but_sends_only_current_routes_on_interest() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let target = Ipv4Addr::new(192, 0, 2, 2);
    let peer = peer_v4(target);
    let route = |n| make_vpn_rib_route_with_rts(source, n, vec![rt(100)]);
    manager.handle_vpn_routes_received(peer_v4(source), vec![route(1), route(2)], vec![]);
    let (writer, mut reader) = mpsc::channel(16);
    let mut up = super::update_groups_recovery::peer_up(peer, writer, None);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    {
        *sendable_families = vpn_rtc_sendable();
        *is_ebgp = true;
    }
    manager.handle_update(up);
    let gid = manager.vpn_grouped_member_of(peer).unwrap();
    assert_eq!(manager.group_ribs[&gid].table.vpn_len(), 2);
    assert_eq!(manager.grouped_vpn_advertised_count(peer), Some(0));
    drain_strict_vpn_rtc_initial_dump(&mut reader).await;
    manager.handle_vpn_routes_received(peer_v4(source), vec![route(3)], vec![route(2).key()]);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: manager.outbound_session_ids[&peer],
        peer,
        announced: vec![make_rtc_rib_route(target, 100, 100)],
        withdrawn: vec![],
    });
    let sent = reader.try_recv().unwrap();
    let keys: HashSet<_> = sent.vpn_announce.iter().map(VpnRibRoute::key).collect();
    assert_eq!(keys, HashSet::from([route(1).key(), route(3).key()]));
    assert_eq!(sent.vpn_announce.len(), 2);
}

/// A duplicate RTC announce leaves the rebuilt membership equal to the old
/// one and must NOT trigger a dirty resync — nothing is re-sent.
#[tokio::test]
async fn rtc_membership_unchanged_skips_restage() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_vpn_rib_route_with_rts(
            Ipv4Addr::new(10, 0, 0, 1),
            60,
            vec![rt(100)],
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    send_rtc_interest(&tx, target, &[100]).await;
    let first = fixture_update(out_rx.recv()).await;
    assert_eq!(first.vpn_announce.len(), 1);

    // Duplicate announce: membership rebuild compares equal — no restage.
    send_rtc_interest(&tx, target, &[100]).await;
    let resend = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await;
    assert!(
        resend.is_err(),
        "unchanged RTC membership must skip the dirty resync entirely"
    );

    drop(tx);
    handle.await.unwrap();
}

/// An absent or unchanged RT-Constrain membership is a strict no-op: clearing
/// a never-recorded filter and re-publishing the same filter must not
/// invalidate advertised route pages.
#[test]
fn rtc_membership_no_op_leaves_advertised_page_versions_alone() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));

    let before = manager.route_page_versions_snapshot();
    manager.set_rt_membership(peer, None);
    assert_eq!(
        manager.route_page_versions_snapshot(),
        before,
        "clearing an absent membership must not bump advertised pages"
    );

    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let membership = RtcMembership::from_entries(false, vec![route.nlri]);
    manager.set_rt_membership(peer, Some(membership.clone()));
    let before = manager.route_page_versions_snapshot();
    manager.set_rt_membership(peer, Some(membership));
    assert_eq!(
        manager.route_page_versions_snapshot(),
        before,
        "an unchanged membership must not bump advertised pages"
    );
}

// ---------------------------------------------------------------------
// RFC 4684 applied to EVPN (RFC 7432 §7.10; §7.6 for the ES-Import RT).
// ---------------------------------------------------------------------

const EVPN_ES_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x44];

fn with_ext_communities(mut route: EvpnRibRoute, ecs: Vec<ExtendedCommunity>) -> EvpnRibRoute {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::ExtendedCommunities(ecs));
    });
    route
}

/// Type 4 Ethernet Segment route carrying only its ES-Import RT.
fn make_evpn_es_route(peer: Ipv4Addr) -> EvpnRibRoute {
    let mut route = make_evpn_imet(peer, 0);
    route.route = EvpnRoute::Es(rustbgpd_wire::EvpnEs {
        rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
        esi: EthernetSegmentIdentifier([3, 2, 0, 0, 0, 0, 0x44, 0, 0, 1]),
        originator_ip: IpAddr::V4(peer),
    });
    with_ext_communities(route, vec![ExtendedCommunity::es_import_rt(EVPN_ES_MAC)])
}

/// RT membership NLRI (/96) for the Type 4 ES-Import RT.
fn es_import_interest(peer: Ipv4Addr) -> crate::route::RtcRibRoute {
    make_rtc_rib_route_with_nlri(
        peer,
        rustbgpd_wire::RtcNlri::new(
            65001,
            ExtendedCommunity::es_import_rt(EVPN_ES_MAC).as_u64(),
            96,
        )
        .unwrap(),
    )
}

/// Bring up an eBGP peer with the given sendable set; returns its receiver
/// undrained.
async fn families_peer_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    sendable_families: Vec<(Afi, Safi)>,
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
        sendable_families,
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
    out_rx
}

async fn next_update(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> OutboundRouteUpdate {
    tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("expected an outbound update within 2s")
        .map(delivered)
        .expect("outbound channel open")
}

fn sorted_evpn_keys(routes: &[EvpnRibRoute]) -> Vec<rustbgpd_wire::EvpnRouteKey> {
    let mut keys: Vec<_> = routes.iter().map(EvpnRibRoute::key).collect();
    keys.sort_unstable();
    keys
}

/// A peer that negotiated RT-Constrain and EVPN receives only the EVPN
/// routes its RT membership covers: nothing before interest (strict empty,
/// the VPN rule), one tenant per matching RT, withdraw on membership
/// withdraw, a Type 4 route via its ES-Import RT, and a route with no RT
/// only under the default NLRI. A peer without RTC is unfiltered.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one membership lifecycle pins empty, exact, withdrawal, ES-Import, and default filtering"
)]
async fn evpn_rtc_membership_filters_tenants_and_route_types() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let src = Ipv4Addr::new(10, 0, 0, 1);
    let tenant_a = with_ext_communities(make_evpn_smet(src, 0xf2), vec![rt(100)]);
    let tenant_b = with_ext_communities(make_evpn_imet(src, 200), vec![rt(200)]);
    let es = make_evpn_es_route(src);
    let no_rt = make_evpn_imet(src, 300);
    let (key_a, key_b, key_es, key_no_rt) = (tenant_a.key(), tenant_b.key(), es.key(), no_rt.key());

    tx.send(registering_peer_up(peer_v4(src), 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(src),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![tenant_a, tenant_b, es, no_rt],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    // Not RTC-negotiated: unfiltered initial dump.
    let plain = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut plain_rx = families_peer_up(&tx, plain, evpn_sendable()).await;
    let dump = next_update(&mut plain_rx).await;
    assert_eq!(
        sorted_evpn_keys(&dump.evpn_announce),
        {
            let mut all = vec![key_a, key_b, key_es, key_no_rt];
            all.sort_unstable();
            all
        },
        "a peer without RT-Constrain receives every EVPN route"
    );

    // RTC-negotiated, no interest yet: strict empty.
    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut sendable = evpn_sendable();
    sendable.push((Afi::Ipv4, Safi::RtConstrain));
    let mut out_rx = families_peer_up(&tx, peer_v4(target), sendable).await;
    let dump = next_update(&mut out_rx).await;
    assert!(dump.rtc_announce.iter().any(|r| r.nlri.is_default()));
    assert!(
        dump.evpn_announce.is_empty(),
        "empty RT membership must withhold every EVPN route"
    );
    // RFC 4684 §6: the EVPN End-of-RIB waits for the peer's RT membership.
    let eor = next_update(&mut out_rx).await;
    assert_eq!(eor.end_of_rib, rtc_sendable());

    // The receiving leaf originates interest in another leaf's RT:
    // membership origin AS 65000 differs from RT administrator 65001.
    let interest = make_rtc_rib_route_with_nlri(
        target,
        rustbgpd_wire::RtcNlri::new(65000, rt(100).as_u64(), 96).unwrap(),
    );
    let interest_key = interest.key();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![interest],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let update = next_update(&mut out_rx).await;
    assert_eq!(sorted_evpn_keys(&update.evpn_announce), vec![key_a]);
    assert_eq!(update.evpn_withdraw.len(), 0);

    send_rtc_interest(&tx, target, &[200]).await;
    let update = next_update(&mut out_rx).await;
    assert_eq!(sorted_evpn_keys(&update.evpn_announce), vec![key_b]);
    assert_eq!(update.evpn_withdraw.len(), 0);

    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![],
        withdrawn: vec![interest_key],
    })
    .await
    .unwrap();
    let update = next_update(&mut out_rx).await;
    assert!(update.evpn_announce.is_empty());
    assert_eq!(update.evpn_withdraw, vec![key_a]);

    // RFC 7432 §7.6: the ES-Import RT is subject to RT-Constrain.
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![es_import_interest(target)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let update = next_update(&mut out_rx).await;
    assert_eq!(sorted_evpn_keys(&update.evpn_announce), vec![key_es]);

    // Default membership admits everything, including a route with no RT.
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![make_rtc_rib_route_with_nlri(
            target,
            rustbgpd_wire::RtcNlri::DEFAULT,
        )],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let update = next_update(&mut out_rx).await;
    let mut expected = vec![key_a, key_no_rt];
    expected.sort_unstable();
    assert_eq!(sorted_evpn_keys(&update.evpn_announce), expected);

    drop(tx);
    handle.await.unwrap();
}

/// A peer that also negotiated VPN is update-grouped, and its membership
/// change takes the group VPN delta walk. EVPN is never group-staged, so the
/// change must still restage the peer's EVPN routes.
#[tokio::test]
async fn evpn_rtc_membership_change_restages_evpn_for_vpn_grouped_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let src = Ipv4Addr::new(10, 0, 0, 1);
    tx.send(registering_peer_up(peer_v4(src), 0)).await.unwrap();
    let tenant_a = with_ext_communities(make_evpn_imet(src, 100), vec![rt(100)]);
    let key_a = tenant_a.key();
    evpn_routes_received_from(&tx, src, tenant_a).await;

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut sendable = vpn_rtc_sendable();
    sendable.push((Afi::L2Vpn, Safi::Evpn));
    let mut out_rx = families_peer_up(&tx, peer_v4(target), sendable).await;
    let dump = next_update(&mut out_rx).await;
    assert!(dump.evpn_announce.is_empty());
    let _eor = next_update(&mut out_rx).await;
    let (reply, group) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup {
        peer: peer_v4(target),
        reply,
    })
    .await
    .unwrap();
    assert!(
        group.await.unwrap().starts_with("group:"),
        "the VPN + RTC peer must take the grouped membership-delta path"
    );

    send_rtc_interest(&tx, target, &[100]).await;
    let update = next_update(&mut out_rx).await;
    assert_eq!(sorted_evpn_keys(&update.evpn_announce), vec![key_a]);

    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_v4(target),
        announced: vec![],
        withdrawn: vec![make_rtc_rib_route(target, 100, 100).key()],
    })
    .await
    .unwrap();
    let update = next_update(&mut out_rx).await;
    assert_eq!(update.evpn_withdraw, vec![key_a]);

    drop(tx);
    handle.await.unwrap();
}

async fn evpn_routes_received_from(
    tx: &mpsc::Sender<RibUpdate>,
    peer: Ipv4Addr,
    route: EvpnRibRoute,
) {
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(peer),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![route],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
}

/// RFC 7432 §7.6 ES-Import matching: the RT bits under the prefix decide,
/// with no origin-AS stand-in; other type-0x06 communities never match.
#[test]
fn es_import_rt_matches_membership_on_rt_bits() {
    let es_import = ExtendedCommunity::es_import_rt(EVPN_ES_MAC);
    let membership = |nlri| RtcMembership::from_entries(false, vec![nlri]);
    let exact = rustbgpd_wire::RtcNlri::new(64999, es_import.as_u64(), 96).unwrap();
    let other_mac = rustbgpd_wire::RtcNlri::new(
        64999,
        ExtendedCommunity::es_import_rt([0x02, 0, 0, 0, 0, 0x45]).as_u64(),
        96,
    )
    .unwrap();
    let origin_only = rustbgpd_wire::RtcNlri::new(64999, 0, 32).unwrap();
    assert!(membership(exact).matches_any(&[es_import]));
    assert!(!membership(other_mac).matches_any(&[es_import]));
    assert!(membership(origin_only).matches_any(&[es_import]));
    assert!(membership(origin_only).matches_any(&[rt(100)]));
    assert!(!membership(origin_only).matches_any(&[]));
    assert!(!membership(exact).matches_any(&[rt(100)]));
    // MAC Mobility (type 0x06, sub-type 0x00) is not a Route Target.
    assert!(!membership(origin_only).matches_any(&[ExtendedCommunity::mac_mobility(false, 1)]));
}

/// RT membership changes that land while EVPN selection is deferred (RFC
/// 4724 restarting speaker) must be reflected once the gate releases — for a
/// VPN-grouped RTC peer (group delta path) and a per-peer RTC peer (dirty
/// resync path) alike. The peers widen to {100, 200} and narrow back to
/// {200} inside the deferral window; after release each receives tenant B
/// only, and tenant A never reaches the wire.
#[tokio::test(start_paused = true)]
async fn evpn_rtc_membership_change_during_selection_deferral_applies_on_release() {
    let evpn = (Afi::L2Vpn, Safi::Evpn);
    let waiter = peer_v4(Ipv4Addr::new(10, 0, 0, 99));
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_hours(1),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![evpn],
            }],
        });
    super::arm_selection_waiter(&mut manager, waiter, &[evpn]);
    let handle = tokio::spawn(manager.run());
    let sync = async |tx: &mpsc::Sender<RibUpdate>, peer: Ipv4Addr| {
        let (reply, group) = oneshot::channel();
        tx.send(RibUpdate::QueryPeerUpdateGroup {
            peer: peer_v4(peer),
            reply,
        })
        .await
        .unwrap();
        group.await.unwrap()
    };

    let src = Ipv4Addr::new(10, 0, 0, 1);
    tx.send(registering_peer_up(peer_v4(src), 0)).await.unwrap();
    let tenant_a = with_ext_communities(make_evpn_imet(src, 100), vec![rt(100)]);
    let tenant_b = with_ext_communities(make_evpn_imet(src, 200), vec![rt(200)]);
    let (key_a, key_b) = (tenant_a.key(), tenant_b.key());
    evpn_routes_received_from(&tx, src, tenant_a).await;
    evpn_routes_received_from(&tx, src, tenant_b).await;

    let grouped = Ipv4Addr::new(10, 0, 0, 2);
    let mut grouped_sendable = vpn_rtc_sendable();
    grouped_sendable.push(evpn);
    let per_peer = Ipv4Addr::new(10, 0, 0, 3);
    let mut per_peer_sendable = evpn_sendable();
    per_peer_sendable.push((Afi::Ipv4, Safi::RtConstrain));
    let mut rxs = vec![
        families_peer_up(&tx, peer_v4(grouped), grouped_sendable).await,
        families_peer_up(&tx, peer_v4(per_peer), per_peer_sendable).await,
    ];
    assert!(sync(&tx, grouped).await.starts_with("group:"));

    for peer in [grouped, per_peer] {
        send_rtc_interest(&tx, peer, &[100]).await;
        send_rtc_interest(&tx, peer, &[200]).await;
        tx.send(RibUpdate::RtcRoutesReceived {
            session_id: 0,
            peer: peer_v4(peer),
            announced: vec![],
            withdrawn: vec![make_rtc_rib_route(peer, 100, 100).key()],
        })
        .await
        .unwrap();
    }
    sync(&tx, grouped).await;
    for out_rx in &mut rxs {
        while let Ok(update) = out_rx.try_recv().map(delivered) {
            assert!(
                update.evpn_announce.is_empty() && !update.end_of_rib.contains(&evpn),
                "EVPN must stay held while its selection is deferred"
            );
        }
    }

    tokio::time::advance(Duration::from_hours(1)).await;
    for (peer, out_rx) in [grouped, per_peer].into_iter().zip(&mut rxs) {
        let mut announced = Vec::new();
        loop {
            let update = next_update(out_rx).await;
            assert!(
                !update.evpn_announce.iter().any(|r| r.key() == key_a),
                "{peer}: tenant A is outside the post-deferral membership"
            );
            assert!(update.evpn_withdraw.is_empty(), "{peer}");
            announced.extend(update.evpn_announce.iter().map(EvpnRibRoute::key));
            if update.end_of_rib.contains(&evpn) {
                break;
            }
        }
        assert_eq!(announced, vec![key_b], "{peer}");
    }

    drop(tx);
    handle.await.unwrap();
}

const VPN_FAMILIES: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)];

/// Round-trip a query through the actor: every update sent before it has
/// been processed and its outbound messages enqueued.
async fn rib_barrier(tx: &mpsc::Sender<RibUpdate>) {
    query_rtc_routes(tx).await;
}

fn assert_no_outbound(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>, why: &str) {
    if let Ok(update) = out_rx.try_recv().map(delivered) {
        panic!(
            "{why}: unexpected outbound update (end_of_rib {:?}, {} VPN announced)",
            update.end_of_rib,
            update.vpn_announce.len()
        );
    }
}

fn eor_set(update: &OutboundRouteUpdate) -> HashSet<(Afi, Safi)> {
    update.end_of_rib.iter().copied().collect()
}

#[test]
fn rebuilt_rt_memberships_release_only_completed_epochs_within_budget() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (_, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let visits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&visits);
    manager.marker_retry_test_hook = Some(Arc::new(move |stage| {
        if stage == "evpn_marker_candidate" {
            counted.fetch_add(1, Ordering::Relaxed);
        }
    }));
    let cap = tokio::time::Instant::now() + Duration::from_secs(60);
    let peer = |n| peer_v4(Ipv4Addr::new(192, 0, 2, n));
    for n in 2..=12 {
        manager.hold_eor_for_rt_membership(peer(n), cap);
        manager.rt_membership_completed_while_deferred(peer(n));
    }
    assert!(!manager.released_rt_membership_pending());
    manager.publish_rebuilt_rt_memberships();
    assert_eq!(visits.load(Ordering::Relaxed), 0);
    assert_eq!(manager.service_released_rt_membership(3), 3);
    assert_eq!(visits.swap(0, Ordering::Relaxed), 3);

    // A new deferred completion sorts before every member of the old cohort.
    manager.hold_eor_for_rt_membership(peer(1), cap);
    manager.rt_membership_completed_while_deferred(peer(1));
    assert_eq!(manager.service_released_rt_membership(1), 1);
    assert!(manager.eor.rt_membership_held(peer(1)));
    assert!(!manager.eor.rt_membership_held(peer(5)));
    manager.publish_rebuilt_rt_memberships();
    // A fresh hold on the same peer must survive both published rebuilds.
    manager.hold_eor_for_rt_membership(peer(12), cap);
    assert_eq!(manager.service_released_rt_membership(20), 7);
    assert_eq!(visits.swap(0, Ordering::Relaxed), 8);
    assert!(!manager.released_rt_membership_pending());
    assert_eq!(manager.eor.rt_membership_caps_due(cap), vec![peer(12)]);
    assert_eq!(manager.eor.next_rt_membership_cap(), Some(cap));
    assert_eq!(manager.service_released_rt_membership(8), 0);
    assert_eq!(visits.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn same_id_replacement_keeps_its_own_rt_membership_hold_after_rebuild() {
    let (_, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let (registrations, mut inbox) = mpsc::channel(1);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let mut old = vpn_rtc_peer_up(&registrations, peer).await;
    manager.handle_update(inbox.try_recv().unwrap());
    drain_strict_vpn_rtc_initial_dump(&mut old).await;
    manager.rt_membership_completed_while_deferred(peer);
    manager.publish_rebuilt_rt_memberships();
    assert!(manager.released_rt_membership_pending());

    // Same session ID, new channel, before the preceding completion is served.
    let mut new = vpn_rtc_peer_up(&registrations, peer).await;
    manager.handle_update(inbox.try_recv().unwrap());
    drain_strict_vpn_rtc_initial_dump(&mut new).await;
    assert_eq!(manager.service_released_rt_membership(1), 0);
    assert!(manager.eor.rt_membership_held(peer));
    assert_no_outbound(
        &mut new,
        "the predecessor cannot release the new VPN markers",
    );
    let (afi, safi) = crate::route::RtcRibRouteKey::afi_safi();
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi,
        safi,
    });
    let released = new.try_recv().map(delivered).unwrap();
    assert_eq!(
        eor_set(&released),
        HashSet::from([(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)])
    );
    assert!(old.try_recv().is_err());
}

async fn send_rtc_eor(tx: &mpsc::Sender<RibUpdate>, peer: Ipv4Addr) {
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: peer_v4(peer),
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();
}

/// Shared setup: a VPN route tagged RT 100 from a source, and a VPN + RTC
/// peer that learned it, then dropped with a GR capability that covers VPN
/// but not SAFI 132, so its RT interest is not retained and the next
/// session starts with an empty membership. Returns the peer and the key.
async fn rtc_peer_down_without_retained_rtc(
    tx: &mpsc::Sender<RibUpdate>,
) -> (Ipv4Addr, crate::route::VpnRibRouteKey) {
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let route = make_vpn_rib_route_with_rts(Ipv4Addr::new(10, 0, 0, 1), 60, vec![rt(100)]);
    let key = route.key();
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;
    send_rtc_interest(tx, target, &[100]).await;
    send_rtc_eor(tx, target).await;
    rib_barrier(tx).await;
    let announced = out_rx
        .try_recv()
        .map(delivered)
        .expect("VPN routes for the new interest");
    assert_eq!(announced.vpn_announce.len(), 1);
    let released = out_rx
        .try_recv()
        .map(delivered)
        .expect("RT membership End-of-RIB releases the held VPN End-of-RIB");
    assert_eq!(eor_set(&released), VPN_FAMILIES.into_iter().collect());

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(target),
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    (target, key)
}

/// Stage the re-establishing session's OPEN context: the RFC 4724 Restart
/// State bit, and a GR capability that again omits SAFI 132.
async fn stage_vpn_gr_context(tx: &mpsc::Sender<RibUpdate>, peer: Ipv4Addr, restarting: bool) {
    tx.send(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(peer),
        session_id: 0,
        peer_restart_state: restarting,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([(Afi::Ipv4, Safi::MplsVpn)]),
        peer_enhanced_refresh: false,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    })
    .await
    .unwrap();
}

/// RFC 4684 §6 / RFC 4724 §4.2: a PE that re-establishes without the Restart
/// State bit (it did not restart; it is the GR helper for this session and
/// kept the routes we sent it) and without retained RT membership starts
/// empty. Its VPN End-of-RIB must wait for its RT membership End-of-RIB, or
/// it sweeps the VPN routes it kept from us before the re-advertised ones
/// arrive. RT-Constrain's own End-of-RIB is not held.
#[tokio::test]
async fn gr_helper_peer_without_retained_rtc_holds_vpn_eor_until_rtc_eor() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let (target, key) = rtc_peer_down_without_retained_rtc(&tx).await;

    stage_vpn_gr_context(&tx, target, false).await;
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    let dump = out_rx.recv().await.map(delivered).unwrap();
    assert!(dump.vpn_announce.is_empty());
    let eor = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(
        eor.end_of_rib,
        rtc_sendable(),
        "only the RT-Constrain End-of-RIB may precede the peer's RT membership"
    );
    rib_barrier(&tx).await;
    assert_no_outbound(&mut out_rx, "VPN End-of-RIB before any RT membership");

    send_rtc_interest(&tx, target, &[100]).await;
    let reannounced = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(reannounced.vpn_announce.len(), 1);
    assert_eq!(reannounced.vpn_announce[0].key(), key);
    assert_eq!(reannounced.end_of_rib, Vec::new());
    rib_barrier(&tx).await;
    assert_no_outbound(
        &mut out_rx,
        "VPN End-of-RIB before the peer's RT membership End-of-RIB",
    );

    // The release is part of handling the marker, not the cap.
    send_rtc_eor(&tx, target).await;
    rib_barrier(&tx).await;
    let released = out_rx
        .try_recv()
        .map(delivered)
        .expect("RT membership End-of-RIB releases the held VPN End-of-RIB");
    assert_eq!(eor_set(&released), VPN_FAMILIES.into_iter().collect());
    assert!(released.vpn_announce.is_empty());

    drop(tx);
    handle.await.unwrap();
}

/// RFC 4724 §4.1: a restarting PE (Restart State bit set) defers selection,
/// and with it its own RT-Constrain routes and End-of-RIB, until it has every
/// peer's End-of-RIB. Holding our VPN End-of-RIB for its RT membership would
/// stall it to the cap and then trigger the same sweep, so a restarter
/// without retained RT membership gets every End-of-RIB with the initial
/// table. VPN routes still follow its interest when it arrives.
#[tokio::test]
async fn restarting_peer_without_retained_rtc_gets_vpn_eor_immediately() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let (target, key) = rtc_peer_down_without_retained_rtc(&tx).await;

    stage_vpn_gr_context(&tx, target, true).await;
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    rib_barrier(&tx).await;
    let dump = out_rx.try_recv().map(delivered).expect("initial dump");
    assert!(dump.vpn_announce.is_empty());
    let eor = out_rx
        .try_recv()
        .map(delivered)
        .expect("a restarting peer's End-of-RIB must not wait for its RT membership");
    assert_eq!(
        eor_set(&eor),
        vpn_rtc_sendable().into_iter().collect(),
        "a restarter's VPN End-of-RIB is not held for its RT membership"
    );

    send_rtc_interest(&tx, target, &[100]).await;
    let reannounced = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(reannounced.vpn_announce.len(), 1);
    assert_eq!(reannounced.vpn_announce[0].key(), key);

    drop(tx);
    handle.await.unwrap();
}

/// A peer that never sends its RT membership End-of-RIB still receives the
/// held VPN and EVPN End-of-RIB at the 60-second cap (RFC 4684 §6 "MUST
/// limit that delay to an upper bound"). Families RT-Constrain does not
/// gate are never held.
#[tokio::test(start_paused = true)]
async fn rtc_eor_hold_releases_vpn_and_evpn_at_cap() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut sendable = vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)];
    sendable.extend(VPN_FAMILIES);
    sendable.push((Afi::Ipv4, Safi::RtConstrain));
    let mut out_rx = families_peer_up(&tx, peer_v4(target), sendable).await;
    let dump = out_rx.recv().await.map(delivered).unwrap();
    assert!(dump.rtc_announce.iter().any(|r| r.nlri.is_default()));
    let eor = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(
        eor_set(&eor),
        [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::RtConstrain)]
            .into_iter()
            .collect(),
        "unicast and RT-Constrain End-of-RIB are not held"
    );

    tokio::time::advance(Duration::from_secs(59)).await;
    rib_barrier(&tx).await;
    assert_no_outbound(&mut out_rx, "held End-of-RIB released before the cap");

    tokio::time::advance(Duration::from_secs(1)).await;
    let released = out_rx.recv().await.map(delivered).unwrap();
    let mut expected: HashSet<_> = VPN_FAMILIES.into_iter().collect();
    expected.insert((Afi::L2Vpn, Safi::Evpn));
    assert_eq!(eor_set(&released), expected);

    drop(tx);
    handle.await.unwrap();
}

/// A session reset during the hold clears it; the replacement session gets
/// its own full cap rather than inheriting the old deadline, and an
/// End-of-RIB from the old session cannot release the new one.
#[tokio::test(start_paused = true)]
async fn rtc_eor_hold_restarts_with_replacement_session() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    tokio::time::advance(Duration::from_secs(30)).await;
    tx.send(RibUpdate::PeerDown {
        peer: peer_v4(target),
        session_id: 0,
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 1,
        peer: peer_v4(target),
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vpn_rtc_sendable(),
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
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;
    // The departed session's RT membership End-of-RIB is stale.
    send_rtc_eor(&tx, target).await;

    tokio::time::advance(Duration::from_secs(59)).await;
    rib_barrier(&tx).await;
    assert_no_outbound(
        &mut out_rx,
        "the replacement session's hold must run its own full cap",
    );

    tokio::time::advance(Duration::from_secs(1)).await;
    let released = out_rx.recv().await.map(delivered).unwrap();
    assert_eq!(eor_set(&released), VPN_FAMILIES.into_iter().collect());

    drop(tx);
    handle.await.unwrap();
}

/// RFC 4684 §6 requires the delay to be bounded. A primary queue that is
/// refilled as fast as the actor drains it must not postpone the cap: once
/// it is due, only the backlog queued at that moment (at most the channel
/// capacity) runs before the held End-of-RIB is released.
#[tokio::test(start_paused = true)]
async fn rtc_eor_hold_cap_is_bounded_under_sustained_ingress() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    let released = held_eor_under_sustained_ingress(&tx, &mut out_rx).await;
    assert_eq!(eor_set(&released), VPN_FAMILIES.into_iter().collect());

    drop(tx);
    handle.await.unwrap();
}

/// The cap stays bounded when another timer is also due and draining. An
/// expired GR stale deadline is checked earlier in the actor loop and drains
/// one update per turn while it stays due; under sustained ingress it never
/// stops being due, so the RTC cutoff must be captured and consumed ahead of
/// it.
#[tokio::test(start_paused = true)]
async fn rtc_eor_hold_cap_is_bounded_while_gr_timer_is_due() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // A GR helper deadline that falls due before the cap: VPN routes from a
    // peer that went down with a 2-second restart time.
    let source = Ipv4Addr::new(10, 0, 0, 1);

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![make_vpn_rib_route_with_rts(source, 60, vec![rt(100)])],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(source),
        restart_time: 2,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    let released = held_eor_under_sustained_ingress(&tx, &mut out_rx).await;
    assert_eq!(eor_set(&released), VPN_FAMILIES.into_iter().collect());

    drop(tx);
    handle.await.unwrap();
}

/// Keep the primary queue refilled, move past the 60-second cap, and return
/// the first outbound update carrying End-of-RIB within a bounded number of
/// turns: far more than the 64-slot backlog the cutoff admits.
async fn held_eor_under_sustained_ingress(
    tx: &mpsc::Sender<RibUpdate>,
    out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> OutboundRouteUpdate {
    // Each send waits for a free slot, so a new update arrives for every
    // one the actor takes.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let feeder = tokio::spawn({
        let tx = tx.clone();
        let stop = Arc::clone(&stop);
        async move {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let (reply, _ignored) = oneshot::channel();
                if tx
                    .send(RibUpdate::QueryLocRibCount { reply })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_secs(60)).await;
    let mut released = None;
    for _ in 0..20_000 {
        if let Ok(update) = out_rx.try_recv().map(delivered)
            && !update.end_of_rib.is_empty()
        {
            released = Some(update);
            break;
        }
        tokio::task::yield_now().await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    feeder.await.unwrap();
    released.expect("the cap must fire while ingress continues")
}

/// Only an RT-Constrain End-of-Route-Refresh that closes an active refresh
/// window proves the membership complete. A stray `EoRR` (no `BoRR`) leaves the
/// hold in place; one closing a real window releases it.
#[tokio::test]
async fn stray_rtc_eorr_keeps_hold_and_window_eorr_releases_it() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;
    let rtc = (Afi::Ipv4, Safi::RtConstrain);

    tx.send(RibUpdate::EndRouteRefresh {
        peer: peer_v4(target),
        session_id: 0,
        afi: rtc.0,
        safi: rtc.1,
    })
    .await
    .unwrap();
    rib_barrier(&tx).await;
    assert_no_outbound(&mut out_rx, "a stray RT-Constrain EoRR released the hold");

    tx.send(RibUpdate::BeginRouteRefresh {
        peer: peer_v4(target),
        session_id: 0,
        afi: rtc.0,
        safi: rtc.1,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndRouteRefresh {
        peer: peer_v4(target),
        session_id: 0,
        afi: rtc.0,
        safi: rtc.1,
    })
    .await
    .unwrap();
    rib_barrier(&tx).await;
    let released = out_rx
        .try_recv()
        .map(delivered)
        .expect("an EoRR closing an RT-Constrain refresh window releases the hold");
    assert_eq!(eor_set(&released), VPN_FAMILIES.into_iter().collect());

    drop(tx);
    handle.await.unwrap();
}

/// Drain every outbound update already queued, after a barrier.
async fn drain_outbound(
    tx: &mpsc::Sender<RibUpdate>,
    out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<OutboundRouteUpdate> {
    rib_barrier(tx).await;
    let mut updates = Vec::new();
    while let Ok(update) = out_rx.try_recv().map(delivered) {
        updates.push(update);
    }
    updates
}

/// `family`'s route goes out, in an update before its End-of-RIB.
fn assert_sent_before_eor(
    updates: &[OutboundRouteUpdate],
    family: (Afi, Safi),
    carries_route: impl Fn(&OutboundRouteUpdate) -> bool,
) {
    let route = updates.iter().position(carries_route);
    let eor = updates.iter().position(|u| u.end_of_rib.contains(&family));
    assert!(
        route.is_some() && eor.is_some() && route < eor,
        "{family:?}: route in update {route:?}, End-of-RIB in update {eor:?}"
    );
}

/// While RT-Constrain selection is deferred (RFC 4724 restarting speaker),
/// received interest does not rebuild membership until the deferral is
/// released. The peer's RT-Constrain End-of-RIB that completes the deferral
/// must therefore release the held VPN and EVPN End-of-RIB only after the
/// release has rebuilt membership and emitted the routes it admits. The peer
/// shares its VPN table with an update group and holds EVPN on its own.
#[tokio::test(start_paused = true)]
async fn rtc_eor_completing_selection_deferral_sends_routes_before_eor() {
    // The selection-deferral roster binds only a stamped session.
    const SESSION: u64 = 1;
    let rtc = (Afi::Ipv4, Safi::RtConstrain);
    let target = Ipv4Addr::new(10, 0, 0, 2);
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_hours(1),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer_v4(target).into(),
                families: vec![rtc],
            }],
        });
    let handle = tokio::spawn(manager.run());

    let source = Ipv4Addr::new(10, 0, 0, 1);
    let route = make_vpn_rib_route_with_rts(source, 60, vec![rt(100)]);
    let key = route.key();
    let evpn = with_ext_communities(make_evpn_imet(source, 100), vec![rt(100)]);
    let evpn_key = evpn.key();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    evpn_routes_received_from(&tx, source, evpn).await;

    let mut families = vpn_rtc_sendable();
    families.extend(evpn_sendable());
    tx.send(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(target),
        session_id: SESSION,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([rtc]),
        peer_enhanced_refresh: false,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: SESSION,
        peer: peer_v4(target),
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: families,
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
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: SESSION,
        peer: peer_v4(target),
        announced: vec![make_rtc_rib_route(target, 100, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let gated = [VPN_FAMILIES[0], (Afi::L2Vpn, Safi::Evpn)];
    let before = drain_outbound(&tx, &mut out_rx).await;
    assert!(
        before.iter().all(|u| u.vpn_announce.is_empty()
            && u.evpn_announce.is_empty()
            && gated.iter().all(|family| !u.end_of_rib.contains(family))),
        "nothing VPN or EVPN may go out while RT-Constrain selection is deferred"
    );

    tx.send(RibUpdate::EndOfRib {
        session_id: SESSION,
        peer: peer_v4(target),
        afi: rtc.0,
        safi: rtc.1,
    })
    .await
    .unwrap();
    let after = drain_outbound(&tx, &mut out_rx).await;
    assert_sent_before_eor(&after, gated[0], |u| {
        u.vpn_announce.iter().any(|r| r.key() == key)
    });
    assert_sent_before_eor(&after, gated[1], |u| {
        u.evpn_announce.iter().any(|r| r.key() == evpn_key)
    });

    drop(tx);
    handle.await.unwrap();
}

/// A route batch admitted before the cap fell due is finished (every chunk
/// and its distribution) before the held End-of-RIB is released, so none of
/// its routes lands behind the marker.
#[tokio::test(start_paused = true)]
async fn rtc_eor_cap_waits_for_pre_cap_route_batch() {
    const ROUTES: u32 = 2_500; // several ingest chunks
    let evpn = (Afi::L2Vpn, Safi::Evpn);
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = Ipv4Addr::new(10, 0, 0, 2);
    let mut sendable = evpn_sendable();
    sendable.push((Afi::Ipv4, Safi::RtConstrain));
    let mut out_rx = families_peer_up(&tx, peer_v4(target), sendable).await;
    send_rtc_interest(&tx, target, &[100]).await;
    drain_outbound(&tx, &mut out_rx).await;

    // Queue the batch, then let the cap fall due before the actor runs.
    let src = Ipv4Addr::new(10, 0, 0, 1);

    tx.send(registering_peer_up(peer_v4(src), 0)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(src),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: (0..ROUTES)
            .map(|tag| with_ext_communities(make_evpn_imet(src, tag), vec![rt(100)]))
            .collect(),
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    tokio::time::advance(Duration::from_secs(60)).await;

    let mut announced = 0;
    loop {
        let update = fixture_update(out_rx.recv()).await;
        announced += update.evpn_announce.len();
        if update.end_of_rib.contains(&evpn) {
            break;
        }
    }
    assert_eq!(
        announced,
        usize::try_from(ROUTES).unwrap(),
        "every route of the pre-cap batch must precede the released EVPN End-of-RIB"
    );

    drop(tx);
    handle.await.unwrap();
}

/// The shared timer fires late for the earlier of two RFC 4684 §6 holds,
/// past the later one, while the later peer's RT-Constrain End-of-RIB is
/// still queued: only the due hold expires, so that End-of-RIB releases the
/// later hold in its own turn. Red proof: expiring every hold up to `now`
/// sends the later peer's VPN End-of-RIB at the earlier cap.
#[tokio::test(start_paused = true)]
async fn rtc_eor_hold_later_cap_waits_for_its_own_turn() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let up = |manager: &mut RibManager, address: Ipv4Addr| {
        let (tx, rx) = mpsc::channel(64);
        let mut up = super::lifecycle::test_peer_up(peer_v4(address), 0, tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = VPN_FAMILIES.to_vec();
            sendable_families.push((Afi::Ipv4, Safi::RtConstrain));
        }
        manager.handle_update(up);
        rx
    };
    let vpn_eor = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        std::iter::from_fn(|| rx.try_recv().map(delivered).ok()).any(|update| {
            update
                .end_of_rib
                .iter()
                .any(|family| VPN_FAMILIES.contains(family))
        })
    };
    let earlier = Ipv4Addr::new(10, 0, 0, 2);
    let later = Ipv4Addr::new(10, 0, 0, 3);
    let mut earlier_rx = up(&mut manager, earlier);
    let first = manager.next_eor_hold_deadline().expect("the earlier hold");
    tokio::time::advance(Duration::from_secs(10)).await;
    let mut later_rx = up(&mut manager, later);
    assert!(!vpn_eor(&mut earlier_rx));
    assert!(!vpn_eor(&mut later_rx));
    tokio::time::advance(crate::manager::RTC_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(first);
    assert!(vpn_eor(&mut earlier_rx), "the due hold expires");
    assert!(
        !vpn_eor(&mut later_rx),
        "the later hold waits for its own turn"
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(later),
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    });
    assert!(
        vpn_eor(&mut later_rx),
        "its RT-Constrain End-of-RIB releases it"
    );
}

fn vpn_rt_edit_policy(
    add: Vec<rustbgpd_wire::ExtendedCommunity>,
    remove: Vec<rustbgpd_wire::ExtendedCommunity>,
) -> rustbgpd_policy::PolicyChain {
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
                extended_communities_add: add,
                extended_communities_remove: remove,
                ..rustbgpd_policy::RouteModifications::default()
            },
        }],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }])
}

async fn vpn_rr_client_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    export_policy: rustbgpd_policy::PolicyChain,
    rtc: bool,
    add_path_send: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer, 0, out_tx);
    if let RibUpdate::PeerUp {
        route_reflector_client,
        sendable_families,
        add_path_send_families,
        export_policy: peer_export,
        ..
    } = &mut up
    {
        *route_reflector_client = true;
        *sendable_families = if rtc {
            vpn_rtc_sendable()
        } else {
            VPN_FAMILIES.to_vec()
        };
        if add_path_send {
            // Negotiating Add-Path send on IPv4 unicast disqualifies the peer
            // from update-group membership while keeping VPNv4 on the private
            // single-best export and explain ladder.
            *add_path_send_families = vec![((Afi::Ipv4, Safi::Unicast), 4)];
        }
        *peer_export = Some(export_policy);
    }
    tx.send(up).await.unwrap();
    out_rx
}

async fn vpn_rtc_rr_client_up(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    export_policy: rustbgpd_policy::PolicyChain,
    add_path_send: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    vpn_rr_client_up(tx, peer, export_policy, true, add_path_send).await
}

async fn send_rtc_interest_and_eor(
    tx: &mpsc::Sender<RibUpdate>,
    peer_ip: Ipv4Addr,
    local_admins: &[u16],
) {
    send_rtc_interest(tx, peer_ip, local_admins).await;
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: peer_v4(peer_ip),
        afi: Afi::Ipv4,
        safi: Safi::RtConstrain,
    })
    .await
    .unwrap();
}

async fn request_vpnv4_route_refresh(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<VpnRibRoute> {
    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();
    let mut replayed = Vec::new();
    loop {
        let update = fixture_update(rx.recv()).await;
        replayed.extend(update.vpn_announce.iter().cloned());
        if update.end_of_rib.contains(&(Afi::Ipv4, Safi::MplsVpn)) {
            return replayed;
        }
    }
}

async fn query_peer_group_label(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> String {
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup { peer, reply })
        .await
        .unwrap();
    rx.await.unwrap()
}

async fn query_vpn_advertised_for(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
) -> Vec<(String, PeerId)> {
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::TestQueryVpnAdvertised { peer, reply })
        .await
        .unwrap();
    rx.await.unwrap()
}

/// Parity test: an export policy that adds RT200 to a route received with only
/// RT100 must NOT cause a grouped RTC peer (membership RT200) to receive the
/// route; both grouped and private (Add-Path send) peers withhold it and
/// explain reports `rt_membership_miss` for both.
#[tokio::test]
async fn rtc_grouped_and_private_parity_when_export_policy_adds_rt() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let grouped_ip = Ipv4Addr::new(10, 0, 0, 2);
    let private_ip = Ipv4Addr::new(10, 0, 0, 3);
    let src = peer_v4(src_ip);
    let grouped = peer_v4(grouped_ip);
    let private = peer_v4(private_ip);

    // Source RR client.
    let _src_rx = vpn_rtc_rr_client_up(&tx, src, vpn_rt_edit_policy(vec![], vec![]), false).await;
    let add_rt200 = vpn_rt_edit_policy(vec![rt(200)], vec![]);
    let mut grouped_rx = vpn_rtc_rr_client_up(&tx, grouped, add_rt200.clone(), false).await;
    let mut private_rx = vpn_rtc_rr_client_up(&tx, private, add_rt200, true).await;
    drain_strict_vpn_rtc_initial_dump(&mut grouped_rx).await;
    drain_strict_vpn_rtc_initial_dump(&mut private_rx).await;

    assert!(
        query_peer_group_label(&tx, grouped)
            .await
            .starts_with("group:"),
        "peer A must be grouped"
    );
    assert!(
        !query_peer_group_label(&tx, private)
            .await
            .starts_with("group:"),
        "peer B (Add-Path send) must be private"
    );

    send_rtc_interest_and_eor(&tx, grouped_ip, &[200]).await;
    send_rtc_interest_and_eor(&tx, private_ip, &[200]).await;
    drain_outbound(&tx, &mut grouped_rx).await;
    drain_outbound(&tx, &mut private_rx).await;

    let route = make_vpn_rib_route_with_rts(src_ip, 10, vec![rt(100)]);
    let rd = route.nlri.route_distinguisher;
    let inner = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 10, 0), 24));
    let route_key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: src,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    // Sync via explain queries: both peers must withhold and report rt_membership_miss.
    for (label, peer) in [("grouped", grouped), ("private", private)] {
        let exp = query_explain_advertised_vpn_route(&tx, peer, inner, rd).await;
        assert_eq!(
            exp.decision,
            crate::update::ExplainDecision::Deny,
            "{label}"
        );
        assert_eq!(
            exp.reasons.first().map(|r| r.code),
            Some("rt_membership_miss"),
            "{label}"
        );
        assert!(
            query_vpn_advertised_for(&tx, peer).await.is_empty(),
            "{label}"
        );
    }
    assert!(grouped_rx.try_recv().is_err(), "grouped: no wire announce");
    assert!(private_rx.try_recv().is_err(), "private: no wire announce");

    // ROUTE-REFRESH must also respect pre-policy RTs and withhold the route
    // for both grouped and private peers.
    assert!(
        request_vpnv4_route_refresh(&tx, grouped, &mut grouped_rx)
            .await
            .is_empty(),
        "grouped ROUTE-REFRESH must withhold route"
    );
    assert!(
        request_vpnv4_route_refresh(&tx, private, &mut private_rx)
            .await
            .is_empty(),
        "private ROUTE-REFRESH must withhold route"
    );

    // Adding RT100 interest admits the route for both peers, carrying the
    // policy-added RT200 on the wire.
    send_rtc_interest(&tx, grouped_ip, &[100]).await;
    let g_up = fixture_update(grouped_rx.recv()).await;
    assert_eq!(g_up.vpn_announce.len(), 1);
    assert_eq!(g_up.vpn_announce[0].nlri.key(), route_key.nlri_key);
    assert!(
        g_up.vpn_announce[0]
            .extended_communities()
            .contains(&rt(200))
    );
    // Drain the RR-reflected RTC route from `grouped` on `private_rx` first.
    let reflected_rtc = fixture_update(private_rx.recv()).await;
    assert_eq!(reflected_rtc.rtc_announce.len(), 1);
    assert!(reflected_rtc.vpn_announce.is_empty());

    send_rtc_interest(&tx, private_ip, &[100]).await;
    let p_up = fixture_update(private_rx.recv()).await;
    assert_eq!(p_up.vpn_announce.len(), 1);
    assert_eq!(p_up.vpn_announce[0].nlri.key(), route_key.nlri_key);
    assert!(
        p_up.vpn_announce[0]
            .extended_communities()
            .contains(&rt(200))
    );

    drop(tx);
    handle.await.unwrap();
}

/// Mirror test: an export policy that strips RT200 from a route received with
/// RT200 must still deliver the route to both grouped and private RTC peers
/// whose membership covers RT200.
#[tokio::test]
async fn rtc_grouped_and_private_parity_when_export_policy_strips_rt() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let grouped_ip = Ipv4Addr::new(10, 0, 0, 2);
    let private_ip = Ipv4Addr::new(10, 0, 0, 3);
    let src = peer_v4(src_ip);
    let grouped = peer_v4(grouped_ip);
    let private = peer_v4(private_ip);

    let _src_rx = vpn_rtc_rr_client_up(&tx, src, vpn_rt_edit_policy(vec![], vec![]), false).await;
    let strip_rt200 = vpn_rt_edit_policy(vec![], vec![rt(200)]);
    let mut grouped_rx = vpn_rtc_rr_client_up(&tx, grouped, strip_rt200.clone(), false).await;
    let mut private_rx = vpn_rtc_rr_client_up(&tx, private, strip_rt200, true).await;
    drain_strict_vpn_rtc_initial_dump(&mut grouped_rx).await;
    drain_strict_vpn_rtc_initial_dump(&mut private_rx).await;

    assert!(
        query_peer_group_label(&tx, grouped)
            .await
            .starts_with("group:")
    );
    assert!(
        !query_peer_group_label(&tx, private)
            .await
            .starts_with("group:")
    );

    send_rtc_interest_and_eor(&tx, grouped_ip, &[200]).await;
    send_rtc_interest_and_eor(&tx, private_ip, &[200]).await;
    drain_outbound(&tx, &mut grouped_rx).await;
    drain_outbound(&tx, &mut private_rx).await;

    let route = make_vpn_rib_route_with_rts(src_ip, 11, vec![rt(200)]);
    let rd = route.nlri.route_distinguisher;
    let inner = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 11, 0), 24));
    let route_key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: src,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let g_up = fixture_update(grouped_rx.recv()).await;
    let p_up = fixture_update(private_rx.recv()).await;
    assert_eq!(g_up.vpn_announce.len(), 1);
    assert_eq!(g_up.vpn_announce[0].nlri.key(), route_key.nlri_key);
    assert_eq!(g_up.vpn_announce[0].extended_communities(), []);
    assert_eq!(p_up.vpn_announce.len(), 1);
    assert_eq!(p_up.vpn_announce[0].nlri.key(), route_key.nlri_key);
    assert_eq!(p_up.vpn_announce[0].extended_communities(), []);

    assert_eq!(query_vpn_advertised_for(&tx, grouped).await.len(), 1);
    assert_eq!(query_vpn_advertised_for(&tx, private).await.len(), 1);
    let exp_grouped = query_explain_advertised_vpn_route(&tx, grouped, inner, rd).await;
    let exp_private = query_explain_advertised_vpn_route(&tx, private, inner, rd).await;
    for (label, exp) in [("grouped", &exp_grouped), ("private", &exp_private)] {
        assert_eq!(
            exp.decision,
            crate::update::ExplainDecision::Advertise,
            "{label}: explain must report Advertise"
        );
        assert!(
            exp.gates
                .iter()
                .any(|step| step.gate == "adj_rib_out" && step.code == "already_advertised"),
            "{label}: explain advertised view must see the stripped-RT route as already_advertised: {:?}",
            exp.gates
        );
    }

    // ROUTE-REFRESH must replay the stripped-RT route for both grouped and private peers.
    for (label, peer, peer_rx) in [
        ("grouped", grouped, &mut grouped_rx),
        ("private", private, &mut private_rx),
    ] {
        let replayed = request_vpnv4_route_refresh(&tx, peer, peer_rx).await;
        assert_eq!(replayed.len(), 1, "{label}: refresh must replay route");
        assert_eq!(replayed[0].nlri.key(), route_key.nlri_key);
        assert_eq!(replayed[0].extended_communities(), []);
    }

    drop(tx);
    handle.await.unwrap();
}

/// Regroup invariance: moving an RTC peer between grouped and private via
/// slow-peer isolation (under both RT-adding and RT-stripping policies) must
/// not change its advertised set or produce spurious wire churn.
#[tokio::test]
async fn rtc_regroup_slow_peer_isolation_keeps_advertised_set_invariant() {
    for (case, policy, route_rt, expect_advertised) in [
        (
            "add_rt200",
            vpn_rt_edit_policy(vec![rt(200)], vec![]),
            rt(100),
            false,
        ),
        (
            "strip_rt200",
            vpn_rt_edit_policy(vec![], vec![rt(200)]),
            rt(200),
            true,
        ),
    ] {
        let (tx, rx) = mpsc::channel(64);
        let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
        let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
        let handle = tokio::spawn(manager.run());

        let src_ip = Ipv4Addr::new(10, 0, 0, 1);
        let peer_ip = Ipv4Addr::new(10, 0, 0, 2);
        let src = peer_v4(src_ip);
        let peer = peer_v4(peer_ip);

        let _src_rx =
            vpn_rtc_rr_client_up(&tx, src, vpn_rt_edit_policy(vec![], vec![]), false).await;
        let mut peer_rx = vpn_rtc_rr_client_up(&tx, peer, policy, false).await;
        drain_strict_vpn_rtc_initial_dump(&mut peer_rx).await;
        assert!(
            query_peer_group_label(&tx, peer)
                .await
                .starts_with("group:")
        );

        send_rtc_interest(&tx, peer_ip, &[200]).await;
        drain_outbound(&tx, &mut peer_rx).await;

        let route = make_vpn_rib_route_with_rts(src_ip, 12, vec![route_rt]);
        tx.send(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: src,
            announced: vec![route],
            withdrawn: vec![],
        })
        .await
        .unwrap();
        let before = query_vpn_advertised_for(&tx, peer).await;
        assert_eq!(
            before.len(),
            usize::from(expect_advertised),
            "{case}: initial"
        );
        drain_outbound(&tx, &mut peer_rx).await;

        // Isolate as slow peer (grouped -> private).
        tx.send(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: true,
        })
        .await
        .unwrap();
        assert_eq!(query_peer_group_label(&tx, peer).await, "slow_peer");
        let isolated = query_vpn_advertised_for(&tx, peer).await;
        assert_eq!(
            isolated, before,
            "{case}: slow-peer isolation must preserve advertised set"
        );
        assert!(
            peer_rx.try_recv().is_err(),
            "{case}: slow-peer isolation must emit no spurious VPN churn"
        );

        // Regroup back (private -> grouped).
        tx.send(RibUpdate::PeerSlowState {
            peer,
            session_id: 0,
            slow: false,
        })
        .await
        .unwrap();
        assert!(
            query_peer_group_label(&tx, peer)
                .await
                .starts_with("group:")
        );
        let regrouped = query_vpn_advertised_for(&tx, peer).await;
        assert_eq!(
            regrouped, before,
            "{case}: regrouping must preserve advertised set"
        );
        assert!(
            peer_rx.try_recv().is_err(),
            "{case}: regrouping must emit no spurious VPN churn"
        );

        drop(tx);
        handle.await.unwrap();
    }
}

/// Live pre-policy RT change under a stripping policy (equality-skip edge
/// case): export policy strips both RT100 and RT200 so the post-policy route is
/// identical before and after the received RT changes. Grouped RTC members
/// whose interest flips must still receive the announce and withdrawal, while
/// members whose visibility did not change receive no duplicate wire update.
#[tokio::test]
async fn rtc_prepolicy_rt_change_under_stripping_policy_reaches_grouped_members() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let (src_ip, g200_ip, gboth_ip, p200_ip, non_rtc_ip) = (
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(10, 0, 0, 3),
        Ipv4Addr::new(10, 0, 0, 4),
        Ipv4Addr::new(10, 0, 0, 5),
    );
    let (src, g200, gboth, p200, non_rtc) = (
        peer_v4(src_ip),
        peer_v4(g200_ip),
        peer_v4(gboth_ip),
        peer_v4(p200_ip),
        peer_v4(non_rtc_ip),
    );
    let _src_rx = vpn_rtc_rr_client_up(&tx, src, vpn_rt_edit_policy(vec![], vec![]), false).await;
    let strip_both = vpn_rt_edit_policy(vec![], vec![rt(100), rt(200)]);
    let mut g200_rx = vpn_rtc_rr_client_up(&tx, g200, strip_both.clone(), false).await;
    let mut gboth_rx = vpn_rtc_rr_client_up(&tx, gboth, strip_both.clone(), false).await;
    let mut p200_rx = vpn_rtc_rr_client_up(&tx, p200, strip_both.clone(), true).await;
    let mut non_rtc_rx = vpn_rr_client_up(&tx, non_rtc, strip_both, false, false).await;
    drain_strict_vpn_rtc_initial_dump(&mut g200_rx).await;
    drain_strict_vpn_rtc_initial_dump(&mut gboth_rx).await;
    drain_strict_vpn_rtc_initial_dump(&mut p200_rx).await;
    drain_outbound(&tx, &mut non_rtc_rx).await;

    let gid = query_peer_group_label(&tx, g200).await;
    assert!(gid.starts_with("group:"));
    assert_eq!(query_peer_group_label(&tx, gboth).await, gid);
    assert!(
        !query_peer_group_label(&tx, p200)
            .await
            .starts_with("group:")
    );
    assert!(
        query_peer_group_label(&tx, non_rtc)
            .await
            .starts_with("group:")
    );

    send_rtc_interest(&tx, g200_ip, &[200]).await;
    send_rtc_interest(&tx, gboth_ip, &[100, 200]).await;
    send_rtc_interest(&tx, p200_ip, &[200]).await;
    drain_outbound(&tx, &mut g200_rx).await;
    drain_outbound(&tx, &mut gboth_rx).await;
    drain_outbound(&tx, &mut p200_rx).await;

    let inject = |route: VpnRibRoute| {
        let tx = tx.clone();
        async move {
            tx.send(RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer: src,
                announced: vec![route],
                withdrawn: vec![],
            })
            .await
            .unwrap();
        }
    };

    // 1. Inject with RT100: gboth and non_rtc receive it; g200/p200 withhold.
    let route_100 = make_vpn_rib_route_with_rts(src_ip, 13, vec![rt(100)]);
    let key = route_100.key();
    inject(route_100.clone()).await;
    for rx in [&mut gboth_rx, &mut non_rtc_rx] {
        let init = fixture_update(rx.recv()).await;
        assert_eq!(init.vpn_announce.len(), 1);
        assert_eq!(init.vpn_announce[0].extended_communities(), []);
    }
    assert_eq!(query_vpn_advertised_for(&tx, g200).await.len(), 0);
    assert_eq!(query_vpn_advertised_for(&tx, p200).await.len(), 0);
    assert!(g200_rx.try_recv().is_err() && p200_rx.try_recv().is_err());

    // 2. Replace with RT200 (post-policy route is identical: empty ECs).
    inject(make_vpn_rib_route_with_rts(src_ip, 13, vec![rt(200)])).await;
    for rx in [&mut g200_rx, &mut p200_rx] {
        let ann = fixture_update(rx.recv()).await;
        assert_eq!(ann.vpn_announce.len(), 1);
        assert_eq!(ann.vpn_announce[0].nlri.key(), key.nlri_key);
    }
    assert_eq!(query_vpn_advertised_for(&tx, g200).await.len(), 1);
    assert_eq!(query_vpn_advertised_for(&tx, gboth).await.len(), 1);
    assert_eq!(query_vpn_advertised_for(&tx, non_rtc).await.len(), 1);
    assert!(gboth_rx.try_recv().is_err() && non_rtc_rx.try_recv().is_err());

    // 3. Replace back with RT100 (post-policy still identical: empty ECs).
    inject(route_100).await;
    let (g_wd, p_wd) = (
        fixture_update(g200_rx.recv()).await,
        fixture_update(p200_rx.recv()).await,
    );
    assert!(g_wd.vpn_announce.is_empty() && p_wd.vpn_announce.is_empty());
    assert_eq!(g_wd.vpn_withdraw, vec![key.clone()]);
    assert_eq!(p_wd.vpn_withdraw.len(), 1);
    assert_eq!(p_wd.vpn_withdraw[0].nlri_key, key.nlri_key);
    assert_eq!(query_vpn_advertised_for(&tx, g200).await.len(), 0);
    assert_eq!(query_vpn_advertised_for(&tx, gboth).await.len(), 1);
    assert_eq!(query_vpn_advertised_for(&tx, non_rtc).await.len(), 1);
    assert!(gboth_rx.try_recv().is_err() && non_rtc_rx.try_recv().is_err());

    drop(tx);
    handle.await.unwrap();
}

fn rtc_next_hop_policy(action: rustbgpd_policy::NextHopAction) -> rustbgpd_policy::PolicyChain {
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
                set_next_hop: Some(action),
                ..rustbgpd_policy::RouteModifications::default()
            },
        }],
        default_action: rustbgpd_policy::PolicyAction::Permit,
    }])
}

async fn rtc_rr_client_up_with_export(
    tx: &mpsc::Sender<RibUpdate>,
    addr: Ipv4Addr,
    export_policy: rustbgpd_policy::PolicyChain,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, mut out_rx) = mpsc::channel(16);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: peer_v4(addr),
        peer_asn: 65001,
        peer_router_id: addr,
        outbound_tx: out_tx,
        export_policy: Some(export_policy),
        sendable_families: rtc_sendable(),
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
    drain_rtc_initial_dump(&mut out_rx).await;
    out_rx
}

/// On RTC export, an explicit `set_next_hop = <ip>` still rewrites the
/// advertised route's next hop, while `set_next_hop = self` is ignored by the
/// shared `applies_to` predicate and leaves the original next hop intact.
#[tokio::test]
async fn rtc_export_policy_applies_explicit_next_hop_and_ignores_self() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let mut source_rx = rtc_peer_up(&tx, source, false, true).await;
    drain_rtc_initial_dump(&mut source_rx).await;

    let override_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let mut explicit_rx = rtc_rr_client_up_with_export(
        &tx,
        Ipv4Addr::new(10, 0, 0, 2),
        rtc_next_hop_policy(rustbgpd_policy::NextHopAction::Specific(override_ip)),
    )
    .await;
    let mut self_rx = rtc_rr_client_up_with_export(
        &tx,
        Ipv4Addr::new(10, 0, 0, 3),
        rtc_next_hop_policy(rustbgpd_policy::NextHopAction::Self_),
    )
    .await;

    let route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let explicit_update = explicit_rx.recv().await.map(delivered).unwrap();
    assert_eq!(explicit_update.rtc_announce.len(), 1);
    assert_eq!(explicit_update.rtc_announce[0].next_hop, override_ip);

    let self_update = self_rx.recv().await.map(delivered).unwrap();
    assert_eq!(self_update.rtc_announce.len(), 1);
    assert_eq!(
        self_update.rtc_announce[0].next_hop,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
    );

    drop(tx);
    handle.await.unwrap();
}

const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);

fn set_gr_context(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    restarting: bool,
    families: &[(Afi, Safi)],
) {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: restarting,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(families.to_vec()),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
}

fn peer_up_direct(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    supersedes: Option<u64>,
    is_ebgp: bool,
    route_reflector_client: bool,
    families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: supersedes.and_then(std::num::NonZeroU64::new),
        per_client_best: false,
        interpret_rfc1997: true,
        session_id,
        peer,
        peer_asn: 65000,
        peer_router_id: match peer.addr() {
            IpAddr::V4(addr) => addr,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        },
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: families,
        is_ebgp,
        route_reflector_client,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    out_rx
}

fn drain_updates(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    let mut updates = Vec::new();
    while let Ok(update) = out_rx.try_recv() {
        updates.push(delivered(update));
    }
    updates
}

fn has_evpn_route(updates: &[OutboundRouteUpdate], key: &rustbgpd_wire::EvpnRouteKey) -> bool {
    updates
        .iter()
        .flat_map(|update| update.evpn_announce.iter())
        .any(|route| route.key() == *key)
}

fn has_evpn_withdraw(updates: &[OutboundRouteUpdate], key: &rustbgpd_wire::EvpnRouteKey) -> bool {
    updates
        .iter()
        .flat_map(|update| update.evpn_withdraw.iter())
        .any(|withdrawn| withdrawn == key)
}

#[expect(
    clippy::too_many_lines,
    reason = "one case covers the received-route and marker checks for a role transition"
)]
fn role_change_while_evpn_deferred(old: bool, new: bool) {
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let target_ip = Ipv4Addr::new(10, 0, 0, 2);
    let waiter_ip = Ipv4Addr::new(10, 0, 0, 9);
    let source = peer_v4(source_ip);
    let target = peer_v4(target_ip);
    let waiter = peer_v4(waiter_ip);

    let (_tx, query_rx) = mpsc::channel(16);
    let mut manager = RibManager::new(
        query_rx,
        dummy_query_rx(),
        None,
        cluster_id,
        BgpMetrics::new(),
    )
    .with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_hours(1),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![EVPN],
        }],
    });

    set_gr_context(&mut manager, source, 11, false, &[EVPN]);
    let _source_rx = peer_up_direct(&mut manager, source, 11, None, false, old, vec![EVPN]);
    let route = with_ext_communities(make_evpn_imet(source_ip, 100), vec![rt(100)]);
    let key = route.key();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 11,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![route],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    set_gr_context(&mut manager, target, 21, false, &[EVPN, RTC]);
    let mut target_rx = peer_up_direct(
        &mut manager,
        target,
        21,
        None,
        false,
        false,
        vec![EVPN, RTC],
    );
    let _initial = drain_updates(&mut target_rx);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: target,
        session_id: 21,
        announced: vec![make_rtc_rib_route(target_ip, 100, 100)],
        withdrawn: vec![],
    });
    manager.handle_update(RibUpdate::EndOfRib {
        peer: target,
        session_id: 21,
        afi: RTC.0,
        safi: RTC.1,
    });
    drain_route_chunks(&mut manager);
    let baseline = drain_updates(&mut target_rx);
    assert_eq!(
        has_evpn_route(&baseline, &key),
        old,
        "initial reflection follows the old source role {old}"
    );
    assert!(
        !has_evpn_withdraw(&baseline, &key),
        "the initial table must not withdraw the EVPN route"
    );

    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: source,
        session_id: 11,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![EVPN],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    drain_route_chunks(&mut manager);
    let _ = drain_updates(&mut target_rx);

    set_gr_context(&mut manager, waiter, 77, false, &[EVPN]);
    let _waiter_rx = peer_up_direct(&mut manager, waiter, 77, None, false, false, vec![EVPN]);
    assert!(
        manager.selection_deferred(EVPN),
        "the waiter's session arms the EVPN selection gate"
    );

    set_gr_context(&mut manager, source, 12, true, &[EVPN]);
    let _source2_rx = peer_up_direct(&mut manager, source, 12, Some(11), false, new, vec![EVPN]);
    drain_route_chunks(&mut manager);
    let held = drain_updates(&mut target_rx);
    assert!(
        !has_evpn_route(&held, &key) && !has_evpn_withdraw(&held, &key),
        "EVPN changes must wait for the deferred selection release"
    );

    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 77,
        afi: EVPN.0,
        safi: EVPN.1,
    });
    assert!(
        !manager.selection_deferred(EVPN),
        "the waiter releases EVPN"
    );
    drain_route_chunks(&mut manager);
    for _ in 0..64 {
        manager.resync_dirty_peers_bounded();
    }
    let released = drain_updates(&mut target_rx);
    let expected_announce = !old && new;
    let expected_withdraw = old && !new;
    assert_eq!(
        has_evpn_route(&released, &key),
        expected_announce,
        "released reflection follows the new source role {old}->{new}"
    );
    assert_eq!(
        has_evpn_withdraw(&released, &key),
        expected_withdraw,
        "released reflection withdraws the old role's row {old}->{new}"
    );
    assert!(
        released
            .iter()
            .flat_map(|update| update.evpn_announce.iter())
            .all(|route| route.key() == key),
        "no unrelated EVPN announcements after release"
    );
}

#[test]
fn evpn_rr_role_change_waits_for_selection_deferral_release() {
    for (old, new) in [(true, false), (false, true), (true, true), (false, false)] {
        role_change_while_evpn_deferred(old, new);
    }
}

fn rtc_deferral_evpn_marker(grouped: bool) {
    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let target_ip = Ipv4Addr::new(10, 0, 0, 2);
    let source = peer_v4(source_ip);
    let target = peer_v4(target_ip);
    let (_tx, query_rx) = mpsc::channel(16);
    let mut manager = RibManager::new(
        query_rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_hours(1),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: target.into(),
            families: vec![RTC],
        }],
    });

    set_gr_context(&mut manager, source, 1, false, &[EVPN]);
    let _source_rx = peer_up_direct(&mut manager, source, 1, None, false, true, vec![EVPN]);
    let route = with_ext_communities(make_evpn_imet(source_ip, 100), vec![rt(100)]);
    let key = route.key();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 1,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![route],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    let mut families = if grouped {
        vpn_rtc_sendable()
    } else {
        vec![EVPN, RTC]
    };
    if grouped {
        families.push(EVPN);
    }
    set_gr_context(&mut manager, target, 2, false, &families);
    let mut target_rx = peer_up_direct(&mut manager, target, 2, None, false, false, families);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: target,
        session_id: 2,
        announced: vec![make_rtc_rib_route(target_ip, 100, 100)],
        withdrawn: vec![],
    });
    let before = drain_updates(&mut target_rx);
    assert!(
        before
            .iter()
            .all(|update| update.evpn_announce.is_empty() && !update.end_of_rib.contains(&EVPN)),
        "EVPN payload and marker wait while RT-Constrain selection is deferred"
    );

    manager.handle_update(RibUpdate::EndOfRib {
        peer: target,
        session_id: 2,
        afi: RTC.0,
        safi: RTC.1,
    });
    drain_route_chunks(&mut manager);
    for _ in 0..64 {
        manager.resync_dirty_peers_bounded();
    }
    let after = drain_updates(&mut target_rx);
    let announced_at = after
        .iter()
        .position(|update| has_evpn_route(std::slice::from_ref(update), &key));
    let eor_at = after
        .iter()
        .position(|update| update.end_of_rib.contains(&EVPN));
    assert!(
        announced_at.is_some(),
        "released RT membership admits the EVPN route (grouped={grouped})"
    );
    assert!(
        eor_at.is_some(),
        "the RT-Constrain EoR releases the EVPN marker (grouped={grouped})"
    );
    assert!(
        announced_at < eor_at,
        "the EVPN route (update {announced_at:?}) must precede its marker (update {eor_at:?})"
    );
}

#[test]
fn evpn_rtc_deferral_release_sends_evpn_before_its_marker() {
    for grouped in [false, true] {
        rtc_deferral_evpn_marker(grouped);
    }
}

#[test]
fn evpn_rtc_membership_change_during_evpn_hold_restages_prearmed_grouped_peer() {
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    let source_ip = Ipv4Addr::new(10, 0, 0, 1);
    let target_ip = Ipv4Addr::new(10, 0, 0, 2);
    let waiter_ip = Ipv4Addr::new(10, 0, 0, 9);
    let source = peer_v4(source_ip);
    let target = peer_v4(target_ip);
    let waiter = peer_v4(waiter_ip);
    let (_tx, query_rx) = mpsc::channel(16);
    let mut manager = RibManager::new(
        query_rx,
        dummy_query_rx(),
        None,
        cluster_id,
        BgpMetrics::new(),
    )
    .with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_hours(1),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![EVPN],
        }],
    });

    set_gr_context(&mut manager, source, 11, false, &[EVPN]);
    let _source_rx = peer_up_direct(&mut manager, source, 11, None, false, true, vec![EVPN]);
    let route_a = with_ext_communities(make_evpn_imet(source_ip, 100), vec![rt(100)]);
    let route_b = with_ext_communities(make_evpn_imet(source_ip, 200), vec![rt(200)]);
    let (key_a, key_b) = (route_a.key(), route_b.key());
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 11,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![route_a, route_b],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    let mut families = vpn_rtc_sendable();
    families.push(EVPN);
    set_gr_context(&mut manager, target, 21, false, &families);
    let mut target_rx = peer_up_direct(&mut manager, target, 21, None, false, false, families);
    let _initial = drain_updates(&mut target_rx);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: target,
        session_id: 21,
        announced: vec![make_rtc_rib_route(target_ip, 100, 100)],
        withdrawn: vec![],
    });
    manager.handle_update(RibUpdate::EndOfRib {
        peer: target,
        session_id: 21,
        afi: RTC.0,
        safi: RTC.1,
    });
    let before_hold = drain_updates(&mut target_rx);
    assert!(has_evpn_route(&before_hold, &key_a));
    assert!(!has_evpn_route(&before_hold, &key_b));
    assert!(!manager.dirty_peers.contains(&target));
    assert!(manager.vpn_grouped_member_of(target).is_some());
    assert!(manager.evpn_grouped_member_of(target).is_none());

    set_gr_context(&mut manager, waiter, 77, false, &[EVPN]);
    let _waiter_rx = peer_up_direct(&mut manager, waiter, 77, None, false, false, vec![EVPN]);
    assert!(manager.selection_deferred(EVPN));

    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: target,
        session_id: 21,
        announced: vec![make_rtc_rib_route(target_ip, 200, 100)],
        withdrawn: vec![make_rtc_rib_route(target_ip, 100, 100).key()],
    });
    let held = drain_updates(&mut target_rx);
    assert!(
        !has_evpn_route(&held, &key_a)
            && !has_evpn_route(&held, &key_b)
            && !has_evpn_withdraw(&held, &key_a),
        "membership-driven EVPN changes wait for the selection hold"
    );

    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 77,
        afi: EVPN.0,
        safi: EVPN.1,
    });
    assert!(!manager.selection_deferred(EVPN));
    for _ in 0..64 {
        manager.resync_dirty_peers_bounded();
    }
    let after = drain_updates(&mut target_rx);
    assert!(
        has_evpn_withdraw(&after, &key_a),
        "old RT100 route must be withdrawn after release"
    );
    assert!(
        has_evpn_route(&after, &key_b),
        "new RT200 route must be announced after release"
    );
}
