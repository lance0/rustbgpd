use super::*;
use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::test_support::peer_v4;

fn make_llgr_vpn6_route(peer: Ipv4Addr, segment: u16, local_pref: u32) -> VpnRibRoute {
    let mut route = make_vpn6_rib_route_with_rts(peer, segment, vec![]);
    AttrSet::edit(&mut route.attributes, |attributes| {
        attributes.retain(|attribute| !matches!(attribute, PathAttribute::LocalPref(_)));
        attributes.push(PathAttribute::LocalPref(local_pref));
    });
    route
}

/// Bring up an iBGP route-reflector client negotiating `sendable`, for
/// observing typed-family re-exports.
async fn llgr_target_peer_up(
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

/// GR-timer expiry with IPv6/MPLS-VPN LLGR negotiated promotes GR-stale `VPNv6`
/// routes to LLGR-stale: flag flip, locally-injected `LLGR_STALE` community,
/// and a preference change — an LLGR-stale candidate loses to a
/// GR-stale one regardless of `LOCAL_PREF` (RFC 9494 §4.3).
#[tokio::test]
async fn vpn_llgr_gr_timer_promotes_to_llgr_stale() {
    tokio::time::pause();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer_a = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer_a, 0)).await.unwrap();
    let peer_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    tx.send(registering_peer_up(peer_b, 0)).await.unwrap();
    // Same key from both peers; A wins the LOCAL_PREF tiebreak.
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_a,
        announced: vec![make_llgr_vpn6_route(Ipv4Addr::new(10, 0, 0, 1), 31, 200)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_b,
        announced: vec![make_llgr_vpn6_route(Ipv4Addr::new(10, 0, 0, 3), 31, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::Ipv6, Safi::MplsVpn)];
    tx.send(gr_with_llgr(
        peer_a,
        2,
        family.clone(),
        family.clone(),
        3600,
    ))
    .await
    .unwrap();
    tx.send(gr_with_llgr(peer_b, 10, family.clone(), family, 3600))
        .await
        .unwrap();

    let best = query_vpn_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].afi_safi(), (Afi::Ipv6, Safi::MplsVpn));
    assert_eq!(best[0].peer, peer_a, "both GR-stale: LOCAL_PREF tiebreak");
    assert!(best[0].is_stale);
    assert!(!best[0].status.is_llgr_stale());

    // Past A's GR timer only: A is promoted to LLGR-stale and now ranks
    // BELOW B's GR-stale route despite the higher LOCAL_PREF.
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let best = query_vpn_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_b, "GR-stale must outrank LLGR-stale");
    assert!(best[0].is_stale);

    // Past B's GR timer too: both LLGR-stale, the LOCAL_PREF tiebreak
    // re-applies and the promoted route carries the injected community.
    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    let best = query_vpn_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_a);
    assert!(!best[0].is_stale);
    assert!(best[0].status.is_llgr_stale());
    assert!(
        best[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "promoted VPN route must carry LLGR_STALE community"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn bgpls_llgr_gr_timer_promotes_to_llgr_stale() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer_a = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer_a, 0)).await.unwrap();
    let peer_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    tx.send(registering_peer_up(peer_b, 0)).await.unwrap();
    // Same key from both peers; A wins the LOCAL_PREF tiebreak.
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_a,
        announced: vec![make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x01, 200)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_b,
        announced: vec![make_bgpls_route(Ipv4Addr::new(10, 0, 0, 3), 0x01, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::BgpLs, Safi::BgpLs)];
    tx.send(gr_with_llgr(
        peer_a,
        2,
        family.clone(),
        family.clone(),
        3600,
    ))
    .await
    .unwrap();
    tx.send(gr_with_llgr(peer_b, 10, family.clone(), family, 3600))
        .await
        .unwrap();

    let best = query_bgpls_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_a, "both GR-stale: LOCAL_PREF tiebreak");
    assert!(best[0].is_stale);
    assert!(!best[0].is_llgr_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let best = query_bgpls_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_b, "GR-stale must outrank LLGR-stale");
    assert!(best[0].is_stale);

    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    let best = query_bgpls_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_a);
    assert!(!best[0].is_stale);
    assert!(best[0].is_llgr_stale);
    assert!(
        best[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "promoted BGP-LS route must carry LLGR_STALE community"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rtc_llgr_gr_timer_promotes_to_llgr_stale() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let peer_a = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(peer_a, 0)).await.unwrap();
    let peer_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    tx.send(registering_peer_up(peer_b, 0)).await.unwrap();
    // Same NLRI from both peers; A wins the LOCAL_PREF tiebreak.
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_a,
        announced: vec![make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 200)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: peer_b,
        announced: vec![make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 3), 100, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::Ipv4, Safi::RtConstrain)];
    tx.send(gr_with_llgr(
        peer_a,
        2,
        family.clone(),
        family.clone(),
        3600,
    ))
    .await
    .unwrap();
    tx.send(gr_with_llgr(peer_b, 10, family.clone(), family, 3600))
        .await
        .unwrap();

    let best = query_rtc_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_a, "both GR-stale: LOCAL_PREF tiebreak");
    assert!(best[0].is_stale);
    assert!(!best[0].is_llgr_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let best = query_rtc_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_b, "GR-stale must outrank LLGR-stale");
    assert!(best[0].is_stale);

    tokio::time::advance(Duration::from_secs(8)).await;
    tokio::task::yield_now().await;
    let best = query_rtc_routes(&tx).await;
    assert_eq!(best.len(), 1);
    assert_eq!(best[0].peer, peer_a);
    assert!(!best[0].is_stale);
    assert!(best[0].is_llgr_stale);
    assert!(
        best[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "promoted RTC route must carry LLGR_STALE community"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn vpn_llgr_timer_sweeps_llgr_stale_routes() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::Ipv4, Safi::MplsVpn)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 10))
        .await
        .unwrap();
    let stale = query_vpn_routes(&tx).await;
    assert!(stale[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let promoted = query_vpn_routes(&tx).await;
    assert!(promoted[0].status.is_llgr_stale());

    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    assert!(
        query_vpn_routes(&tx).await.is_empty(),
        "LLGR timer expiry must sweep LLGR-stale VPN routes"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn bgpls_llgr_timer_sweeps_llgr_stale_routes() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x01, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::BgpLs, Safi::BgpLs)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 10))
        .await
        .unwrap();
    let stale = query_bgpls_routes(&tx).await;
    assert!(stale[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let promoted = query_bgpls_routes(&tx).await;
    assert!(promoted[0].is_llgr_stale);

    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    assert!(
        query_bgpls_routes(&tx).await.is_empty(),
        "LLGR timer expiry must sweep LLGR-stale BGP-LS routes"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rtc_llgr_timer_sweeps_llgr_stale_routes() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::Ipv4, Safi::RtConstrain)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 10))
        .await
        .unwrap();
    let stale = query_rtc_routes(&tx).await;
    assert!(stale[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let promoted = query_rtc_routes(&tx).await;
    assert!(promoted[0].is_llgr_stale);

    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    assert!(
        query_rtc_routes(&tx).await.is_empty(),
        "LLGR timer expiry must sweep LLGR-stale RTC routes"
    );

    drop(tx);
    handle.await.unwrap();
}

/// `EoR` during the LLGR phase: re-advertised routes survive with the flag
/// cleared and the locally-injected `LLGR_STALE` community gone; a
/// peer-originated `LLGR_STALE` community is preserved; what was NOT
/// re-advertised is deleted and withdrawn downstream (RFC 4724 §4.1 via
/// RFC 9494 §4.2).
#[tokio::test]
async fn vpn_llgr_eor_clears_llgr_stale() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_target_peer_up(&tx, target, vpn_sendable()).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 60, 100, 100);
    let mut kept_tagged = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 61, 100, 100);
    AttrSet::edit(&mut kept_tagged.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    let dropped = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 62, 100, 100);
    let kept_key = kept.key();
    let kept_tagged_key = kept_tagged.key();
    let dropped_key = dropped.key();

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept.clone(), kept_tagged.clone(), dropped],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(announced.vpn_announce.len(), 3);

    let family = vec![(Afi::Ipv4, Safi::MplsVpn)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    let stale = query_vpn_routes(&tx).await;
    assert!(stale.iter().all(|r| r.is_stale));

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let promoted = query_vpn_routes(&tx).await;
    assert!(promoted.iter().all(|r| r.status.is_llgr_stale()));

    // Only the two `kept` routes are re-advertised before End-of-RIB; the
    // tagged one still carries its peer-originated LLGR_STALE community.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept, kept_tagged],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();

    let after_eor = query_vpn_routes(&tx).await;
    assert!(
        after_eor.iter().all(|r| r.key() != dropped_key),
        "the non-readvertised LLGR-stale VPN route must be removed at End-of-RIB"
    );
    let plain = after_eor
        .iter()
        .find(|r| r.key() == kept_key)
        .expect("re-advertised VPN route survives EoR");
    assert!(
        !plain.status.is_llgr_stale(),
        "EoR must clear the LLGR-stale flag"
    );
    assert!(
        !plain
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "the locally-injected LLGR_STALE community must not survive EoR"
    );
    let tagged = after_eor
        .iter()
        .find(|r| r.key() == kept_tagged_key)
        .expect("re-advertised tagged VPN route survives EoR");
    assert!(!tagged.status.is_llgr_stale());
    assert!(
        tagged
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "a peer-originated LLGR_STALE community must be preserved"
    );

    // The EoR removal must be withdrawn downstream.
    loop {
        let update = fixture_delivery(out_rx.recv()).await.unwrap();
        if update.vpn_withdraw.is_empty() {
            continue;
        }
        assert_eq!(update.vpn_withdraw, vec![dropped_key.clone()]);
        break;
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn bgpls_llgr_eor_clears_llgr_stale() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_target_peer_up(&tx, target, bgpls_sendable()).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept = make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x60, 100);
    let mut kept_tagged = make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x61, 100);
    AttrSet::edit(&mut kept_tagged.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    let dropped = make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x62, 100);
    let kept_key = kept.key();
    let kept_tagged_key = kept_tagged.key();
    let dropped_key = dropped.key();

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept.clone(), kept_tagged.clone(), dropped],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(announced.bgpls_announce.len(), 3);

    let family = vec![(Afi::BgpLs, Safi::BgpLs)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    let stale = query_bgpls_routes(&tx).await;
    assert!(stale.iter().all(|r| r.is_stale));

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let promoted = query_bgpls_routes(&tx).await;
    assert!(promoted.iter().all(|r| r.is_llgr_stale));

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept, kept_tagged],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        session_id: 0,
        peer: source,
        afi: Afi::BgpLs,
        safi: Safi::BgpLs,
    })
    .await
    .unwrap();

    let after_eor = query_bgpls_routes(&tx).await;
    assert!(
        after_eor.iter().all(|r| r.key() != dropped_key),
        "the non-readvertised LLGR-stale BGP-LS route must be removed at End-of-RIB"
    );
    let plain = after_eor
        .iter()
        .find(|r| r.key() == kept_key)
        .expect("re-advertised BGP-LS route survives EoR");
    assert!(!plain.is_llgr_stale, "EoR must clear the LLGR-stale flag");
    assert!(
        !plain
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "the locally-injected LLGR_STALE community must not survive EoR"
    );
    let tagged = after_eor
        .iter()
        .find(|r| r.key() == kept_tagged_key)
        .expect("re-advertised tagged BGP-LS route survives EoR");
    assert!(!tagged.is_llgr_stale);
    assert!(
        tagged
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "a peer-originated LLGR_STALE community must be preserved"
    );

    loop {
        let update = fixture_delivery(out_rx.recv()).await.unwrap();
        if update.bgpls_withdraw.is_empty() {
            continue;
        }
        assert_eq!(update.bgpls_withdraw, vec![dropped_key.clone()]);
        break;
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rtc_llgr_eor_clears_llgr_stale() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    // iBGP RR-client observer: an eBGP target without LLGR would now
    // suppress the pre-tagged route below (RFC 9494 §4.3 export gate,
    // pinned by its own tests); this test is about EoR clearing.
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, false, true).await;
    drain_rtc_initial_dump(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    let mut kept_tagged = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 101, 100);
    AttrSet::edit(&mut kept_tagged.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    let dropped = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 102, 100);
    let kept_key = kept.key();
    let kept_tagged_key = kept_tagged.key();
    let dropped_key = dropped.key();

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept.clone(), kept_tagged.clone(), dropped],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(announced.rtc_announce.len(), 3);

    let family = vec![(Afi::Ipv4, Safi::RtConstrain)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    let stale = query_rtc_routes(&tx).await;
    assert!(stale.iter().all(|r| r.nlri.is_default() || r.is_stale));

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let promoted = query_rtc_routes(&tx).await;
    assert!(
        promoted
            .iter()
            .all(|r| r.nlri.is_default() || r.is_llgr_stale)
    );

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept, kept_tagged],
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
        "the non-readvertised LLGR-stale RTC route must be removed at End-of-RIB"
    );
    let plain = after_eor
        .iter()
        .find(|r| r.key() == kept_key)
        .expect("re-advertised RTC route survives EoR");
    assert!(!plain.is_llgr_stale, "EoR must clear the LLGR-stale flag");
    assert!(
        !plain
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "the locally-injected LLGR_STALE community must not survive EoR"
    );
    let tagged = after_eor
        .iter()
        .find(|r| r.key() == kept_tagged_key)
        .expect("re-advertised tagged RTC route survives EoR");
    assert!(!tagged.is_llgr_stale);
    assert!(
        tagged
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
        "a peer-originated LLGR_STALE community must be preserved"
    );

    loop {
        let update = fixture_delivery(out_rx.recv()).await.unwrap();
        if update.rtc_withdraw.is_empty() {
            continue;
        }
        assert_eq!(update.rtc_withdraw, vec![dropped_key.clone()]);
        break;
    }

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9494 §4.3: a route carrying `NO_LLGR` must not enter the LLGR phase —
/// it is removed at GR-timer expiry instead of being promoted.
#[tokio::test]
async fn vpn_llgr_no_llgr_community_drops_route_on_promotion() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let mut route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_LLGR,
        ]));
    });
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::Ipv4, Safi::MplsVpn)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    let stale = query_vpn_routes(&tx).await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(
        query_vpn_routes(&tx).await.is_empty(),
        "NO_LLGR VPN route must be dropped on GR timer expiry"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn bgpls_llgr_no_llgr_community_drops_route_on_promotion() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let mut route = make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x01, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_LLGR,
        ]));
    });
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let family = vec![(Afi::BgpLs, Safi::BgpLs)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    let stale = query_bgpls_routes(&tx).await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(
        query_bgpls_routes(&tx).await.is_empty(),
        "NO_LLGR BGP-LS route must be dropped on GR timer expiry"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rtc_llgr_no_llgr_community_drops_route_on_promotion() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let mut route = make_rtc_rib_route(Ipv4Addr::new(10, 0, 0, 1), 100, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_LLGR,
        ]));
    });
    tx.send(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let families = vpn_rtc_sendable();
    tx.send(gr_with_llgr(source, 2, families.clone(), families, 3600))
        .await
        .unwrap();
    let stale = query_rtc_routes(&tx).await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].is_stale);

    // Reconnect without sending RTC End-of-RIB. The retained interest
    // still covers the VPN route until the stale-routes timer expires.
    let addr = Ipv4Addr::new(10, 0, 0, 2);
    tx.send(registering_peer_up(peer_v4(addr), 0))
        .await
        .unwrap();
    let vpn = make_vpn_rib_route_with_rts(addr, 60, vec![rt(100)]);
    let key = vpn.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(addr),
        announced: vec![vpn],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let mut out = vpn_rtc_peer_up(&tx, source).await;
    let dump = fixture_update(out.recv()).await;
    assert_eq!(dump.vpn_announce.len(), 1);
    assert_eq!(dump.vpn_announce[0].key(), key);
    assert_eq!(
        fixture_update(out.recv()).await.end_of_rib,
        vpn_rtc_sendable()
    );

    tokio::time::advance(Duration::from_secs(361)).await;
    tokio::task::yield_now().await;
    assert!(
        query_rtc_routes(&tx)
            .await
            .iter()
            .all(|route| route.nlri.is_default()),
        "NO_LLGR RTC route must be dropped on GR timer expiry"
    );
    assert_eq!(fixture_update(out.recv()).await.vpn_withdraw, vec![key]);

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9494 §4.3: a promoted LLGR-stale route re-exported to another iBGP
/// peer carries the `LLGR_STALE` community — it must not be removed on
/// re-advertisement.
#[tokio::test]
async fn vpn_llgr_stale_reexport_carries_community() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_target_peer_up(&tx, target, vpn_sendable()).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let first = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first.vpn_announce.len(), 1);
    assert!(
        !first.vpn_announce[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
    );

    let family = vec![(Afi::Ipv4, Safi::MplsVpn)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    // Force the manager to process PeerGracefulRestart before advancing time.
    assert!(query_vpn_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    // Sync point: promotion processed and distributed, then drain the
    // staged updates. The GR-entry restage may re-announce the still-plain
    // stale route first; the promotion restage must carry the community.
    assert!(query_vpn_routes(&tx).await[0].status.is_llgr_stale());
    let mut seen = false;
    while let Ok(update) = out_rx.try_recv() {
        if let Some(re) = update.vpn_announce.iter().find(|r| r.key() == key)
            && re
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        {
            seen = true;
        }
    }
    assert!(
        seen,
        "re-exported LLGR-stale VPN route must carry LLGR_STALE"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn bgpls_llgr_stale_reexport_carries_community() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_target_peer_up(&tx, target, bgpls_sendable()).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x01, 100);
    let key = route.key();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let first = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first.bgpls_announce.len(), 1);
    assert!(
        !first.bgpls_announce[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
    );

    let family = vec![(Afi::BgpLs, Safi::BgpLs)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    // Force the manager to process PeerGracefulRestart before advancing time.
    assert!(query_bgpls_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    // Sync point: promotion processed and distributed.
    assert!(query_bgpls_routes(&tx).await[0].is_llgr_stale);
    let mut seen = false;
    while let Ok(update) = out_rx.try_recv() {
        if let Some(re) = update.bgpls_announce.iter().find(|r| r.key() == key)
            && re
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        {
            seen = true;
        }
    }
    assert!(
        seen,
        "re-exported LLGR-stale BGP-LS route must carry LLGR_STALE"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn rtc_llgr_stale_reexport_carries_community() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = rtc_peer_up(&tx, target, false, true).await;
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
    let first = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first.rtc_announce.len(), 1);
    assert!(
        !first.rtc_announce[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
    );

    let family = vec![(Afi::Ipv4, Safi::RtConstrain)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    // Force the manager to process PeerGracefulRestart before advancing time.
    assert!(
        query_rtc_routes(&tx)
            .await
            .iter()
            .any(|r| r.key() == key && r.is_stale)
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    // Sync point: promotion processed and distributed.
    assert!(
        query_rtc_routes(&tx)
            .await
            .iter()
            .any(|r| r.key() == key && r.is_llgr_stale)
    );
    let mut seen = false;
    while let Ok(update) = out_rx.try_recv() {
        if let Some(re) = update.rtc_announce.iter().find(|r| r.key() == key)
            && re
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        {
            seen = true;
        }
    }
    assert!(
        seen,
        "re-exported LLGR-stale RTC route must carry LLGR_STALE"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A peer whose LLGR capability covers VPN but NOT BGP-LS splits at GR-timer
/// expiry: the VPN route is promoted to LLGR-stale, the BGP-LS route is
/// purged (RFC 9494 §4.3: only LLGR-negotiated families are retained).
#[tokio::test]
async fn llgr_families_split_promote_vs_purge_for_typed_families() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), 0x01, 100)],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    tx.send(gr_with_llgr(
        source,
        2,
        vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::BgpLs, Safi::BgpLs)],
        vec![(Afi::Ipv4, Safi::MplsVpn)],
        3600,
    ))
    .await
    .unwrap();
    assert!(query_vpn_routes(&tx).await[0].is_stale);
    assert!(query_bgpls_routes(&tx).await[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let vpn = query_vpn_routes(&tx).await;
    assert_eq!(vpn.len(), 1, "LLGR-covered VPN route must be retained");
    assert!(vpn[0].status.is_llgr_stale());
    assert!(
        vpn[0]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
    );
    assert!(
        query_bgpls_routes(&tx).await.is_empty(),
        "BGP-LS outside the LLGR capability must purge at GR expiry"
    );
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![source],
        comparison: None,
        reply,
        include_retained: crate::RetainedRows::None,
    })
    .await
    .unwrap();
    let mut response = response.await.unwrap();
    let rows = response.snapshots.remove(0).gr_retention;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!((rows[0].afi, rows[0].safi), (Afi::Ipv4, Safi::MplsVpn));
    assert_eq!(rows[0].phase, crate::update::GrRetentionPhase::Llgr);

    drop(tx);
    handle.await.unwrap();
}

/// The LLGR-expiry sweep is where a down peer's GR/LLGR-preserved RT
/// interest finally dies: after the sweep, a re-established session's
/// initial dump must withhold VPN routes again (empty membership), whereas
/// during the retention window the preserved membership kept serving them.
#[tokio::test]
async fn rtc_llgr_sweep_drops_preserved_vpn_membership() {
    tokio::time::pause();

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
    let announced = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(announced.vpn_announce.len(), 1);

    // GR entry preserving RTC through both retention phases.
    tx.send(gr_with_llgr(
        peer_v4(target),
        2,
        vec![(Afi::Ipv4, Safi::RtConstrain)],
        vec![(Afi::Ipv4, Safi::RtConstrain)],
        10,
    ))
    .await
    .unwrap();

    // Past the GR timer: the interest is promoted, not purged.
    // Force the manager to process PeerGracefulRestart before advancing time.
    let marked = query_rtc_routes(&tx).await;
    assert!(marked.iter().any(|r| !r.nlri.is_default() && r.is_stale));

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let retained = query_rtc_routes(&tx).await;
    assert!(
        retained
            .iter()
            .any(|r| !r.nlri.is_default() && r.is_llgr_stale),
        "RT interest must survive the GR→LLGR promotion"
    );

    // Past the LLGR timer: the interest is swept and the membership dies.
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    let after_sweep = query_rtc_routes(&tx).await;
    assert!(
        after_sweep.iter().all(|r| r.nlri.is_default()),
        "LLGR expiry must sweep the preserved RT interest"
    );

    // Re-establish: the strict dump helper asserts ZERO VPN routes — the
    // preserved membership is gone, so nothing may be served.
    let mut out_rx = vpn_rtc_peer_up(&tx, peer_v4(target)).await;
    drain_strict_vpn_rtc_initial_dump(&mut out_rx).await;

    drop(tx);
    handle.await.unwrap();
}

/// LLGR-stale BGP-LS routes keep feeding the ORR topology (RFC 9107
/// vantages stay resolved) through BOTH retention phases; the LLGR-expiry
/// sweep is where the vantage finally unresolves.
#[tokio::test]
async fn bgpls_llgr_stale_topology_keeps_orr_vantages_resolved_until_llgr_sweep() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let _out_rx = orr_client_peer_up(&tx, client, Some(vantage_at_node_a())).await;

    let feed = Ipv4Addr::new(10, 9, 9, 9);
    tx.send(registering_peer_up(peer_v4(feed), 0))
        .await
        .unwrap();
    feed_square_topology(&tx, feed).await;
    let status = query_orr_status(&tx).await;
    assert!(status.vantages[0].resolved);
    assert_eq!(status.topology_nodes, 4);

    let family = vec![(Afi::BgpLs, Safi::BgpLs)];
    tx.send(gr_with_llgr(peer_v4(feed), 2, family.clone(), family, 10))
        .await
        .unwrap();
    let status = query_orr_status(&tx).await;
    assert!(
        status.vantages[0].resolved,
        "GR-stale BGP-LS routes must keep feeding the topology"
    );

    // Past the GR timer: promotion to LLGR-stale keeps the routes in the
    // Adj-RIB-In, so the topology (and the vantage) must survive.
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let status = query_orr_status(&tx).await;
    assert!(
        status.vantages[0].resolved,
        "LLGR-stale BGP-LS routes must keep feeding the topology"
    );
    assert_eq!(status.topology_nodes, 4);

    // Past the LLGR timer: the sweep empties the topology — NOW the
    // vantage unresolves.
    tokio::time::advance(Duration::from_secs(11)).await;
    tokio::task::yield_now().await;
    let status = query_orr_status(&tx).await;
    assert!(
        !status.vantages[0].resolved,
        "the LLGR expiry sweep must rebuild the cache against the emptied topology"
    );
    assert_eq!(status.topology_nodes, 0);

    drop(tx);
    handle.await.unwrap();
}

/// Announce a unicast route from `source`, then drive it GR-stale →
/// LLGR-stale (short GR timer + promotion), with query sync points.
async fn unicast_announce_and_promote_to_llgr(
    tx: &mpsc::Sender<RibUpdate>,
    source: PeerId,
    prefix: Ipv4Prefix,
) {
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
    // Sync: route present and fresh before GR.
    assert_eq!(query_best_routes(tx).await.len(), 1);

    let family = vec![(Afi::Ipv4, Safi::Unicast)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    assert!(query_best_routes(tx).await[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(query_best_routes(tx).await[0].status.is_llgr_stale());
}

/// RFC 9494 §4.3: an LLGR-stale route is withdrawn from (not announced
/// to) an eBGP peer that did not advertise the LLGR capability for the
/// family.
#[tokio::test]
async fn llgr_stale_suppressed_toward_ebgp_peer_without_llgr() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(&tx, target, ipv4_sendable(), true, vec![], None).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    unicast_announce_and_promote_to_llgr(&tx, source, prefix).await;

    let mut withdrawn = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update.announce.iter().any(|route| route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)),
            "LLGR-stale route must not be announced to a non-LLGR eBGP peer"
        );
        if update
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>()
            .contains(&(Prefix::V4(prefix), 0))
        {
            withdrawn = true;
        }
    }
    assert!(
        withdrawn,
        "previously advertised route must be withdrawn from the non-LLGR eBGP peer at promotion"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A peer that DID advertise LLGR for the family keeps receiving the
/// stale route, community riding (RFC 9494 §4.3 — MUST NOT be removed).
#[tokio::test]
async fn llgr_stale_unchanged_toward_llgr_capable_peer() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(
        &tx,
        target,
        ipv4_sendable(),
        true,
        vec![(Afi::Ipv4, Safi::Unicast)],
        None,
    )
    .await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    unicast_announce_and_promote_to_llgr(&tx, source, prefix).await;

    let mut reannounced = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update
                .unicast_withdrawals()
                .copied()
                .collect::<Vec<_>>()
                .contains(&(Prefix::V4(prefix), 0)),
            "LLGR-stale route must not be withdrawn from an LLGR-capable peer"
        );
        if update.announce.iter().any(|route| {
            route.prefix == Prefix::V4(prefix)
                && route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        }) {
            reannounced = true;
        }
    }
    assert!(
        reannounced,
        "promotion must re-announce the route with LLGR_STALE to the LLGR-capable peer"
    );

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9494 §4.6 intra-AS exception: toward a non-LLGR iBGP peer the
/// LLGR-stale route is still advertised at the RIB layer, community
/// intact — transport rewrites it to the `NO_EXPORT` + `LOCAL_PREF`-0 form
/// (pinned by `llgr_stale_to_non_llgr_ibgp_peer_carries_no_export_and_lpref_zero`
/// in the transport crate).
#[tokio::test]
async fn llgr_stale_to_ibgp_peer_without_llgr_still_advertised_with_community() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(&tx, target, ipv4_sendable(), false, vec![], None).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    unicast_announce_and_promote_to_llgr(&tx, source, prefix).await;

    let mut reannounced = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update
                .unicast_withdrawals()
                .copied()
                .collect::<Vec<_>>()
                .contains(&(Prefix::V4(prefix), 0)),
            "the §4.6 exception permits advertising to a non-LLGR iBGP peer"
        );
        if update.announce.iter().any(|route| {
            route.prefix == Prefix::V4(prefix)
                && route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        }) {
            reannounced = true;
        }
    }
    assert!(
        reannounced,
        "LLGR-stale route must flow to the iBGP peer with LLGR_STALE intact"
    );

    drop(tx);
    handle.await.unwrap();
}

/// No-behavior-change pin: fresh routes are advertised identically to
/// peers with and without the LLGR capability (the gate only exists for
/// LLGR-stale routes, a state that only occurs during an LLGR phase).
#[tokio::test]
async fn fresh_routes_unaffected_by_peer_llgr_capability() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let plain = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let capable = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let mut plain_rx = llgr_gate_peer_up(&tx, plain, ipv4_sendable(), true, vec![], None).await;
    let mut capable_rx = llgr_gate_peer_up(
        &tx,
        capable,
        ipv4_sendable(),
        true,
        vec![(Afi::Ipv4, Safi::Unicast)],
        None,
    )
    .await;
    drain_eor(&mut plain_rx).await;
    drain_eor(&mut capable_rx).await;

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

    for out_rx in [&mut plain_rx, &mut capable_rx] {
        let update = fixture_delivery(out_rx.recv()).await.unwrap();
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
        assert!(!update.announce[0].status.is_llgr_stale());
        assert!(
            !update.announce[0]
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
        assert_eq!(update.unicast_withdrawals().count(), 0);
    }

    drop(tx);
    handle.await.unwrap();
}

/// VPN counterpart of the eBGP suppression: an LLGR-stale VPN route is
/// withdrawn from a non-LLGR eBGP peer at promotion.
#[tokio::test]
async fn vpn_llgr_stale_suppressed_toward_ebgp_peer_without_llgr() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(&tx, target, vpn_sendable(), true, vec![], None).await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let first = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first.vpn_announce.len(), 1);

    let family = vec![(Afi::Ipv4, Safi::MplsVpn)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    assert!(query_vpn_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(query_vpn_routes(&tx).await[0].status.is_llgr_stale());

    let mut withdrawn = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update.vpn_announce.iter().any(|route| route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)),
            "LLGR-stale VPN route must not be announced to a non-LLGR eBGP peer"
        );
        if update.vpn_withdraw.contains(&key) {
            withdrawn = true;
        }
    }
    assert!(
        withdrawn,
        "previously advertised VPN route must be withdrawn from the non-LLGR eBGP peer"
    );

    drop(tx);
    handle.await.unwrap();
}

/// VPN toward an LLGR-capable eBGP peer: unchanged — the promoted route
/// re-announces with the community riding.
#[tokio::test]
async fn vpn_llgr_stale_unchanged_toward_llgr_capable_ebgp_peer() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(
        &tx,
        target,
        vpn_sendable(),
        true,
        vec![(Afi::Ipv4, Safi::MplsVpn)],
        None,
    )
    .await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    assert_eq!(
        fixture_delivery(out_rx.recv())
            .await
            .unwrap()
            .vpn_announce
            .len(),
        1
    );

    let family = vec![(Afi::Ipv4, Safi::MplsVpn)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    assert!(query_vpn_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(query_vpn_routes(&tx).await[0].status.is_llgr_stale());

    let mut reannounced = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update.vpn_withdraw.contains(&key),
            "LLGR-stale VPN route must not be withdrawn from an LLGR-capable peer"
        );
        if update.vpn_announce.iter().any(|route| {
            route.key().nlri_key == key.nlri_key
                && route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        }) {
            reannounced = true;
        }
    }
    assert!(reannounced, "community must ride to the LLGR-capable peer");

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9494 §4.3 in the VPN Add-Path branch: each staged candidate is
/// gated individually — the LLGR-stale path loses its Add-Path rank
/// toward a non-LLGR eBGP peer while the fresh path keeps flowing.
#[tokio::test]
async fn vpn_addpath_llgr_stale_candidates_gated_individually() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_gate_peer_up(
        &tx,
        target,
        vpn_sendable(),
        true,
        vec![],
        Some(((Afi::Ipv4, Safi::MplsVpn), 4)),
    )
    .await;
    drain_eor(&mut out_rx).await;

    // Same RD+prefix identity from two sources; A wins on LOCAL_PREF.
    let source_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let source_b = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let route_a = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 200);
    let route_b = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 3), 31, 100, 100);
    let nlri_key = route_a.nlri.key();
    for (peer, route) in [(source_a, route_a), (source_b.addr(), route_b)] {
        tx.send(registering_peer_up(PeerId::from_addr(peer), 0))
            .await
            .unwrap();
        tx.send(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: PeerId::from_addr(peer),
            announced: vec![route],
            withdrawn: vec![],
        })
        .await
        .unwrap();
    }
    // Both paths staged with Add-Path ranks 1..=2 before the LLGR phase.
    assert_eq!(query_vpn_routes(&tx).await.len(), 1);
    let mut ranks_seen: HashSet<u32> = HashSet::new();
    while let Ok(update) = out_rx.try_recv() {
        for route in update.vpn_announce.iter() {
            ranks_seen.insert(route.path_id);
        }
    }
    assert!(
        ranks_seen.contains(&1) && ranks_seen.contains(&2),
        "both candidates staged pre-LLGR, got ranks {ranks_seen:?}"
    );

    // B restarts and its path is promoted to LLGR-stale.
    let family = vec![(Afi::Ipv4, Safi::MplsVpn)];
    tx.send(gr_with_llgr(source_b, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    let _ = query_vpn_routes(&tx).await;
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let _ = query_vpn_routes(&tx).await;

    let mut rank2_withdrawn = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update.vpn_announce.iter().any(|route| route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)),
            "the LLGR-stale candidate must not occupy an Add-Path rank"
        );
        if update.vpn_withdraw.contains(&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 2,
        }) {
            rank2_withdrawn = true;
        }
    }
    assert!(
        rank2_withdrawn,
        "the stale candidate's Add-Path rank must be withdrawn"
    );

    drop(tx);
    handle.await.unwrap();
}

/// EVPN spot-check of the eBGP suppression shape.
#[tokio::test]
async fn evpn_llgr_stale_suppressed_toward_ebgp_peer_without_llgr() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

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

    let family = vec![(Afi::L2Vpn, Safi::Evpn)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    assert!(query_evpn_routes(&tx).await[0].is_stale);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(query_evpn_routes(&tx).await[0].is_llgr_stale);

    let mut withdrawn = false;
    while let Ok(update) = out_rx.try_recv() {
        assert!(
            !update.evpn_announce.iter().any(|route| route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)),
            "LLGR-stale EVPN route must not be announced to a non-LLGR eBGP peer"
        );
        if update.evpn_withdraw.contains(&key) {
            withdrawn = true;
        }
    }
    assert!(
        withdrawn,
        "previously advertised EVPN route must be withdrawn from the non-LLGR eBGP peer"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Plumbing: `PeerUp` carries the peer's advertised LLGR families into
/// the per-peer map; session teardown clears it.
#[tokio::test]
async fn peer_up_registers_llgr_families_and_teardown_clears() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());

    let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 9));
    let (out_tx, _out_rx) = mpsc::channel(8);
    manager.handle_peer_up(
        peer,
        PeerUpRegistration {
            supersedes: None,
            session_id: 1,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: None,
            sendable_families: ipv4_sendable(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        },
    );
    assert_eq!(
        manager.peer_advertised_llgr_families.get(&peer),
        Some(&vec![(Afi::Ipv4, Safi::Unicast)])
    );

    manager.handle_peer_down(peer, 1);
    assert!(
        !manager.peer_advertised_llgr_families.contains_key(&peer),
        "teardown must clear the per-peer LLGR-family registration"
    );
}

/// RFC 9494 §4.2: an IPv4 unicast route carrying `NO_LLGR` is removed at
/// GR→LLGR promotion, while a sibling from the same peer without the
/// community is retained as LLGR-stale.
#[tokio::test]
async fn unicast_llgr_no_llgr_community_drops_route_on_promotion() {
    tokio::time::pause();

    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let dropped = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);
    let mut no_llgr = make_route(dropped, Ipv4Addr::new(10, 0, 0, 1));
    AttrSet::edit(&mut no_llgr.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_LLGR,
        ]));
    });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![no_llgr, make_route(kept, Ipv4Addr::new(10, 0, 0, 1))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let family = vec![(Afi::Ipv4, Safi::Unicast)];
    tx.send(gr_with_llgr(source, 2, family.clone(), family, 3600))
        .await
        .unwrap();
    let stale = query_best_routes(&tx).await;
    assert_eq!(stale.len(), 2);
    assert!(stale.iter().all(|route| route.is_stale));

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    let retained = query_best_routes(&tx).await;
    assert_eq!(
        retained.len(),
        1,
        "the NO_LLGR route must be dropped on GR timer expiry"
    );
    assert_eq!(retained[0].prefix, Prefix::V4(kept));
    assert!(retained[0].status.is_llgr_stale());

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9494 §4.3/§4.4 through selection and distribution: a reflector
/// holding a fresh path and a path that arrived already tagged
/// `LLGR_STALE` (with a higher `LOCAL_PREF`) selects the fresh path and
/// never reflects the tagged one to its client. The tagged source runs
/// both with and without an LLGR-negotiated session: the ranking does not
/// depend on the source session's LLGR state.
#[tokio::test]
async fn reflector_does_not_propagate_received_llgr_stale_over_fresh_path() {
    let v4 = vec![(Afi::Ipv4, Safi::Unicast)];
    for source_llgr in [v4.clone(), Vec::new()] {
        let (tx, rx) = mpsc::channel(64);
        let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
        let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
        let handle = tokio::spawn(manager.run());

        let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
        let tagged_source = Ipv4Addr::new(10, 0, 0, 1);
        let fresh_source = Ipv4Addr::new(10, 0, 0, 3);
        let mut client_rx =
            llgr_gate_peer_up(&tx, client, ipv4_sendable(), false, v4.clone(), None).await;
        // Sources' outbound receivers stay open for the whole test.
        let mut source_rxs = Vec::new();
        for (source, llgr) in [(tagged_source, source_llgr.clone()), (fresh_source, vec![])] {
            source_rxs.push(
                llgr_gate_peer_up(&tx, peer_v4(source), ipv4_sendable(), false, llgr, None).await,
            );
        }
        drain_eor(&mut client_rx).await;

        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        // Sent after the tagged path: once the client sees it, every
        // update the tagged path could cause has already been emitted.
        let sentinel = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 9, 0), 24);
        let ibgp = |prefix, source, local_pref| {
            let mut route = make_route_with_lp(prefix, source, local_pref);
            route.origin_type = crate::route::RouteOrigin::Ibgp;
            route
        };
        let mut tagged = ibgp(prefix, tagged_source, 200);
        AttrSet::edit(&mut tagged.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_LLGR_STALE,
            ]));
        });
        for (source, route) in [
            (fresh_source, ibgp(prefix, fresh_source, 100)),
            (tagged_source, tagged),
            (fresh_source, ibgp(sentinel, fresh_source, 100)),
        ] {
            tx.send(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: peer_v4(source),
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

        let best = query_best_routes(&tx).await;
        let best = best
            .iter()
            .find(|route| route.prefix == Prefix::V4(prefix))
            .unwrap();
        assert_eq!(
            best.peer,
            peer_v4(fresh_source),
            "source LLGR {source_llgr:?}: the fresh path must be best"
        );

        let mut announced = Vec::new();
        loop {
            let update = tokio::time::timeout(Duration::from_secs(5), client_rx.recv())
                .await
                .expect("client update")
                .expect("client channel open");
            announced.extend(update.announce.iter().cloned());
            if announced
                .iter()
                .any(|route| route.prefix == Prefix::V4(sentinel))
            {
                break;
            }
        }
        let reflected: Vec<_> = announced
            .iter()
            .filter(|route| route.prefix == Prefix::V4(prefix))
            .map(|route| {
                let tagged = route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE);
                (route.peer, tagged)
            })
            .collect();
        assert!(
            !reflected.is_empty()
                && reflected
                    .iter()
                    .all(|&(peer, tagged)| peer == peer_v4(fresh_source) && !tagged),
            "source LLGR {source_llgr:?}: only the fresh path may be reflected: {reflected:?}"
        );

        drop(tx);
        handle.await.unwrap();
    }
}

fn strip_llgr_stale_export_policy() -> PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyStatement, RouteModifications};
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            match_evpn_route_type: None,
            modifications: RouteModifications {
                communities_remove: vec![rustbgpd_wire::COMMUNITY_LLGR_STALE],
                ..RouteModifications::default()
            },
        }],
        default_action: PolicyAction::Permit,
    }])
}

async fn llgr_ibgp_peer_up_with_policy(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    sendable: Vec<(Afi, Safi)>,
    export_policy: PolicyChain,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out_tx, out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(export_policy),
        sendable_families: sendable,
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .await
    .unwrap();
    out_rx
}

#[tokio::test]
async fn export_policy_cannot_strip_llgr_stale_from_received_tagged_route_unicast_and_ipv6() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_ibgp_peer_up_with_policy(
        &tx,
        target,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        strip_llgr_stale_export_policy(),
    )
    .await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();

    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8:42::".parse().unwrap(), 48);
    let mut v4_route = make_route(v4_prefix, Ipv4Addr::new(10, 0, 0, 1));
    let mut v6_route = make_v6_route(v6_prefix, "2001:db8::1".parse().unwrap());
    set_peer(&mut v4_route, source);
    set_peer(&mut v6_route, source);
    let v4_prefix = Prefix::V4(v4_prefix);
    let v6_prefix = Prefix::V6(v6_prefix);
    for route in [&mut v4_route, &mut v6_route] {
        // Received already tagged from an upstream helper: local flag is false.
        assert!(!route.status.is_llgr_stale());
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_LLGR_STALE,
            ]));
        });
    }

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![v4_route, v6_route],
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
    assert_eq!(update.announce.len(), 2);
    for staged in update.announce.iter() {
        assert!(
            staged.status.is_llgr_stale(),
            "staged {:?} must preserve pre-policy LLGR staleness after policy strips 65535:6",
            staged.prefix
        );
    }

    // Explain must not claim LLGR_STALE was removed and must note wire enforcement.
    for prefix in [v4_prefix, v6_prefix] {
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(RibUpdate::ExplainAdvertisedRoute {
            peer: target,
            prefix,
            rd: None,
            labeled: false,
            source: None,
            reply: reply_tx,
        })
        .await
        .unwrap();
        let explain = reply_rx.await.unwrap().unwrap();
        assert_eq!(explain.decision, crate::update::ExplainDecision::Advertise);
        assert!(
            !explain
                .modifications
                .communities_remove
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
            "explain must not claim LLGR_STALE is removed on a stale route"
        );
        let llgr_gate = explain
            .gates
            .iter()
            .find(|g| g.gate == "llgr")
            .expect("llgr gate present");
        assert!(
            llgr_gate.detail.contains("LLGR_STALE")
                && llgr_gate.detail.contains("NO_EXPORT")
                && llgr_gate.detail.contains("LOCAL_PREF 0"),
            "unexpected llgr gate detail: {}",
            llgr_gate.detail
        );
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn fresh_to_stale_transition_reannounces_when_export_policy_strips_llgr_stale() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_ibgp_peer_up_with_policy(
        &tx,
        target,
        ipv4_sendable(),
        strip_llgr_stale_export_policy(),
    )
    .await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let mut fresh = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
    set_peer(&mut fresh, source);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![fresh.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let first = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first.announce.len(), 1);
    assert!(!first.announce[0].status.is_llgr_stale());

    // Same route now arrives carrying LLGR_STALE; export policy removes 65535:6,
    // leaving post-policy attributes identical to `fresh`. It MUST still re-announce.
    let mut stale = fresh;
    AttrSet::edit(&mut stale.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![stale],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();

    let second = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("fresh -> stale must re-announce even when policy strips LLGR_STALE")
        .unwrap();
    assert_eq!(second.announce.len(), 1);
    assert!(second.announce[0].status.is_llgr_stale());

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn evpn_export_policy_cannot_strip_llgr_stale_and_reannounces_fresh_to_stale() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    );
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_ibgp_peer_up_with_policy(
        &tx,
        target,
        vec![(Afi::L2Vpn, Safi::Evpn)],
        strip_llgr_stale_export_policy(),
    )
    .await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();

    let evpn_fresh = make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), 100);
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![evpn_fresh.clone()],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let first = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first.evpn_announce.len(), 1);
    assert!(!first.evpn_announce[0].is_llgr_stale);

    let mut evpn_stale = evpn_fresh;
    AttrSet::edit(&mut evpn_stale.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![evpn_stale],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    let second = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("EVPN fresh -> stale must re-announce when policy strips LLGR_STALE")
        .unwrap();
    assert_eq!(second.evpn_announce.len(), 1);
    assert!(second.evpn_announce[0].is_llgr_stale);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn vpn_export_policy_cannot_strip_llgr_stale_and_reannounces_fresh_to_stale() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    );
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let mut out_rx = llgr_ibgp_peer_up_with_policy(
        &tx,
        target,
        vec![(Afi::Ipv4, Safi::MplsVpn)],
        strip_llgr_stale_export_policy(),
    )
    .await;
    drain_eor(&mut out_rx).await;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();

    let vpn_fresh = crate::route::VpnRibRoute {
        nlri: rustbgpd_wire::VpnNlri {
            labels: vec![rustbgpd_wire::MplsLabelEntry::try_new(100, 0, true).unwrap()],
            route_distinguisher: rustbgpd_wire::RouteDistinguisher([0, 0, 0xFD, 0xE9, 0, 0, 0, 1]),
            prefix: rustbgpd_wire::VpnPrefix::V4 {
                addr: Ipv4Addr::new(198, 51, 100, 0),
                len: 24,
            },
        },
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: source,
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
        ]),
        received_at: std::time::Instant::now(),
        origin_type: crate::RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    };
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![vpn_fresh.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let first_vpn = fixture_delivery(out_rx.recv()).await.unwrap();
    assert_eq!(first_vpn.vpn_announce.len(), 1);
    assert!(!first_vpn.vpn_announce[0].status.is_llgr_stale());

    let mut vpn_stale = vpn_fresh;
    AttrSet::edit(&mut vpn_stale.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![vpn_stale],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let second_vpn = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
        .await
        .expect("VPNv4 fresh -> stale must re-announce when policy strips LLGR_STALE")
        .unwrap();
    assert_eq!(second_vpn.vpn_announce.len(), 1);
    assert!(second_vpn.vpn_announce[0].status.is_llgr_stale());

    drop(tx);
    handle.await.unwrap();
}

/// One received UPDATE carrying one route of `family`, tagged `LLGR_STALE` on
/// request. `FlowSpec`, labeled, BGP-LS, RTC and VPN share this shape.
fn llgr_family_update(family: (Afi, Safi), tagged: bool) -> RibUpdate {
    let address = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(address);
    let tag = |attributes: &mut std::sync::Arc<AttrSet>| {
        if tagged {
            AttrSet::edit(attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_LLGR_STALE,
                ]));
            });
        }
    };
    match family {
        (Afi::Ipv4, Safi::MplsVpn) => {
            let mut route = make_vpn_rib_route(address, 31, 100, 100);
            tag(&mut route.attributes);
            RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: vec![],
            }
        }
        (Afi::Ipv4, Safi::LabeledUnicast) => {
            let mut route = make_labeled_rib_route(address, 31, 100, 100);
            tag(&mut route.attributes);
            RibUpdate::LabeledRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: vec![],
            }
        }
        (Afi::BgpLs, _) => {
            let mut route = make_bgpls_route(address, 1, 100);
            tag(&mut route.attributes);
            RibUpdate::BgpLsRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: vec![],
            }
        }
        (Afi::Ipv4, Safi::RtConstrain) => {
            let mut route = make_rtc_rib_route(address, 100, 100);
            tag(&mut route.attributes);
            RibUpdate::RtcRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![route],
                withdrawn: vec![],
            }
        }
        (Afi::Ipv4, Safi::FlowSpec) => {
            let mut route = crate::test_support::make_flowspec_route(address);
            tag(&mut route.attributes);
            RibUpdate::RoutesReceived {
                session_id: 0,
                peer,
                announced: vec![],
                withdrawn: vec![],
                flowspec_announced: vec![route],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            }
        }
        other => unreachable!("no fixture for {other:?}"),
    }
}

/// Toward a target whose export policy strips `LLGR_STALE`, every family
/// re-announces fresh to stale and stale to fresh, and stages the pre-policy
/// staleness. The single-best and Add-Path stagers are separate code.
#[tokio::test]
async fn stripped_llgr_stale_reannounces_both_transitions_in_every_family() {
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let labeled = (Afi::Ipv4, Safi::LabeledUnicast);
    for (family, add_path) in [
        (vpn, true),
        (labeled, false),
        (labeled, true),
        ((Afi::Ipv4, Safi::FlowSpec), false),
        ((Afi::BgpLs, Safi::BgpLs), false),
        ((Afi::Ipv4, Safi::RtConstrain), false),
    ] {
        let (tx, rx) = mpsc::channel(64);
        let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
        let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
        let handle = tokio::spawn(manager.run());

        let (out_tx, mut out_rx) = mpsc::channel(64);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer: peer_v4(Ipv4Addr::new(10, 0, 0, 2)),
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            outbound_tx: out_tx,
            export_policy: Some(strip_llgr_stale_export_policy()),
            sendable_families: vec![family],
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: if add_path {
                add_path_limits([family], 2)
            } else {
                vec![]
            },
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
        drain_until_eor(&mut out_rx, family).await;
        tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 0, 0, 1)), 0))
            .await
            .unwrap();

        for tagged in [false, true, false] {
            tx.send(llgr_family_update(family, tagged)).await.unwrap();
            let update = tokio::time::timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!("{family:?} add_path={add_path} tagged={tagged}: not re-announced")
                })
                .unwrap();
            let update = delivered(update);
            let staged: Vec<bool> = (update.vpn_announce.iter().map(|r| r.status.is_llgr_stale()))
                .chain(update.labeled_announce.iter().map(|r| r.is_llgr_stale))
                .chain(update.flowspec_announce.iter().map(|r| r.is_llgr_stale))
                .chain(update.bgpls_announce.iter().map(|r| r.is_llgr_stale))
                .chain(update.rtc_announce.iter().map(|r| r.is_llgr_stale))
                .collect();
            assert_eq!(staged, [tagged], "{family:?} add_path={add_path}");
        }
        drop(tx);
        handle.await.unwrap();
    }
}

/// A client gets nothing when a source enters ordinary restart, sends the
/// same route again and finishes, in the families without a paged table.
#[tokio::test]
async fn an_unchanged_route_is_not_sent_again_through_ordinary_restart() {
    for (family, add_path) in [
        ((Afi::Ipv4, Safi::LabeledUnicast), false),
        ((Afi::Ipv4, Safi::LabeledUnicast), true),
        ((Afi::Ipv4, Safi::FlowSpec), false),
        ((Afi::BgpLs, Safi::BgpLs), false),
        ((Afi::Ipv4, Safi::RtConstrain), false),
    ] {
        let (tx, rx) = mpsc::channel(64);
        let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
        let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
        let handle = tokio::spawn(manager.run());
        let (out_tx, mut out_rx) = mpsc::channel(64);
        let mut up = registration_with_sender(peer_v4(Ipv4Addr::new(10, 0, 0, 2)), 0, out_tx);
        let RibUpdate::PeerUp {
            sendable_families,
            route_reflector_client,
            add_path_send_families,
            is_ebgp,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = vec![family];
        *route_reflector_client = true;
        *is_ebgp = false;
        if add_path {
            *add_path_send_families = add_path_limits([family], 2);
        }
        tx.send(up).await.unwrap();
        drain_until_eor(&mut out_rx, family).await;

        let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        tx.send(registering_peer_up(source, 0)).await.unwrap();
        tx.send(llgr_family_update(family, false)).await.unwrap();
        let sent = tokio::time::timeout(Duration::from_secs(5), out_rx.recv()).await;
        drop(delivered(sent.expect("the first route").unwrap()));
        for update in [
            RibUpdate::PeerGracefulRestart {
                session_id: 0,
                peer: source,
                restart_time: 120,
                stale_routes_time: 360,
                gr_families: vec![family],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            },
            registering_peer_up(source, 0),
            llgr_family_update(family, false),
            RibUpdate::EndOfRib {
                session_id: 0,
                peer: source,
                afi: family.0,
                safi: family.1,
            },
        ] {
            tx.send(update).await.unwrap();
        }
        drop(tx);
        handle.await.unwrap();
        assert!(
            out_rx.recv().await.is_none(),
            "{family:?} add_path={add_path}"
        );
    }
}

/// Transport also rewrites a route that is stale only because export policy
/// added `LLGR_STALE`, so explain reports the same form: `LOCAL_PREF 0` and
/// `NO_EXPORT` toward a non-LLGR iBGP peer, whatever the policy set.
#[tokio::test]
async fn explain_reports_the_wire_form_for_policy_added_llgr_stale() {
    use rustbgpd_wire::{COMMUNITY_LLGR_STALE as STALE, COMMUNITY_NO_EXPORT as NO_EXPORT};
    let family = (Afi::Ipv4, Safi::Unicast);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let both = vec![STALE, NO_EXPORT];
    for (source_tagged, remove, add, llgr_peer, is_ebgp, rewritten) in [
        (false, vec![], vec![STALE], false, false, true),
        (false, both.clone(), vec![STALE], false, false, true),
        (true, vec![STALE], vec![STALE], false, false, true),
        (true, both, vec![], false, false, true),
        (true, vec![STALE], vec![], true, false, false),
        (false, vec![STALE], vec![], false, false, false),
        (false, vec![], vec![STALE], true, false, false),
        (false, vec![], vec![STALE], false, true, false),
    ] {
        let case = format!(
            "tagged={source_tagged} remove={remove:?} add={add:?} llgr={llgr_peer} ebgp={is_ebgp}"
        );
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let handle = tokio::spawn(manager.run());
        let mut policy = strip_llgr_stale_export_policy();
        let modifications = &mut policy.policies[0].policy.entries[0].modifications;
        modifications.set_local_pref = Some(200);
        modifications.communities_remove = remove;
        modifications.communities_add.clone_from(&add);

        let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
        let llgr = if llgr_peer { vec![family] } else { vec![] };
        let _out = llgr_gate_peer_up(&tx, target, vec![family], is_ebgp, llgr, None).await;
        let (reply, installed) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicy {
            peer: target,
            expected_registration: None,
            export_policy: Some(policy),
            reply,
        })
        .await
        .unwrap();
        installed.await.unwrap().unwrap();

        let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
        tx.send(registering_peer_up(source, 0)).await.unwrap();
        let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        set_peer(&mut route, source);
        if source_tagged {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![STALE]));
            });
        }
        tx.send(lifecycle::test_routes_received(source, vec![route]))
            .await
            .unwrap();

        let (reply, explained) = oneshot::channel();
        tx.send(RibUpdate::ExplainAdvertisedRoute {
            peer: target,
            prefix: Prefix::V4(prefix),
            rd: None,
            labeled: false,
            source: None,
            reply,
        })
        .await
        .unwrap();
        let explain = explained.await.unwrap().unwrap();
        assert_eq!(
            explain.decision,
            crate::update::ExplainDecision::Advertise,
            "{case}"
        );
        let mods = &explain.modifications;
        let expected_local_pref = if rewritten { 0 } else { 200 };
        assert_eq!(mods.set_local_pref, Some(expected_local_pref), "{case}");
        assert_eq!(
            mods.communities_add.contains(&NO_EXPORT),
            rewritten,
            "{case}"
        );
        let stale = source_tagged || !add.is_empty();
        assert_eq!(mods.communities_remove.contains(&STALE), !stale, "{case}");
        assert!(
            !rewritten || !mods.communities_remove.contains(&NO_EXPORT),
            "{case}"
        );
        let gate = explain
            .gates
            .iter()
            .find(|step| step.gate == "llgr")
            .unwrap();
        assert_eq!(
            gate.detail.contains("LOCAL_PREF 0"),
            rewritten,
            "{case}: {}",
            gate.detail
        );
        drop(tx);
        handle.await.unwrap();
    }
}
