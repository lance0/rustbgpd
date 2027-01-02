use super::*;
use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::test_support::peer_v4;

fn with_vpn_no_advertise(mut route: VpnRibRoute) -> VpnRibRoute {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_ADVERTISE,
        ]));
    });
    route
}

fn make_vpn_v6_rib_route(peer: Ipv4Addr, local_pref: u32) -> VpnRibRoute {
    VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![MplsLabelEntry::try_new(300, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 2]),
            prefix: VpnPrefix::v6("2001:db8:442::".parse().unwrap(), 64).unwrap(),
        },
        next_hop: IpAddr::V6("2001:db8::1".parse().unwrap()),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    }
}

fn drain_vpn_delta(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> (Vec<VpnRibRoute>, Vec<crate::route::VpnRibRouteKey>) {
    let mut announced = Vec::new();
    let mut withdrawn = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        announced.extend(update.vpn_announce.iter().cloned());
        withdrawn.extend(update.vpn_withdraw);
    }
    (announced, withdrawn)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VpnRefresh {
    /// Grouped, proof refused: the group's VPN tombstone.
    RefusedProof,
    /// The same member after it left its group: its extra withdrawals.
    RefusedProofLeaver,
    /// A private peer that joined a group owing the key: its private table
    /// rides in as its proof.
    PrivateJoiner,
}

/// A dirty peer owes one VPN withdrawal. Without a proof (the refused
/// shapes) only its resync can send it: the VPN refresh answer waits for that
/// resync, which answers in its own turn, so the receiver sees the
/// withdrawal, then `BoRR` and `EoRR`. A private joiner carries its private
/// table into the group as its proof, so its answer withdraws the key
/// between its markers. Either way the key leaves before `EoRR` and nothing
/// withdraws it again. Red proof: with the shape's candidate left out of the
/// deferral, the answer goes out first and the resync withdraws a purged
/// route.
#[expect(
    clippy::too_many_lines,
    reason = "one transcript per shape refuses a VPN withdrawal, then refreshes and resyncs"
)]
fn vpn_refresh_follows_the_owed_withdrawal(shape: VpnRefresh) {
    use super::super::update_groups::RecoveryFallbackCause::AllocationFailure;
    use super::update_groups::peer_context_chain;
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    use std::collections::HashMap;
    let joiner = shape == VpnRefresh::PrivateJoiner;
    let (afi, safi) = (Afi::Ipv4, Safi::MplsVpn);
    let family = (afi, safi);
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let (writer, mut receiver) = mpsc::channel(4096);
    let mut up = super::update_groups_recovery::peer_up(
        peer,
        writer.clone(),
        joiner.then(peer_context_chain),
    );
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    {
        sendable_families.push(family);
        *is_ebgp = true;
    }
    manager.handle_update(up);
    assert_eq!(manager.vpn_grouped_member_of(peer).is_some(), !joiner);
    assert!(receiver.try_recv().unwrap().end_of_rib.contains(&family));
    let src = Ipv4Addr::new(192, 0, 2, 1);
    let rows = [1, 2].map(|n| make_vpn_rib_route(src, n, 100, 100));
    let [owed, kept] = rows.each_ref().map(VpnRibRoute::key);
    manager.handle_vpn_routes_received(peer_v4(src), rows.into(), vec![]);
    let mut held: HashMap<_, _> = drain_vpn_delta(&mut receiver)
        .0
        .iter()
        .map(|row| (row.key(), false))
        .collect();
    assert_eq!(
        held,
        HashMap::from([(owed.clone(), false), (kept.clone(), false)])
    );
    // Hold every production writer slot and fail the speculative proof allocation.
    let permits = writer.try_reserve_many(writer.max_capacity()).unwrap();
    if !joiner {
        manager
            .pending_group_admitted
            .fail_next_allocation_for_test();
    }
    manager.handle_vpn_routes_received(peer_v4(src), vec![], vec![owed.clone()]);
    if joiner {
        manager
            .replace_peer_export_policy_synchronously(peer, None)
            .unwrap();
        assert!(manager.vpn_grouped_member_of(peer).is_some());
        assert!(
            manager.pending_regroup_baseline[&peer]
                .vpn
                .contains_key(&owed.nlri_key)
        );
        assert!(!manager.pending_extra_withdraws.contains_key(&peer));
        let group = &manager.group_ribs[&manager.grouped_member_of(peer).unwrap()];
        assert!(group.vpn_tombstones.is_empty());
    } else {
        assert_eq!(
            manager.group_recovery_fallback(peer),
            Some(AllocationFailure)
        );
    }
    if shape == VpnRefresh::RefusedProofLeaver {
        manager
            .replace_peer_export_policy_synchronously(peer, Some(peer_context_chain()))
            .unwrap();
        assert!(manager.grouped_member_of(peer).is_none());
        assert!(!manager.pending_regroup_baseline.contains_key(&peer));
        assert!(
            manager.pending_extra_withdraws[&peer]
                .vpn
                .contains(&owed.nlri_key)
        );
    }
    assert!(manager.dirty_peers.contains(&peer));
    drop(permits);
    manager.send_route_refresh_response(peer, afi, safi);
    if !joiner {
        // Without a proof only the resync knows the withdrawal: the answer
        // waits for it. One tick: the resync answers in its own turn. The
        // tick's refresh-retry lane runs ahead of the resync and skips a
        // dirty peer.
        assert!(manager.pending_group_admitted.get(&peer).is_none());
        assert!(manager.pending_refresh[&peer].contains(&family));
        assert!(receiver.try_recv().is_err(), "answered ahead of the resync");
        manager.resync_dirty_peers_bounded();
    }
    let mut order = Vec::new();
    let mut observe = |receiver: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        while let Ok(update) = receiver.try_recv().map(delivered) {
            if update.refresh_markers.contains(&(afi, safi, BoRR)) {
                order.push("BoRR");
                for stale in held.values_mut() {
                    *stale = true;
                }
            }
            for key in update.vpn_withdraw {
                assert_eq!(key, owed);
                assert!(held.remove(&key).is_some(), "withdrawal of a purged route");
                order.push("W");
            }
            held.extend(update.vpn_announce.iter().map(|row| (row.key(), false)));
            if update.refresh_markers.contains(&(afi, safi, EoRR)) {
                order.push("EoRR");
                held.retain(|_, stale| !*stale);
            }
        }
    };
    observe(&mut receiver);
    // The joiner's private table rode into the group as its proof, so its
    // answer withdraws the owed key itself, between its markers; the resync
    // that clears it must not withdraw the purged key again.
    for _ in 0..8 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        observe(&mut receiver);
    }
    let expected = if joiner {
        ["BoRR", "W", "EoRR"]
    } else {
        ["W", "BoRR", "EoRR"]
    };
    assert_eq!(order, expected);
    assert_eq!(held, HashMap::from([(kept, false)]));
    assert!(!manager.pending_refresh.contains_key(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.resync_tick_pending());
}

/// A group member announces better routes for two keys that it holds from
/// another source, so both leave its view while the group keeps them. It has
/// no record of what it was sent. The withdrawal of the first key is refused
/// while the member is in sync, and the second key leaves while the member
/// waits for its resync with a full writer. The resync has to withdraw both.
#[test]
fn grouped_vpn_member_withdraws_the_keys_it_took_over_while_it_missed_sends() {
    use std::collections::HashSet;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let address = Ipv4Addr::new(192, 0, 2, 30);
    let member = peer_v4(address);
    let (writer, mut receiver) = mpsc::channel(8);
    let mut up = super::update_groups_recovery::peer_up(member, writer.clone(), None);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    {
        sendable_families.push((Afi::Ipv4, Safi::MplsVpn));
        *is_ebgp = true;
    }
    manager.handle_update(up);
    let group = manager.vpn_grouped_member_of(member).unwrap();
    while receiver.try_recv().map(delivered).is_ok() {}

    let source = Ipv4Addr::new(192, 0, 2, 1);
    let rows = [1, 2, 3].map(|n| make_vpn_rib_route(source, n, 100, 100));
    let [first, second, kept] = rows.each_ref().map(VpnRibRoute::key);
    manager.handle_vpn_routes_received(peer_v4(source), rows.into(), vec![]);
    let (held, _) = drain_vpn_delta(&mut receiver);
    let mut held: HashSet<_> = held.iter().map(VpnRibRoute::key).collect();
    assert_eq!(held.len(), 3);

    let take_over = |manager: &mut RibManager, n, key| {
        let better = make_vpn_rib_route(address, n, 100, 200);
        manager.handle_vpn_routes_received(member, vec![better], vec![]);
        let table = &manager.group_ribs[&group].table;
        assert_eq!(table.get_vpn(key).unwrap().peer, member);
        assert!(manager.dirty_peers.contains(&member));
    };
    // No route is sent without an export encoder.
    let encoder = manager.peer_export_encoders.remove(&member).unwrap();
    assert!(!manager.dirty_peers.contains(&member));
    take_over(&mut manager, 1, &first);
    manager.peer_export_encoders.insert(member, encoder);
    let permits = writer.try_reserve_many(writer.max_capacity()).unwrap();
    take_over(&mut manager, 2, &second);
    assert!(manager.pending_group_admitted.get(&member).is_none());
    drop(permits);

    for _ in 0..8 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        while let Ok(update) = receiver.try_recv().map(delivered) {
            for key in &update.vpn_withdraw {
                held.remove(key);
            }
            held.extend(update.vpn_announce.iter().map(VpnRibRoute::key));
        }
    }
    assert!(!manager.dirty_peers.contains(&member));
    assert_eq!(held, HashSet::from([kept]));
}

#[test]
fn grouped_vpn_refresh_settles_refused_proof_withdrawal_before_eorr() {
    vpn_refresh_follows_the_owed_withdrawal(VpnRefresh::RefusedProof);
}

#[test]
fn vpn_refused_proof_leaver_refresh_settles_withdrawal_before_borr() {
    vpn_refresh_follows_the_owed_withdrawal(VpnRefresh::RefusedProofLeaver);
}

#[test]
fn vpn_private_joiner_refresh_settles_the_regroup_baseline_withdrawal() {
    vpn_refresh_follows_the_owed_withdrawal(VpnRefresh::PrivateJoiner);
}

/// RFC 9252 section 7 distinguishes semantic SID ineligibility from malformed
/// UPDATE handling: keep the received route, but select only usable candidates.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one decoded fixture follows fallback, withdrawal, and recovery across three VPN export modes"
)]
fn vpn_srv6_invalid_sid_structure_uses_fallback_withdraws_and_recovers() {
    for (add_path, orr) in [(0, false), (2, false), (0, true)] {
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(192, 0, 2, 254)),
            BgpMetrics::new(),
        );
        if orr {
            let topology_peer = Ipv4Addr::new(10, 9, 9, 9);

            register_test_peer(&mut manager, peer_v4(topology_peer), 0);
            manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                session_id: 0,
                peer: peer_v4(topology_peer),
                announced: crate::orr::fixtures::square_topology(topology_peer),
                withdrawn: vec![],
            });
        }
        let target = PeerId::from_addr("192.0.2.30".parse().unwrap());
        let (out_tx, mut out_rx) = mpsc::channel(16);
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
            sendable_families: vpn_sendable(),
            is_ebgp: !orr,
            route_reflector_client: orr,
            sole_neighbor: false,
            orr_vantage: orr.then(vantage_at_node_a),
            add_path_send_families: if add_path > 0 {
                add_path_limits(vpn_sendable(), add_path)
            } else {
                vec![]
            },
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        });
        drain_vpn_delta(&mut out_rx);
        if orr {
            assert!(manager.orr.spf.contains_key(&vantage_at_node_a()));
        }

        let service = |block_length| {
            // L3 Service, SID Information, End.DT4, and six-byte SID Structure.
            // The full SID uses an implicit-null NLRI label and no transposition.
            let mut value = vec![5, 0, 34, 0, 1, 0, 30, 0];
            value.extend("2001:db8:111:1:1::".parse::<Ipv6Addr>().unwrap().octets());
            value.extend([0, 0, 19, 0, 1, 0, 6, block_length, 24, 16, 0, 0, 0]);
            let attribute = PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
                flags: 0xe0,
                type_code: 40,
                data: value.into(),
            });
            let mut encoded = Vec::new();
            rustbgpd_wire::attribute::encode_path_attributes(
                std::slice::from_ref(&attribute),
                &mut encoded,
                true,
                false,
            )
            .unwrap();
            assert_eq!(
                rustbgpd_wire::attribute::decode_path_attributes(&encoded, true, &[]).unwrap(),
                vec![attribute.clone()],
                "both fixtures must pass structural UPDATE decoding unchanged"
            );
            attribute
        };
        let mut fallback = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 10), 42, 3, 100);
        fallback.next_hop = "2001:db8::10".parse().unwrap();
        AttrSet::edit(&mut fallback.attributes, |attrs| attrs.push(service(40))); // Sum = 80.
        let mut invalid = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 11), 42, 3, 200);
        invalid.next_hop = "2001:db8::11".parse().unwrap();
        AttrSet::edit(&mut invalid.attributes, |attrs| attrs.push(service(100))); // Sum = 140 > 128.
        let key = fallback.nlri.key();

        manager.handle_vpn_routes_received(fallback.peer, vec![fallback.clone()], vec![]);
        let (announced, withdrawn) = drain_vpn_delta(&mut out_rx);
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].peer, fallback.peer);
        assert_eq!(withdrawn.len(), 0);

        manager.handle_vpn_routes_received(invalid.peer, vec![invalid.clone()], vec![]);
        assert_eq!(
            manager.ribs[&invalid.peer]
                .iter_vpn_for_nlri(&key)
                .next()
                .unwrap()
                .attributes,
            invalid.attributes,
            "semantic ineligibility must preserve received attributes for inspection"
        );
        assert_eq!(
            manager.loc_rib.get_vpn(&key).unwrap().peer,
            fallback.peer,
            "a higher LOCAL_PREF cannot make a SID structure exceeding 128 bits eligible"
        );
        let (announced, withdrawn) = drain_vpn_delta(&mut out_rx);
        assert!(
            announced.is_empty(),
            "the valid fallback remains advertised"
        );
        assert_eq!(withdrawn.len(), 0);

        manager.handle_vpn_routes_received(fallback.peer, vec![], vec![fallback.key()]);
        assert!(manager.loc_rib.get_vpn(&key).is_none());
        let (announced, withdrawn) = drain_vpn_delta(&mut out_rx);
        assert!(announced.is_empty());
        assert_eq!(withdrawn.len(), 1);
        assert_eq!(withdrawn[0].nlri_key, fallback.nlri.key());
        assert_eq!(withdrawn[0].path_id, u32::from(add_path > 0));
        assert_eq!(
            manager.ribs[&invalid.peer].iter_vpn_for_nlri(&key).count(),
            1
        );

        let mut recovered = invalid.clone();
        AttrSet::edit(&mut recovered.attributes, |attrs| {
            *attrs.last_mut().unwrap() = service(40);
        });
        manager.handle_vpn_routes_received(recovered.peer, vec![recovered.clone()], vec![]);
        assert_eq!(manager.loc_rib.get_vpn(&key).unwrap().peer, recovered.peer);
        let (announced, withdrawn) = drain_vpn_delta(&mut out_rx);
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].attributes, recovered.attributes);
        assert_eq!(withdrawn.len(), 0);

        manager.handle_vpn_routes_received(invalid.peer, vec![invalid.clone()], vec![]);
        assert!(manager.loc_rib.get_vpn(&key).is_none());
        assert_eq!(
            manager.ribs[&invalid.peer].iter_vpn_for_nlri(&key).count(),
            1
        );
        let (announced, withdrawn) = drain_vpn_delta(&mut out_rx);
        assert!(announced.is_empty());
        assert_eq!(withdrawn.len(), 1);
        assert_eq!(withdrawn[0].nlri_key, key);
    }
}

async fn query_vpn_group_label(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> String {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerUpdateGroup { peer, reply })
        .await
        .unwrap();
    response.await.unwrap()
}

async fn query_vpn_advertised(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> Vec<(String, PeerId)> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::TestQueryVpnAdvertised { peer, reply })
        .await
        .unwrap();
    response.await.unwrap()
}

/// RFC 9494 §4.2: ordinary GR preserves the higher preference even
/// while another source still has a fresh route.
#[tokio::test]
async fn vpn_gr_marks_stale_without_demotion() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let best_advertiser = Ipv4Addr::new(10, 0, 0, 1);
    let alternate_advertiser = Ipv4Addr::new(10, 0, 0, 3);
    let best_peer = peer_v4(best_advertiser);
    tx.send(registering_peer_up(best_peer, 0)).await.unwrap();
    let alternate_peer = peer_v4(alternate_advertiser);
    tx.send(registering_peer_up(alternate_peer, 0))
        .await
        .unwrap();

    // Same RD + prefix (octet) from both peers ⇒ same RIB key.
    let route_a = make_vpn_rib_route(best_advertiser, 31, 100, 200);
    let route_b = make_vpn_rib_route(alternate_advertiser, 31, 200, 100);
    assert_eq!(route_a.key(), route_b.key());
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: best_peer,
        announced: vec![route_a],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: alternate_peer,
        announced: vec![route_b],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let best_before = query_vpn_routes(&tx).await;
    assert_eq!(best_before.len(), 1);
    assert_eq!(best_before[0].peer, best_peer);

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: best_peer,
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

    let after_winner_gr = query_vpn_routes(&tx).await;
    assert_eq!(after_winner_gr.len(), 1);
    assert_eq!(
        after_winner_gr[0].peer, best_peer,
        "the preferred route keeps its normal rank"
    );
    assert!(after_winner_gr[0].is_stale);

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: alternate_peer,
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

    let after_last_gr = query_vpn_routes(&tx).await;
    assert_eq!(
        after_last_gr.len(),
        1,
        "GR must retain the stale VPN route instead of dropping the key"
    );
    assert_eq!(
        after_last_gr[0].peer, best_peer,
        "higher LOCAL_PREF still wins when both candidates are stale"
    );
    assert!(after_last_gr[0].is_stale);

    drop(tx);
    handle.await.unwrap();
}

/// A peer whose GR capability does NOT list (IPv4, `MplsVpn`) must have its
/// VPN routes withdrawn on GR entry and the withdrawal staged downstream.
#[tokio::test]
async fn vpn_gr_family_not_in_capability_is_withdrawn() {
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
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.vpn_announce.len(), 1);

    // GR capability carries only unicast: VPN is withdrawn, not retained.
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
        withdraw.vpn_withdraw,
        vec![key],
        "GR entry must withdraw VPN routes absent from the capability"
    );
    assert!(
        query_vpn_routes(&tx).await.is_empty(),
        "VPN absent from the GR capability must not be retained stale"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Re-advertisement during the restart window replaces the stale VPN route;
/// End-of-RIB clears the survivor's stale flag and removes (and withdraws
/// downstream) what was not re-advertised (RFC 4724 §4.1).
#[tokio::test]
async fn vpn_gr_eor_clears_stale() {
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

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let kept = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 60, 100, 100);
    let dropped = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 61, 100, 100);
    let kept_key = kept.key();
    let dropped_key = dropped.key();

    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![kept.clone(), dropped],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let announced = fixture_update(out_rx.recv()).await;
    assert_eq!(announced.vpn_announce.len(), 2);

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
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
    let stale = query_vpn_routes(&tx).await;
    assert_eq!(stale.len(), 2);
    assert!(stale.iter().all(|r| r.is_stale));

    // Only `kept` is re-advertised before End-of-RIB.
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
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
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();

    let after_eor = query_vpn_routes(&tx).await;
    assert_eq!(
        after_eor.len(),
        1,
        "the non-readvertised stale VPN route must be removed at End-of-RIB"
    );
    assert_eq!(after_eor[0].key(), kept_key);
    assert!(!after_eor[0].is_stale, "EoR must clear the stale flag");

    // The removal must be withdrawn downstream.
    loop {
        let update = fixture_update(out_rx.recv()).await;
        if update.vpn_withdraw.is_empty() {
            continue;
        }
        assert_eq!(update.vpn_withdraw, vec![dropped_key.clone()]);
        break;
    }

    drop(tx);
    handle.await.unwrap();
}

/// GR timer expiry without LLGR purges the stale VPN routes.
#[tokio::test]
async fn vpn_gr_timer_sweeps_stale_routes() {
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

    tx.send(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 2,
        stale_routes_time: 5,
        gr_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    })
    .await
    .unwrap();
    let stale = query_vpn_routes(&tx).await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].is_stale);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    assert!(
        query_vpn_routes(&tx).await.is_empty(),
        "GR timer expiry must sweep stale VPN routes"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A second GR entry while VPN routes are still stale deletes them
/// (RFC 4724 §4.1: no retention across consecutive restarts).
#[tokio::test]
async fn vpn_gr_consecutive_restart_deletes_stale_routes() {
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

    let gr_entry = || RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: source,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::MplsVpn)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    };
    tx.send(gr_entry()).await.unwrap();
    let stale = query_vpn_routes(&tx).await;
    assert_eq!(stale.len(), 1);
    assert!(stale[0].is_stale);

    tx.send(gr_entry()).await.unwrap();
    assert!(
        query_vpn_routes(&tx).await.is_empty(),
        "a route still stale at the next restart must be deleted, not re-marked"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Grouped and private VPN targets enforce RFC 1997 before and after export
/// policy for both `VPNv4` and `VPNv6`, withdraw prior state, and recover when the
/// restriction is removed.
///
/// Break-to-red: removing either single-best guard in `stage_vpn_routes`, or
/// retaining the guard while deleting its `withdraw_existing`, makes the
/// corresponding source/policy phase advertise or retain both exact keys.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario pins both VPN families across grouped/private source and policy transitions"
)]
async fn vpn_no_advertise_withdraws_grouped_and_private_single_best() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let grouped_a = PeerId::from_addr("192.0.2.30".parse().unwrap());
    let grouped_b = PeerId::from_addr("192.0.2.31".parse().unwrap());
    let private = PeerId::from_addr("192.0.2.32".parse().unwrap());
    let families = vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)];
    let mut receivers = Vec::new();

    for (peer, peer_context) in [(grouped_a, false), (grouped_b, false), (private, true)] {
        let (out_tx, mut out_rx) = mpsc::channel(16);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: out_tx,
            export_policy: Some(super::unicast::no_advertise_removal_chain(peer_context)),
            sendable_families: families.clone(),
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
        receivers.push((peer, out_rx));
    }

    let group = query_vpn_group_label(&tx, grouped_a).await;
    assert!(group.starts_with("group:"));
    assert_eq!(query_vpn_group_label(&tx, grouped_b).await, group);
    assert_eq!(
        query_vpn_group_label(&tx, private).await,
        "policy_peer_context"
    );

    let source = Ipv4Addr::new(198, 51, 100, 10);
    let v4 = make_vpn_rib_route(source, 42, 200, 200);
    let v6 = make_vpn_v6_rib_route(source, 200);
    let expected_keys: HashSet<_> = [v4.key(), v6.key()].into_iter().collect();

    tx.send(registering_peer_up(peer_v4(source), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![v4.clone(), v6.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    for (_, out_rx) in &mut receivers {
        let (announced, withdrawn) = drain_vpn_delta(out_rx);
        assert_eq!(announced.len(), 2);
        assert_eq!(withdrawn.len(), 0);
    }

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![
            with_vpn_no_advertise(v4.clone()),
            with_vpn_no_advertise(v6.clone()),
        ],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    for (peer, out_rx) in &mut receivers {
        let (announced, withdrawn) = drain_vpn_delta(out_rx);
        assert!(announced.is_empty());
        assert_eq!(withdrawn.len(), 2, "each VPN identity withdraws once");
        assert_eq!(withdrawn.into_iter().collect::<HashSet<_>>(), expected_keys);
        assert_eq!(
            query_vpn_advertised(&tx, PeerId::from_addr((*peer).addr()))
                .await
                .len(),
            0
        );
    }
    for route in [&v4, &v6] {
        let grouped_explain = query_explain_advertised_vpn_route(
            &tx,
            grouped_a,
            route.inner_prefix(),
            route.nlri.route_distinguisher,
        )
        .await;
        let private_explain = query_explain_advertised_vpn_route(
            &tx,
            private,
            route.inner_prefix(),
            route.nlri.route_distinguisher,
        )
        .await;
        assert!(grouped_explain.update_group_id.is_some());
        assert!(private_explain.update_group_id.is_none());
        assert_eq!(
            grouped_explain.decision,
            crate::update::ExplainDecision::Deny
        );
        assert_eq!(private_explain.decision, grouped_explain.decision);
        assert_eq!(
            grouped_explain
                .gates
                .last()
                .map(|gate| (gate.gate, gate.code)),
            Some(("no_advertise", "no_advertise_suppressed"))
        );
        assert_eq!(
            private_explain
                .gates
                .last()
                .map(|gate| (gate.gate, gate.code)),
            grouped_explain
                .gates
                .last()
                .map(|gate| (gate.gate, gate.code))
        );
        assert_eq!(grouped_explain.modifications.communities_remove.len(), 0);
    }

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced: vec![v4.clone(), v6.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    for (_, out_rx) in &mut receivers {
        let (announced, withdrawn) = drain_vpn_delta(out_rx);
        assert_eq!(announced.len(), 2);
        assert_eq!(withdrawn.len(), 0);
    }

    for (peer, _) in &receivers {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: PeerId::from_addr((*peer).addr()),
            export_policy: Some(super::unicast::no_advertise_addition_chain(
                *peer == private,
            )),
            reply,
        })
        .await
        .unwrap();
        response.await.unwrap().unwrap();
    }
    let _ = query_vpn_routes(&tx).await;
    for (peer, out_rx) in &mut receivers {
        let (announced, withdrawn) = drain_vpn_delta(out_rx);
        assert!(announced.is_empty());
        assert_eq!(withdrawn.len(), 2, "each VPN identity withdraws once");
        assert_eq!(withdrawn.into_iter().collect::<HashSet<_>>(), expected_keys);
        assert_eq!(
            query_vpn_advertised(&tx, PeerId::from_addr((*peer).addr()))
                .await
                .len(),
            0
        );
    }
    for route in [&v4, &v6] {
        let grouped_explain = query_explain_advertised_vpn_route(
            &tx,
            grouped_a,
            route.inner_prefix(),
            route.nlri.route_distinguisher,
        )
        .await;
        let private_explain = query_explain_advertised_vpn_route(
            &tx,
            private,
            route.inner_prefix(),
            route.nlri.route_distinguisher,
        )
        .await;
        assert!(grouped_explain.update_group_id.is_some());
        assert!(private_explain.update_group_id.is_none());
        assert_eq!(
            grouped_explain.decision,
            crate::update::ExplainDecision::Deny
        );
        assert_eq!(private_explain.decision, grouped_explain.decision);
        assert_eq!(
            grouped_explain
                .gates
                .last()
                .map(|gate| (gate.gate, gate.code)),
            Some(("no_advertise", "no_advertise_policy_suppressed"))
        );
        assert_eq!(
            private_explain
                .gates
                .last()
                .map(|gate| (gate.gate, gate.code)),
            grouped_explain
                .gates
                .last()
                .map(|gate| (gate.gate, gate.code))
        );
        assert!(
            grouped_explain
                .modifications
                .communities_add
                .contains(&rustbgpd_wire::COMMUNITY_NO_ADVERTISE)
        );
    }

    for (peer, _) in &receivers {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: PeerId::from_addr((*peer).addr()),
            export_policy: Some(super::unicast::no_advertise_removal_chain(*peer == private)),
            reply,
        })
        .await
        .unwrap();
        response.await.unwrap().unwrap();
    }
    let _ = query_vpn_routes(&tx).await;
    for (_, out_rx) in &mut receivers {
        let (announced, withdrawn) = drain_vpn_delta(out_rx);
        assert_eq!(announced.len(), 2);
        assert_eq!(withdrawn.len(), 0);
    }

    drop(tx);
    handle.await.unwrap();
}

/// VPN Add-Path removes source- and policy-scoped candidates before assigning
/// outbound ranks, compacts survivors, and withdraws stale ranks.
///
/// Break-to-red: deleting either Add-Path guard, or moving it after the rank
/// increment, leaves the scoped best/rank hole or retains a policy-scoped rank.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario proves source suppression, policy suppression, rank compaction, stale cleanup, and recovery"
)]
async fn vpn_add_path_no_advertise_compacts_and_withdraws_ranks() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());
    let target = PeerId::from_addr("192.0.2.40".parse().unwrap());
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
        export_policy: Some(super::unicast::no_advertise_removal_chain(false)),
        sendable_families: vpn_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits(vpn_sendable(), 2),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut out_rx).await;
    assert_eq!(query_vpn_group_label(&tx, target).await, "add_path_send");

    let best = make_vpn_rib_route(Ipv4Addr::new(198, 51, 100, 11), 43, 100, 200);
    let second = make_vpn_rib_route(Ipv4Addr::new(198, 51, 100, 12), 43, 200, 100);
    let nlri_key = best.nlri.key();
    for route in [&best, &second] {
        tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
        tx.send(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route.clone()],
            withdrawn: vec![],
        })
        .await
        .unwrap();
    }
    let _ = query_vpn_routes(&tx).await;
    let initial = drain_final_vpn(&mut out_rx);
    assert_eq!(initial.len(), 2);
    assert_eq!(
        initial[&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 1
        }]
            .peer,
        best.peer
    );
    assert_eq!(
        initial[&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 2
        }]
            .peer,
        second.peer
    );

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: best.peer,
        announced: vec![with_vpn_no_advertise(best.clone())],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    let (announced, withdrawn) = drain_vpn_delta(&mut out_rx);
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].path_id, 1);
    assert_eq!(announced[0].peer, second.peer);
    assert_eq!(
        withdrawn,
        vec![crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 2
        }]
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
    response.await.unwrap().unwrap();
    let _ = query_vpn_routes(&tx).await;
    let (announced, withdrawn) = drain_vpn_delta(&mut out_rx);
    assert!(announced.is_empty());
    assert_eq!(
        withdrawn,
        vec![crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 1
        }]
    );
    assert_eq!(query_vpn_advertised(&tx, target).await.len(), 0);

    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: Some(super::unicast::no_advertise_removal_chain(false)),
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
    let _ = query_vpn_routes(&tx).await;
    let recovered = drain_final_vpn(&mut out_rx);
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        recovered[&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 1
        }]
            .peer,
        second.peer
    );

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: best.peer,
        announced: vec![best.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    let recovered = drain_final_vpn(&mut out_rx);
    assert_eq!(recovered.len(), 2);
    assert_eq!(
        recovered[&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 1
        }]
            .peer,
        best.peer
    );
    assert_eq!(
        recovered[&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 2
        }]
            .peer,
        second.peer
    );

    drop(tx);
    handle.await.unwrap();
}

/// A received VPN route must be reflected to an eligible (eBGP-export) peer,
/// and a withdrawal must be staged with the RD + prefix key.
#[tokio::test]
async fn vpn_routes_received_reflects_and_withdraws_to_eligible_peer() {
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

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    let key = route.key();

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert!(update.announce.is_empty());
    assert_eq!(update.unicast_withdrawals().count(), 0);
    assert_eq!(update.vpn_announce.len(), 1);
    assert_eq!(update.vpn_announce[0].key(), key);
    assert_eq!(
        update.vpn_announce[0].nlri, route.nlri,
        "RD + label stack must pass through reflection verbatim"
    );
    assert_eq!(update.vpn_announce[0].next_hop, route.next_hop);
    assert_eq!(update.vpn_withdraw.len(), 0);

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![key.clone()],
    })
    .await
    .unwrap();

    let withdraw = fixture_update(out_rx.recv()).await;
    assert!(withdraw.vpn_announce.is_empty());
    assert_eq!(withdraw.vpn_withdraw, vec![key]);

    drop(tx);
    handle.await.unwrap();
}

/// RFC 9234 section 5 applies only to IPv4/IPv6 unicast. A VPN route that
/// carries OTC is still exported toward a peer for which the local role is
/// Customer, where E2 would block the same route on unicast.
#[tokio::test]
async fn vpn_route_with_otc_is_not_suppressed_toward_customer_role_peer() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    tx.send(RibUpdate::SetPeerExportContext {
        peer: target,
        session_id: 7,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    })
    .await
    .unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 7,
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

    let mut route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64512));
    });

    tx.send(registering_peer_up(peer_v4(Ipv4Addr::new(10, 0, 0, 1)), 0))
        .await
        .unwrap();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(10, 0, 0, 1)),
        announced: vec![route.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert!(update.otc_blocked.is_empty());
    assert_eq!(update.vpn_announce.len(), 1);
    assert_eq!(update.vpn_announce[0].key(), route.key());
    assert!(
        update.vpn_announce[0]
            .attributes
            .iter()
            .any(|attr| matches!(attr, PathAttribute::OnlyToCustomer(64512)))
    );

    drop(tx);
    handle.await.unwrap();
}

/// RFC 7911 VPN receive: distinct path IDs for the same RD+prefix are
/// distinct Adj-RIB-In entries, and a withdraw keyed by path ID removes
/// only that one — the surviving path takes over the Loc-RIB best.
#[tokio::test]
async fn vpn_addpath_ingest_distinct_path_ids_stored_and_withdrawn_independently() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let mut path_1 = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 200);
    path_1.path_id = 1;
    let mut path_2 = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 31, 100, 100);
    path_2.path_id = 2;
    assert_eq!(path_1.nlri.key(), path_2.nlri.key());
    assert_ne!(path_1.key(), path_2.key());

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![path_1.clone(), path_2.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let best = query_vpn_routes(&tx).await;
    assert_eq!(best.len(), 1, "one Loc-RIB best per RD+prefix identity");
    assert_eq!(
        best[0].path_id, 1,
        "the higher-LOCAL_PREF received path wins"
    );

    // Withdraw ONLY path 1 — path 2 must survive and take over.
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![path_1.key()],
    })
    .await
    .unwrap();
    let best = query_vpn_routes(&tx).await;
    assert_eq!(best.len(), 1, "path 2 must survive a path-1-only withdraw");
    assert_eq!(best[0].path_id, 2);

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![],
        withdrawn: vec![path_2.key()],
    })
    .await
    .unwrap();
    assert!(query_vpn_routes(&tx).await.is_empty());

    drop(tx);
    handle.await.unwrap();
}

/// RFC 7911 VPN send: an Add-Path-send target receives up to `send_max`
/// candidates per RD+prefix with outbound path IDs 1..=N ranked by the VPN
/// tiebreak, a non-Add-Path target keeps single-best (`path_id = 0`), and
/// a source withdraw shrinks the staged set by outbound path ID.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Add-Path top-N, single-best parity, and withdraw re-ranking in one scenario"
)]
async fn vpn_addpath_send_stages_top_n_and_single_best_unchanged() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let addpath_target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (addpath_out_tx, mut addpath_out) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: addpath_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: addpath_out_tx,
        export_policy: None,
        sendable_families: vpn_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::MplsVpn)], 2),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    })
    .await
    .unwrap();
    drain_eor(&mut addpath_out).await;

    let plain_target = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let (plain_out_tx, mut plain_out) = mpsc::channel(64);
    tx.send(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer: plain_target,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: plain_out_tx,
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
    drain_eor(&mut plain_out).await;

    // Same RD+prefix from three sources, ranked by LOCAL_PREF: 300 > 200 > 100.
    let best = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 11), 31, 100, 300);
    let second = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 12), 31, 200, 200);
    let third = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 13), 31, 300, 100);
    let nlri_key = best.nlri.key();
    for route in [&best, &second, &third] {
        tx.send(registering_peer_up(route.peer, 0)).await.unwrap();
        tx.send(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: route.peer,
            announced: vec![route.clone()],
            withdrawn: vec![],
        })
        .await
        .unwrap();
    }
    let _ = query_vpn_routes(&tx).await; // sync point

    let staged = drain_final_vpn(&mut addpath_out);
    assert_eq!(
        staged.len(),
        2,
        "family-local limit=2 overrides scalar send_max=3"
    );
    let rank_1 = staged
        .get(&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 1,
        })
        .expect("outbound path_id 1 staged");
    let rank_2 = staged
        .get(&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 2,
        })
        .expect("outbound path_id 2 staged");
    assert_eq!(rank_1.next_hop, best.next_hop, "rank 1 = best by tiebreak");
    assert_eq!(rank_2.next_hop, second.next_hop, "rank 2 = runner-up");

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: addpath_target,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await;
    let refreshed = drain_final_vpn(&mut addpath_out);
    assert_eq!(
        refreshed.len(),
        2,
        "route refresh preserves the family-local VPN cap"
    );

    let plain_staged = drain_final_vpn(&mut plain_out);
    assert_eq!(plain_staged.len(), 1, "non-Add-Path peer stays single-best");
    let single = plain_staged
        .get(&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 0,
        })
        .expect("single-best staged at path_id 0");
    assert_eq!(single.next_hop, best.next_hop);

    // The best source withdraws: the staged top-2 becomes {second, third}
    // re-ranked as path IDs 1..2; the diff withdraws by outbound path ID.
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: best.peer,
        announced: vec![],
        withdrawn: vec![best.key()],
    })
    .await
    .unwrap();
    let _ = query_vpn_routes(&tx).await; // sync point

    let staged = drain_final_vpn(&mut addpath_out);
    // drain_final_vpn folds over the earlier state: ranks 1..2 re-announced.
    let rank_1 = staged
        .get(&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 1,
        })
        .expect("outbound path_id 1 restaged after withdraw");
    let rank_2 = staged
        .get(&crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 2,
        })
        .expect("outbound path_id 2 restaged after withdraw");
    assert_eq!(rank_1.next_hop, second.next_hop);
    assert_eq!(rank_2.next_hop, third.next_hop);

    drop(tx);
    handle.await.unwrap();
}

/// RFC 4456 eligibility on VPN reflection: a non-client iBGP route is
/// reflected to RR clients, suppressed toward other non-clients, and never
/// echoed back to the source.
#[tokio::test]
async fn vpn_rr_reflects_non_client_route_to_clients_only() {
    let (tx, rx) = mpsc::channel(64);
    let cluster_id = Some(Ipv4Addr::new(10, 0, 0, 100));
    let manager = RibManager::new(rx, dummy_query_rx(), None, cluster_id, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let client = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let non_client = peer_v4(Ipv4Addr::new(10, 0, 0, 3));

    let mut rxs = Vec::new();
    for (peer, is_client) in [(source, false), (client, true), (non_client, false)] {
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
            sendable_families: vpn_sendable(),
            is_ebgp: false,
            route_reflector_client: is_client,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: Vec::new(),
            negotiated_llgr_families: Vec::new(),
        })
        .await
        .unwrap();
        drain_eor(&mut out_rx).await;
        rxs.push(out_rx);
    }
    let mut non_client_rx = rxs.pop().unwrap();
    let mut client_rx = rxs.pop().unwrap();
    let mut source_rx = rxs.pop().unwrap();

    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 32, 100, 100);
    let key = route.key();
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();

    let reflected = fixture_update(client_rx.recv()).await;
    assert_eq!(reflected.vpn_announce.len(), 1);
    assert_eq!(reflected.vpn_announce[0].key(), key);

    let non_client_echo =
        tokio::time::timeout(Duration::from_millis(50), non_client_rx.recv()).await;
    assert!(
        non_client_echo.is_err(),
        "non-client iBGP route must not be reflected to another non-client"
    );
    let source_echo = tokio::time::timeout(Duration::from_millis(50), source_rx.recv()).await;
    assert!(
        source_echo.is_err(),
        "VPN routes must not be reflected back to the source peer"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A same-peer relabel (same RD + prefix key, new MPLS label stack) must be
/// re-advertised: the label is route data with no analog in the BGP-LS
/// template, and `vpn_routes_equal` must catch the `nlri` change.
#[tokio::test]
async fn vpn_same_peer_relabel_triggers_re_advertise() {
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

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 33, 100, 100);
    let relabeled = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 33, 200, 100);
    assert_eq!(
        route.key(),
        relabeled.key(),
        "label must not change the key"
    );

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let first = fixture_update(out_rx.recv()).await;
    assert_eq!(first.vpn_announce.len(), 1);
    assert_eq!(first.vpn_announce[0].nlri.labels[0].label, 100);

    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![relabeled],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let second = fixture_update(out_rx.recv()).await;
    assert_eq!(
        second.vpn_announce.len(),
        1,
        "same-peer relabel must re-advertise"
    );
    assert_eq!(second.vpn_announce[0].nlri.labels[0].label, 200);

    drop(tx);
    handle.await.unwrap();
}

/// A dirty-resync (here: an export-policy replace, which forces a full
/// restage against the real Adj-RIB-Out) must not re-send a VPN route whose
/// staged form is unchanged.
#[tokio::test]
async fn vpn_dirty_resync_equality_skip_does_not_resend_unchanged_route() {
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

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 34, 100, 100);
    tx.send(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![route],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    let first = fixture_update(out_rx.recv()).await;
    assert_eq!(first.vpn_announce.len(), 1);

    // Policy replace marks the peer dirty and runs a full resync; the staged
    // route equals the committed Adj-RIB-Out entry, so nothing is re-sent.
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: target,
        export_policy: None,
        reply: reply_tx,
    })
    .await
    .unwrap();
    reply_rx.await.unwrap().unwrap();

    let resend = tokio::time::timeout(Duration::from_millis(50), out_rx.recv()).await;
    assert!(
        resend.is_err(),
        "unchanged VPN route must be skipped by the dirty-resync equality check"
    );

    drop(tx);
    handle.await.unwrap();
}

/// A peer that comes up after the VPN table converged must receive the full
/// table in its initial dump, followed by the SAFI-128 `EoR`.
#[tokio::test]
async fn send_initial_table_includes_vpn_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 35, 100, 100);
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
    assert!(update.announce.is_empty());
    assert_eq!(update.vpn_announce.len(), 1);
    assert_eq!(update.vpn_announce[0].key(), key);
    assert_eq!(update.vpn_withdraw.len(), 0);

    let eor = fixture_update(out_rx.recv()).await;
    assert_eq!(eor.end_of_rib, vpn_sendable());

    drop(tx);
    handle.await.unwrap();
}

/// A plain ROUTE-REFRESH request for (IPv4, `MplsVpn`) must replay the staged
/// VPN routes between the BoRR/EoRR markers.
#[tokio::test]
async fn route_refresh_vpn_re_advertises_routes() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let handle = tokio::spawn(manager.run());

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    tx.send(registering_peer_up(source, 0)).await.unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 0, 1), 36, 100, 100);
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

    let _initial = fixture_update(out_rx.recv()).await;
    let _eor = fixture_update(out_rx.recv()).await;

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        session_id: 0,
        peer: target,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    })
    .await
    .unwrap();

    let update = fixture_update(out_rx.recv()).await;
    assert!(update.announce.is_empty());
    assert_eq!(update.unicast_withdrawals().count(), 0);
    assert_eq!(update.vpn_announce.len(), 1);
    assert_eq!(update.vpn_announce[0].key(), key);
    assert_eq!(update.vpn_withdraw.len(), 0);
    assert_eq!(update.end_of_rib, vec![(Afi::Ipv4, Safi::MplsVpn)]);
    assert_eq!(
        update.refresh_markers,
        vec![
            (
                Afi::Ipv4,
                Safi::MplsVpn,
                rustbgpd_wire::RouteRefreshSubtype::BoRR
            ),
            (
                Afi::Ipv4,
                Safi::MplsVpn,
                rustbgpd_wire::RouteRefreshSubtype::EoRR
            ),
        ]
    );

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn vpn_peer_down_during_refresh_clears_stale_state() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer_addr = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(peer_addr);

    manager.handle_vpn_routes_received(
        peer,
        vec![make_vpn_rib_route(peer_addr, 26, 100, 100)],
        vec![],
    );
    manager.handle_update(registering_peer_up(peer, 0));
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        session_id: 0,
        peer,
        afi: Afi::Ipv4,
        safi: Safi::MplsVpn,
    });
    assert!(
        manager
            .refresh_stale_vpn
            .get(&peer)
            .is_some_and(|stale| stale.len() == 1),
        "BoRR must snapshot the peer's Adj-RIB-In VPN keys as stale"
    );

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    assert!(
        !manager.refresh_stale_vpn.contains_key(&peer),
        "peer-down during an active refresh must clear the VPN stale snapshot"
    );
    assert!(!manager.refresh_in_progress.contains_key(&peer));
    assert!(
        manager
            .refresh_stale_counts
            .keys()
            .all(|(stale_peer, _, _)| *stale_peer != peer),
        "peer-down must drop the peer's refresh-stale counters"
    );
}

// --- RFC 9107 VPN-ORR: per-vantage best selection for SAFI 128 ---

/// Answers to readiness queries already queued when one VPN UPDATE is applied
/// directly, without the actor loop. Its per-peer distribution loop is the
/// only seam on this path that can serve the dedicated readiness lane.
fn readiness_answered_during_vpn_distribution(receivers: u8) -> bool {
    let (ingress_tx, rx) = mpsc::channel(8);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_readiness_queries(readiness_rx);
    let mut outbound = Vec::new();
    for index in 0..receivers {
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id: 0,
            peer: peer_v4(Ipv4Addr::new(10, 0, 1, index + 2)),
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: vpn_sendable(),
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
    register_deferred_test_peer(
        &mut manager,
        &ingress_tx,
        peer_v4(Ipv4Addr::new(10, 0, 1, 1)),
        0,
    );
    let (reply, mut response) = oneshot::channel();
    readiness_tx
        .try_send(RibReadinessQuery::LocRibCount {
            reply,
            enqueued: Instant::now(),
        })
        .unwrap();
    let route = make_vpn_rib_route(Ipv4Addr::new(10, 0, 1, 1), 31, 100, 100);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(10, 0, 1, 1)),
        announced: vec![route],
        withdrawn: vec![],
    });
    for outbound_rx in &mut outbound {
        let (announced, _) = drain_vpn_delta(outbound_rx);
        assert_eq!(
            announced.len(),
            1,
            "every receiver got the distributed route"
        );
    }
    response.try_recv().is_ok()
}

/// One VPN UPDATE is applied without a readiness owner, and one member's
/// distribution work can be large. A readiness query queued before it must
/// be answered at a peer boundary of that loop, not after the whole pass.
/// With no receiver the loop never runs and nothing else on this path can
/// answer, which pins the per-peer loop as the serving seam.
#[tokio::test]
async fn vpn_distribution_serves_readiness_at_each_peer_boundary() {
    assert!(readiness_answered_during_vpn_distribution(3));
    assert!(!readiness_answered_during_vpn_distribution(0));
}

/// A withdrawal can leave a tombstone that returns no insertion headroom, so
/// re-announcing withdrawn keys on a full table can force a rehash inside the
/// UPDATE. A large VPN key index is sharded, so that rehash is one shard's;
/// the route bodies live in a slab whose freed slots the re-announcements
/// reuse.
#[test]
fn vpn_withdraw_and_reannounce_on_a_full_table_grows_at_most_one_shard_each() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(10, 0, 4, 1);
    let peer = peer_v4(source);
    manager.handle_update(registering_peer_up(peer, 0));
    let route = |n: u32, local_pref| {
        let mut route = make_vpn_rib_route(source, 0, 100, local_pref);
        route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0a40_0000 + n), 32).unwrap();
        route
    };
    let total = 20_480;
    for batch in (0..total).collect::<Vec<u32>>().chunks(80) {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer,
            announced: batch.iter().map(|&n| route(n, 100)).collect(),
            withdrawn: vec![],
        });
    }
    let (before, slab_before) = manager.ribs[&peer].vpn_storage_capacities();
    assert_eq!(before.len(), 16, "large key index is sharded");

    let churn: Vec<u32> = (0..total).step_by(8).collect();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer,
        announced: churn.iter().map(|&n| route(n, 200)).collect(),
        withdrawn: churn.iter().map(|&n| route(n, 100).key()).collect(),
    });
    let (after, slab_after) = manager.ribs[&peer].vpn_storage_capacities();
    for (before, after) in before.iter().zip(&after) {
        assert!(after <= &(before * 2), "a shard grew more than once");
    }
    assert_eq!(
        slab_after, slab_before,
        "re-announcements reuse freed slots"
    );
    assert_eq!(
        manager.ribs[&peer].vpn_len(),
        usize::try_from(total).unwrap()
    );
    for n in churn {
        let selected = manager.loc_rib.get_vpn(&route(n, 200).nlri.key()).unwrap();
        assert_eq!(selected.local_pref_attr(), Some(200));
    }
}

/// The initial dump to a VPN Add-Path-send peer collects every Adj-RIB-In
/// VPN identity slot by slot: 240 vacant source slots add at least one
/// `initial_inventory` answer each.
#[test]
fn vpn_add_path_initial_inventory_checkpoints_vacant_slots() {
    let inventory = |vacated: u8| {
        let (mut manager, _readiness_tx) = super::llgr_promotion::readiness_manager();
        manager.test_force_ungrouped = true;
        let source = Ipv4Addr::new(10, 0, 0, 1);
        let peer = peer_v4(source);
        manager.handle_update(registering_peer_up(peer, 0));
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer,
            announced: (0..8 + vacated)
                .map(|index| make_vpn_rib_route(source, index, 100, 100))
                .collect(),
            withdrawn: Vec::new(),
        });
        drain_route_chunks(&mut manager);
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer,
            announced: Vec::new(),
            withdrawn: (8..8 + vacated)
                .map(|index| make_vpn_rib_route(source, index, 100, 100).key())
                .collect(),
        });
        drain_route_chunks(&mut manager);
        assert_eq!(manager.ribs[&peer].vpn_len(), 8);
        let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
        let (outbound_tx, _outbound_rx) = mpsc::channel(64);
        let observed = owned_checkpoints(&mut manager, |manager| {
            manager.handle_update(RibUpdate::PeerUp {
                supersedes: None,
                per_client_best: false,
                interpret_rfc1997: true,
                session_id: 0,
                peer: target,
                peer_asn: 65000,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: None,
                sendable_families: vpn_sendable(),
                is_ebgp: true,
                route_reflector_client: false,
                sole_neighbor: false,
                orr_vantage: None,
                add_path_send_families: add_path_limits([(Afi::Ipv4, Safi::MplsVpn)], 3),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            });
        });
        observed
            .iter()
            .filter(|(stage, _)| *stage == "initial_inventory")
            .count()
    };
    let (dense, sparse) = (inventory(0), inventory(240));
    assert!(
        sparse >= dense + 240,
        "initial_inventory checkpoints {dense} dense, {sparse} with 240 vacant slots"
    );
}
