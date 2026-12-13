use super::*;
use crate::PeerId;
use crate::test_support::peer_v4;

fn test_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn peer_up(manager: &mut RibManager, peer: PeerId, session_id: u64) {
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
        outbound_tx,
        export_policy: None,
        sendable_families: Vec::new(),
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        add_path_send_max: 0,
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
}

fn stable_overlay(manager: &mut RibManager) {
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 200));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut rib = AdjRibIn::new(source);
    rib.insert(make_route(
        prefix,
        match source.addr() {
            IpAddr::V4(source) => source,
            IpAddr::V6(_) => unreachable!(),
        },
    ));
    manager.ribs.insert(source, rib);
    manager.register_unicast_announcer(source, Prefix::V4(prefix));
    manager.peer_unexportable.insert(
        peer_v4(Ipv4Addr::new(192, 0, 2, 200)),
        HashSet::from([ExactExportKey::Unicast(Prefix::V4(prefix), 0)]),
    );
}

#[test]
fn collision_and_stale_peer_down_skip_full_exact_export_prune() {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let mut manager = test_manager();
    stable_overlay(&mut manager);
    peer_up(&mut manager, peer, 1);
    peer_up(&mut manager, peer, 2);

    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 1,
    });
    assert_eq!(manager.test_exact_export_full_prune_calls, 0);

    peer_up(&mut manager, peer, 3);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24);
    let identity = ExactExportKey::Unicast(Prefix::V4(prefix), 0);
    let mut rib = AdjRibIn::new(peer);
    rib.insert(make_route(prefix, Ipv4Addr::new(192, 0, 2, 1)));
    manager.ribs.insert(peer, rib);
    manager.register_unicast_announcer(peer, Prefix::V4(prefix));
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 202));
    manager
        .peer_unexportable
        .insert(target, HashSet::from([identity]));
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 3,
    });
    assert_eq!(
        manager.test_exact_export_full_prune_calls, 0,
        "collision failover must use targeted retirement, not rebuild every live identity"
    );
    assert!(
        !manager.peer_unexportable.contains_key(&target),
        "failover must retire the departed session's identity through targeted cleanup"
    );
}

#[test]
fn authoritative_peer_down_keeps_full_exact_export_prune() {
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 201));
    let dead = ExactExportKey::Unicast(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
        0,
    );
    for (peer, session_id, register) in [
        (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 7, false),
        (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)), 8, true),
    ] {
        let mut manager = test_manager();
        manager
            .peer_unexportable
            .insert(target, HashSet::from([dead.clone()]));
        if register {
            peer_up(&mut manager, PeerId::from_addr(peer), session_id);
        }
        manager.handle_update(RibUpdate::PeerDown {
            peer: PeerId::from_addr(peer),
            session_id,
        });
        assert_eq!(manager.test_exact_export_full_prune_calls, 1);
        assert!(!manager.peer_unexportable.contains_key(&target));
    }
}

fn all_family_rib(peer: PeerId) -> (AdjRibIn, HashSet<ExactExportKey>) {
    let source = match peer.addr() {
        IpAddr::V4(peer) => peer,
        IpAddr::V6(_) => unreachable!(),
    };
    let unicast = make_route(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24), source);
    let flowspec = make_flowspec_route(source);
    let evpn = make_evpn_imet(source, 101);
    let bgpls = make_bgpls_route(source, 0x41, 100);
    let vpn = make_vpn_rib_route(source, 41, 1041, 100);
    let labeled = make_labeled_rib_route(source, 42, 1042, 100);
    let rtc = make_rtc_rib_route(source, 43, 100);
    let identities = HashSet::from([
        ExactExportKey::Unicast(unicast.prefix, unicast.path_id).nlri_identity(),
        ExactExportKey::FlowSpec(flowspec.selection_key()).nlri_identity(),
        ExactExportKey::Evpn(evpn.key()).nlri_identity(),
        ExactExportKey::BgpLs(bgpls.key()).nlri_identity(),
        ExactExportKey::Vpn(vpn.key()).nlri_identity(),
        ExactExportKey::Labeled(labeled.key()).nlri_identity(),
        ExactExportKey::Rtc(rtc.key()).nlri_identity(),
    ]);
    let mut rib = AdjRibIn::new(peer);
    rib.insert(unicast);
    rib.insert_flowspec(flowspec);
    rib.insert_evpn(evpn);
    rib.insert_bgpls(bgpls);
    rib.insert_vpn(vpn);
    rib.insert_labeled(labeled);
    rib.insert_rtc(rtc);
    (rib, identities)
}

#[test]
fn peer_clear_retires_departing_exact_export_identities_for_all_families() {
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 4));
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 4));
    let (rib, identities) = all_family_rib(source);
    assert_eq!(identities.len(), 7);
    let mut manager = test_manager();
    manager.ribs.insert(source, rib);
    manager.peer_unexportable.insert(target, identities.clone());

    manager.peer_down_teardown(source);

    let retained = manager.peer_unexportable.get(&target);
    for identity in identities {
        assert!(
            retained.is_none_or(|overlay| !overlay.contains(&identity)),
            "departing family identity remained live: {identity:?}"
        );
    }
    assert_eq!(manager.test_exact_export_full_prune_calls, 0);
}

#[test]
fn targeted_retirement_preserves_duplicate_source_identity() {
    let departing = peer_v4(Ipv4Addr::new(198, 51, 100, 5));
    let surviving = peer_v4(Ipv4Addr::new(198, 51, 100, 6));
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 5));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 5, 0), 24);
    let identity = ExactExportKey::Unicast(Prefix::V4(prefix), 0);
    let mut manager = test_manager();
    for peer in [departing, surviving] {
        let mut rib = AdjRibIn::new(peer);
        rib.insert(make_route(
            prefix,
            match peer.addr() {
                IpAddr::V4(peer) => peer,
                IpAddr::V6(_) => unreachable!(),
            },
        ));
        manager.ribs.insert(peer, rib);
        manager.register_unicast_announcer(peer, Prefix::V4(prefix));
    }
    manager
        .peer_unexportable
        .insert(target, HashSet::from([identity.clone()]));

    manager.peer_down_teardown(departing);

    assert!(manager.peer_unexportable[&target].contains(&identity));
    assert_eq!(manager.test_exact_export_full_prune_calls, 0);
}

/// `FlowSpec`, BGP-LS and RT-Constrain have no per-NLRI index. The prune
/// still finds a live rejected identity by key, without walking the
/// family's rows.
#[test]
fn prune_finds_live_unindexed_family_identities_by_key() {
    let source_addr = Ipv4Addr::new(198, 51, 100, 7);
    let source = peer_v4(source_addr);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 7));
    let mut rib = AdjRibIn::new(source);
    let mut rejected = HashSet::new();
    for row in 0..200_u8 {
        let mut flowspec = make_flowspec_route(source_addr);
        flowspec.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 7, row, 0), 24)),
        )];
        let bgpls = make_bgpls_route(source_addr, row, 100);
        let rtc = make_rtc_rib_route(source_addr, u16::from(row), 100);
        if row == 0 {
            rejected.extend([
                ExactExportKey::FlowSpec(flowspec.selection_key()),
                ExactExportKey::BgpLs(bgpls.key()),
                ExactExportKey::Rtc(rtc.key()),
            ]);
        }
        rib.insert_flowspec(flowspec);
        rib.insert_bgpls(bgpls);
        rib.insert_rtc(rtc);
    }
    let mut manager = test_manager();
    manager.ribs.insert(source, rib);
    manager.peer_unexportable.insert(target, rejected.clone());

    manager.prune_exact_export_rejections();

    assert_eq!(manager.peer_unexportable[&target], rejected);
    assert_eq!(
        manager.test_exact_export_liveness_reads, 6,
        "each identity costs its own probe and one keyed lookup in the one table"
    );
}

/// Several peers rejecting the same routes share one liveness probe per
/// distinct identity. The live routes have no Loc-RIB row, so each is found
/// through the announcing-peers index.
#[test]
fn prune_probes_each_shared_identity_once() {
    let source_addr = Ipv4Addr::new(198, 51, 100, 8);
    let source = peer_v4(source_addr);
    let key = |third| {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 8, third, 0), 24);
        (prefix, ExactExportKey::Unicast(Prefix::V4(prefix), 0))
    };
    let mut manager = test_manager();
    let mut rib = AdjRibIn::new(source);
    for third in 0..3 {
        rib.insert(make_route(key(third).0, source_addr));
        manager.register_unicast_announcer(source, Prefix::V4(key(third).0));
    }
    manager.ribs.insert(source, rib);
    let targets: Vec<_> = (1..=4)
        .map(|host| peer_v4(Ipv4Addr::new(192, 0, 2, host)))
        .collect();
    for &target in &targets {
        manager
            .peer_unexportable
            .insert(target, (0..4).map(|third| key(third).1).collect());
    }

    manager.prune_exact_export_rejections();

    let live: HashSet<_> = (0..3).map(|third| key(third).1).collect();
    for target in &targets {
        assert_eq!(manager.peer_unexportable[target], live);
    }
    assert_eq!(
        manager.test_exact_export_liveness_reads, 7,
        "three live identities cost a probe and one announcer each, the dead one a probe"
    );
}

/// A `FlowSpec` or RT-Constrain row stored under a non-zero path id misses
/// the keyed lookup and is still found by the row walk.
#[test]
fn prune_finds_unindexed_family_rows_under_another_path_id() {
    let source_addr = Ipv4Addr::new(198, 51, 100, 9);
    let source = peer_v4(source_addr);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 9));
    let mut flowspec = make_flowspec_route(source_addr);
    flowspec.path_id = 7;
    let mut rtc = make_rtc_rib_route(source_addr, 9, 100);
    rtc.path_id = 7;
    let (flowspec_key, rtc_key) = (flowspec.key(), rtc.key());
    let rejected = HashSet::from([
        ExactExportKey::FlowSpec(flowspec.selection_key()),
        ExactExportKey::Rtc(rtc_key.clone()).nlri_identity(),
    ]);
    let mut rib = AdjRibIn::new(source);
    rib.insert_flowspec(flowspec);
    rib.insert_rtc(rtc);
    let mut manager = test_manager();
    manager.ribs.insert(source, rib);
    manager.peer_unexportable.insert(target, rejected.clone());

    manager.prune_exact_export_rejections();
    assert_eq!(manager.peer_unexportable[&target], rejected);
    // Targeted retirement of a still-live identity takes the same fallback.
    manager.retire_exact_export_rejections(rejected.clone());
    assert_eq!(manager.peer_unexportable[&target], rejected);

    let rib = manager.ribs.get_mut(&source).unwrap();
    rib.withdraw_flowspec(&flowspec_key);
    rib.withdraw_rtc(&rtc_key);
    manager.prune_exact_export_rejections();
    assert!(!manager.peer_unexportable.contains_key(&target));
}

/// Many dead `FlowSpec`, BGP-LS and RT-Constrain rejections over populated
/// families are settled by one walk of each family's rows, not one walk per
/// dead identity.
#[test]
fn prune_settles_dead_unindexed_family_rejections_in_one_walk_per_family() {
    const ROWS: u8 = 100;
    const DEAD: u8 = 50;
    let source_addr = Ipv4Addr::new(198, 51, 100, 10);
    let source = peer_v4(source_addr);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let mut rib = AdjRibIn::new(source);
    let mut rejected = HashSet::new();
    for row in 0..ROWS + DEAD {
        let mut flowspec = make_flowspec_route(source_addr);
        flowspec.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 10, row, 0), 24)),
        )];
        let bgpls = make_bgpls_route(source_addr, row, 100);
        let rtc = make_rtc_rib_route(source_addr, u16::from(row), 100);
        if row < ROWS {
            rib.insert_flowspec(flowspec);
            rib.insert_bgpls(bgpls);
            rib.insert_rtc(rtc);
        } else {
            rejected.extend([
                ExactExportKey::FlowSpec(flowspec.selection_key()),
                ExactExportKey::BgpLs(bgpls.key()),
                ExactExportKey::Rtc(rtc.key()),
            ]);
        }
    }
    let mut manager = test_manager();
    manager.ribs.insert(source, rib);
    manager.peer_unexportable.insert(target, rejected);

    manager.prune_exact_export_rejections();

    assert!(!manager.peer_unexportable.contains_key(&target));
    let (rows, dead) = (u64::from(ROWS), u64::from(DEAD));
    assert_eq!(
        manager.test_exact_export_liveness_reads,
        3 * (2 * dead + rows),
        "per family: a probe and a keyed lookup per dead identity, then each row once"
    );
}

/// Reproduction (RIB state): trace `peer_unexportable`, metrics,
/// clean-policy readiness, and outbound envelopes across normal `EoRR`,
/// transport `RouteRefreshTimeout`, and RIB `expire_refresh_windows` for
/// private and grouped receivers (including writer-full, second neighbor,
/// mid-refresh change, disconnect, and repeated refreshes).
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "reproduction matrix covers every EoRR exact-export rejection variant in one harness"
)]
async fn eorr_exact_export_rejection_lifecycle_repro() {
    use super::exportability::MockExactExportEncoder;
    let family = (Afi::Ipv4, Safi::Unicast);
    let source_ip = Ipv4Addr::new(198, 51, 100, 1);
    let source = peer_v4(source_ip);
    let backup_ip = Ipv4Addr::new(198, 51, 100, 2);
    let backup_peer = peer_v4(backup_ip);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let p_r = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let key_r = ExactExportKey::Unicast(Prefix::V4(p_r), 0);

    let rejection_metric = |manager: &RibManager| -> f64 {
        manager
            .metrics
            .registry()
            .gather()
            .into_iter()
            .find(|f| f.name() == "bgp_exact_export_rejections_total")
            .map_or(0.0, |f| {
                f.get_metric()
                    .iter()
                    .map(|m| m.get_counter().get_value())
                    .sum()
            })
    };

    let register_receiver = |manager: &mut RibManager,
                             peer: PeerId,
                             private: bool,
                             capacity: usize,
                             reject: Vec<ExactExportKey>|
     -> (
        mpsc::Sender<OutboundRouteUpdate>,
        mpsc::Receiver<OutboundRouteUpdate>,
        Arc<MockExactExportEncoder>,
    ) {
        let encoder = MockExactExportEncoder::accepting(1);
        encoder.set_profile(2, reject);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 7,
            encoder: encoder.clone(),
        });
        let (out_tx, mut out_rx) = mpsc::channel(capacity);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 7,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 10),
            outbound_tx: out_tx.clone(),
            export_policy: None,
            sendable_families: vec![family],
            is_ebgp: true,
            route_reflector_client: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            add_path_send_max: 0,
            negotiated_orf_recv: if private { vec![family] } else { vec![] },
            negotiated_llgr_families: vec![],
        });
        if private {
            let (reply, mut rx) = oneshot::channel();
            manager.handle_update(RibUpdate::PeerOrfUpdate {
                peer,
                session_id: 7,
                afi: family.0,
                safi: family.1,
                when: rustbgpd_wire::WhenToRefresh::Immediate,
                groups: vec![],
                reply,
            });
            rx.try_recv().unwrap().unwrap();
        }
        while out_rx.try_recv().is_ok() {}
        assert_eq!(manager.grouped_member_of(peer).is_none(), private);
        (out_tx, out_rx, encoder)
    };

    let send_route = |manager: &mut RibManager, peer: PeerId, ip: Ipv4Addr, prefix: Ipv4Prefix| {
        manager.handle_update(RibUpdate::RoutesReceived {
            peer,
            session_id: 1,
            announced: vec![make_route(prefix, ip)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
    };

    // 1. Private receiver + normal EndRouteRefresh (BoRR -> EoRR omitting R).
    {
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let (_out_tx, mut out_rx, encoder) =
            register_receiver(&mut manager, target, true, 16, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        let got: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert!(
            got.iter().all(|u| u.announce.is_empty()),
            "refused R not announced; envelopes={:?}, probed={:?}, has_enc={}",
            got.iter()
                .map(|u| (
                    u.announce.len(),
                    u.unicast_withdrawals().count(),
                    &u.end_of_rib
                ))
                .collect::<Vec<_>>(),
            encoder.probed(),
            manager.peer_export_encoders.contains_key(&target),
        );
        assert!(manager.peer_unexportable[&target].contains(&key_r));
        assert_eq!(rejection_metric(&manager), 1.0);

        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        manager.handle_update(RibUpdate::EndRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        manager.settle_distribution_window();
        manager.resync_dirty_peers_bounded();
        assert!(manager.loc_rib.get(&Prefix::V4(p_r)).is_none());
        let leftover = manager
            .peer_unexportable
            .get(&target)
            .is_some_and(|s| s.contains(&key_r));
        let clean_ready = manager.clean_policy_transition_peer_ready(target);
        assert!(
            leftover,
            "repro: normal EoRR leaves dead record for private peer"
        );
        assert!(
            !clean_ready,
            "repro: leftover record keeps peer ineligible for clean policy transition"
        );
        assert_eq!(std::iter::from_fn(|| out_rx.try_recv().ok()).count(), 0);
        // R comes back the same (still unexportable): leftover suppresses counter increment.
        send_route(&mut manager, source, source_ip, p_r);
        assert_eq!(
            rejection_metric(&manager),
            1.0,
            "repro: stale record suppresses bgp_exact_export_rejections_total increment"
        );
        // R swept again, then returns exportable (smaller): announces cleanly, no wrong UPDATE.
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        manager.handle_update(RibUpdate::EndRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        encoder.set_profile(3, []);
        send_route(&mut manager, source, source_ip, p_r);
        let envelopes: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(
            envelopes
                .iter()
                .flat_map(|u| u.announce.iter().map(|r| r.prefix))
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p_r)]
        );
        assert_eq!(
            envelopes
                .iter()
                .flat_map(|u| u.unicast_withdrawals().copied())
                .collect::<Vec<_>>(),
            Vec::<(Prefix, u32)>::new()
        );
        assert!(!manager.peer_unexportable.contains_key(&target));
    }

    // 2. Grouped receiver (clean) + normal EoRR: group withdrawal clears record cleanly.
    {
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let (_out_tx, mut out_rx, _encoder) =
            register_receiver(&mut manager, target, false, 16, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        let got: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert!(got.iter().all(|u| u.announce.is_empty()));
        assert!(manager.peer_unexportable[&target].contains(&key_r));

        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        manager.handle_update(RibUpdate::EndRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        let envelopes: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert!(!manager.peer_unexportable.contains_key(&target));
        assert!(manager.clean_policy_transition_peer_ready(target));
        assert_eq!(
            envelopes
                .iter()
                .flat_map(|u| u.unicast_withdrawals().copied())
                .collect::<Vec<_>>(),
            Vec::<(Prefix, u32)>::new()
        );
    }

    // 3. Grouped receiver with FULL WRITER during normal EoRR vs RIB expire_refresh_windows.
    for use_rib_timer in [false, true] {
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let (out_tx, mut out_rx, _encoder) =
            register_receiver(&mut manager, target, false, 2, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        assert!(manager.peer_unexportable[&target].contains(&key_r));
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        if use_rib_timer {
            let deadline = manager.next_refresh_deadline().unwrap();
            tokio::time::advance(Duration::from_secs(301)).await;
            manager.expire_refresh_windows(deadline);
        } else {
            manager.handle_update(RibUpdate::EndRouteRefresh {
                peer: source,
                session_id: 1,
                afi: family.0,
                safi: family.1,
            });
        }
        let leftover_while_dirty = manager.peer_unexportable.contains_key(&target);
        let dirty = manager.dirty_peers.contains(&target);
        assert!(dirty);
        assert_eq!(leftover_while_dirty, !use_rib_timer);
        while out_rx.try_recv().is_ok() {}
        manager.resync_dirty_peers_bounded();
        let envelopes: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        let withdraws: Vec<_> = envelopes
            .iter()
            .flat_map(|u| u.unicast_withdrawals().copied())
            .collect();
        assert_eq!(withdraws, [] as [(Prefix, u32); 0]);
        assert_eq!(
            manager.peer_unexportable.contains_key(&target),
            !use_rib_timer,
            "repro: proof-backed dirty grouped peer keeps dead record even after resync on normal EoRR"
        );
    }

    // 3b. Grouped receiver ALREADY DIRTY (with proof) before EoRR vs RIB timer.
    for use_rib_timer in [false, true] {
        let p_q = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let (out_tx, mut out_rx, _encoder) =
            register_receiver(&mut manager, target, false, 2, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        assert!(manager.peer_unexportable[&target].contains(&key_r));
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        send_route(&mut manager, source, source_ip, p_q);
        assert!(manager.dirty_peers.contains(&target));

        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        if use_rib_timer {
            let deadline = manager.next_refresh_deadline().unwrap();
            tokio::time::advance(Duration::from_secs(301)).await;
            manager.expire_refresh_windows(deadline);
        } else {
            manager.handle_update(RibUpdate::EndRouteRefresh {
                peer: source,
                session_id: 1,
                afi: family.0,
                safi: family.1,
            });
        }
        assert_eq!(
            manager.peer_unexportable.contains_key(&target),
            !use_rib_timer
        );
        while out_rx.try_recv().is_ok() {}
        manager.resync_dirty_peers_bounded();
        let envelopes: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        let withdraws: Vec<_> = envelopes
            .iter()
            .flat_map(|u| u.unicast_withdrawals().copied())
            .collect();
        assert_eq!(withdraws, [] as [(Prefix, u32); 0]);
        assert_eq!(
            manager.peer_unexportable.contains_key(&target),
            !use_rib_timer
        );
    }

    // 3c. Proofless dirty grouped member + normal EoRR vs RIB timer:
    // unconditional prune in `expire_refresh_windows` strips the overlay record
    // before the member's dirty resync consumes `group.tombstones`, causing a
    // spurious wire withdrawal of unadvertised `R`.
    for use_rib_timer in [false, true] {
        let p_q = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let (out_tx, mut out_rx, _encoder) =
            register_receiver(&mut manager, target, false, 2, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        assert!(manager.peer_unexportable[&target].contains(&key_r));
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        manager.mark_outbound_dirty(target);
        manager.pending_group_admitted.remove(&target);
        assert!(!manager.pending_group_admitted.contains_key(&target));
        send_route(&mut manager, source, source_ip, p_q);

        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        if use_rib_timer {
            let deadline = manager.next_refresh_deadline().unwrap();
            tokio::time::advance(Duration::from_secs(301)).await;
            manager.expire_refresh_windows(deadline);
        } else {
            manager.handle_update(RibUpdate::EndRouteRefresh {
                peer: source,
                session_id: 1,
                afi: family.0,
                safi: family.1,
            });
        }
        assert_eq!(
            manager.peer_unexportable.contains_key(&target),
            !use_rib_timer
        );
        while out_rx.try_recv().is_ok() {}
        manager.resync_dirty_peers_bounded();
        let envelopes: Vec<_> =
            std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        let withdraws: Vec<_> = envelopes
            .iter()
            .flat_map(|u| u.unicast_withdrawals().copied())
            .collect();
        assert!(!manager.peer_unexportable.contains_key(&target));
        assert_eq!(
            withdraws.contains(&(Prefix::V4(p_r), 0)),
            use_rib_timer,
            "unconditional prune on expire_refresh_windows causes spurious WITHDRAW(R)"
        );
    }

    // 4. Control: Private receiver + transport RouteRefreshTimeout vs RIB expire_refresh_windows.
    for use_rib_timer in [false, true] {
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let (_out_tx, mut out_rx, _encoder) =
            register_receiver(&mut manager, target, true, 16, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        if use_rib_timer {
            let deadline = manager.next_refresh_deadline().unwrap();
            tokio::time::advance(Duration::from_secs(301)).await;
            manager.expire_refresh_windows(deadline);
        } else {
            manager.handle_update(RibUpdate::RouteRefreshTimeout {
                peer: source,
                session_id: 1,
                afi: family.0,
                safi: family.1,
            });
        }
        while out_rx.try_recv().is_ok() {}
        assert_eq!(
            manager.peer_unexportable.contains_key(&target),
            !use_rib_timer,
            "transport RouteRefreshTimeout leaves dead record; expire_refresh_windows prunes it"
        );
        assert_eq!(
            manager.test_exact_export_full_prune_calls,
            u64::from(use_rib_timer)
        );
    }

    // 5. Variants: second neighbor also holds R; R changed during refresh;
    // receiver disconnects; several refreshes accumulating records.
    {
        // 5a: Second neighbor also holds R (still unexportable) -> record must stay.
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        peer_up(&mut manager, backup_peer, 1);
        let (_out_tx, _out_rx, _encoder) =
            register_receiver(&mut manager, target, true, 16, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        send_route(&mut manager, backup_peer, backup_ip, p_r);
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        manager.handle_update(RibUpdate::EndRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        assert!(manager.loc_rib.get(&Prefix::V4(p_r)).is_some());
        assert!(
            manager
                .peer_unexportable
                .get(&target)
                .is_some_and(|s| s.contains(&key_r))
        );

        // 5b: R changed (re-announced with exportable attributes) during refresh before EoRR.
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let (_out_tx, mut out_rx, encoder) =
            register_receiver(&mut manager, target, true, 16, vec![key_r.clone()]);
        send_route(&mut manager, source, source_ip, p_r);
        assert!(manager.peer_unexportable[&target].contains(&key_r));
        manager.handle_update(RibUpdate::BeginRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        encoder.set_profile(3, []);
        let mut smaller = make_route(p_r, source_ip);
        crate::attr_set::AttrSet::edit(&mut smaller.attributes, |attrs| {
            attrs.push(rustbgpd_wire::PathAttribute::Med(10));
        });
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: source,
            session_id: 1,
            announced: vec![smaller],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        manager.handle_update(RibUpdate::EndRouteRefresh {
            peer: source,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        });
        let envs: Vec<_> = std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(
            envs.iter()
                .flat_map(|u| u.announce.iter().map(|r| r.prefix))
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p_r)]
        );
        assert!(!manager.peer_unexportable.contains_key(&target));

        // 5c: Several refreshes with distinct prefixes accumulate in peer_unexportable;
        // receiver disconnect clears them.
        let mut manager = test_manager();
        peer_up(&mut manager, source, 1);
        let prefixes: Vec<Ipv4Prefix> = (1_u8..=5)
            .map(|o| Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, o), 32))
            .collect();
        let keys: Vec<ExactExportKey> = prefixes
            .iter()
            .map(|p| ExactExportKey::Unicast(Prefix::V4(*p), 0))
            .collect();
        let (_out_tx, _out_rx, _encoder) = register_receiver(&mut manager, target, true, 16, keys);
        for p in &prefixes {
            send_route(&mut manager, source, source_ip, *p);
            manager.handle_update(RibUpdate::BeginRouteRefresh {
                peer: source,
                session_id: 1,
                afi: family.0,
                safi: family.1,
            });
            manager.handle_update(RibUpdate::EndRouteRefresh {
                peer: source,
                session_id: 1,
                afi: family.0,
                safi: family.1,
            });
        }
        assert_eq!(
            manager
                .peer_unexportable
                .get(&target)
                .map_or(0, HashSet::len),
            5,
            "repro: distinct rejected prefixes accumulate across EoRR sweeps"
        );
        manager.handle_update(RibUpdate::PeerDown {
            peer: target,
            session_id: 7,
        });
        assert_eq!(
            manager
                .peer_unexportable
                .get(&target)
                .map_or(0, HashSet::len),
            0,
            "receiver disconnect clears peer_unexportable"
        );
    }
}
