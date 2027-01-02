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
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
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
        manager.test_exact_export_liveness_reads, 10,
        "three live identities cost a probe, one announcer and one path each, the dead one a probe"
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
        // Only a rule with a path ID makes the prune walk the rules.
        flowspec.path_id = u32::from(row == 0);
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

fn rejection_metric_total(m: &RibManager) -> f64 {
    m.metrics
        .registry()
        .gather()
        .into_iter()
        .find(|f| f.name() == "bgp_exact_export_rejections_total")
        .map_or(0.0, |f| {
            f.get_metric()
                .iter()
                .map(|s| s.get_counter().get_value())
                .sum()
        })
}

fn send_unicast(
    m: &mut RibManager,
    peer: PeerId,
    announced: Vec<Route>,
    withdrawn: Vec<(Prefix, u32)>,
) {
    m.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(m);
}

fn eorr_fixture(
    private: bool,
    families: Vec<(Afi, Safi)>,
    reject: Vec<ExactExportKey>,
    dirty_proofless: Option<bool>,
) -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    Arc<super::exportability::MockExactExportEncoder>,
) {
    let (v4, src_ip) = ((Afi::Ipv4, Safi::Unicast), Ipv4Addr::new(198, 51, 100, 1));
    let (src, target) = (peer_v4(src_ip), peer_v4(Ipv4Addr::new(192, 0, 2, 10)));
    let (p_r, p_q) = (
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24),
    );
    let mut m = test_manager();
    peer_up(&mut m, src, 1);
    let enc = super::exportability::MockExactExportEncoder::accepting(1);
    enc.set_profile(2, reject);
    m.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: target,
        session_id: 7,
        encoder: enc.clone(),
    });
    let (out_tx, mut out_rx) = mpsc::channel(if dirty_proofless.is_some() { 2 } else { 16 });
    m.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 7,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 10),
        outbound_tx: out_tx.clone(),
        export_policy: None,
        sendable_families: families,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: if private { vec![v4] } else { vec![] },
        negotiated_llgr_families: vec![],
    });
    if private {
        let (reply, mut rx) = oneshot::channel();
        m.handle_update(RibUpdate::PeerOrfUpdate {
            peer: target,
            session_id: 7,
            afi: v4.0,
            safi: v4.1,
            when: rustbgpd_wire::WhenToRefresh::Immediate,
            groups: vec![],
            reply,
        });
        rx.try_recv().unwrap().unwrap();
    }
    while out_rx.try_recv().is_ok() {}
    if let Some(proofless) = dirty_proofless {
        send_unicast(&mut m, src, vec![make_route(p_r, src_ip)], vec![]);
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        if proofless {
            m.pending_group_admitted.fail_next_allocation_for_test();
        }
        send_unicast(&mut m, src, vec![make_route(p_q, src_ip)], vec![]);
        assert_eq!(m.pending_group_admitted.contains_key(&target), !proofless);
    }
    (m, out_rx, enc)
}

async fn finish_source_refresh(m: &mut RibManager, source: PeerId, fam: (Afi, Safi), mode: u8) {
    m.handle_update(RibUpdate::BeginRouteRefresh {
        peer: source,
        session_id: 1,
        afi: fam.0,
        safi: fam.1,
    });
    match mode {
        0 => m.handle_update(RibUpdate::EndRouteRefresh {
            peer: source,
            session_id: 1,
            afi: fam.0,
            safi: fam.1,
        }),
        1 => m.handle_update(RibUpdate::RouteRefreshTimeout {
            peer: source,
            session_id: 1,
            afi: fam.0,
            safi: fam.1,
        }),
        _ => {
            let deadline = m.next_refresh_deadline().unwrap();
            tokio::time::advance(Duration::from_secs(301)).await;
            m.expire_refresh_windows(deadline);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn eorr_retires_exact_export_rejections_across_endings_and_families() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let (src_ip, backup_ip) = (
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 2),
    );
    let (src, backup, target) = (
        peer_v4(src_ip),
        peer_v4(backup_ip),
        peer_v4(Ipv4Addr::new(192, 0, 2, 10)),
    );
    let p_r = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let key_r = ExactExportKey::Unicast(Prefix::V4(p_r), 0);

    for mode in [0_u8, 1, 2] {
        let (mut m, mut rx, enc) = eorr_fixture(true, vec![v4], vec![key_r.clone()], None);
        send_unicast(&mut m, src, vec![make_route(p_r, src_ip)], vec![]);
        assert_eq!(rejection_metric_total(&m), 1.0);
        finish_source_refresh(&mut m, src, v4, mode).await;
        assert!(
            !m.peer_unexportable.contains_key(&target)
                && m.clean_policy_transition_peer_ready(target)
        );
        assert_eq!(m.test_exact_export_full_prune_calls, 0);

        send_unicast(&mut m, src, vec![make_route(p_r, src_ip)], vec![]);
        assert_eq!(rejection_metric_total(&m), 2.0);
        finish_source_refresh(&mut m, src, v4, mode).await;
        enc.set_profile(3, []);
        send_unicast(&mut m, src, vec![make_route(p_r, src_ip)], vec![]);
        let envs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(
            envs.iter()
                .flat_map(|u| u.announce.iter().map(|r| r.prefix))
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p_r)]
        );
        assert_eq!(
            envs.iter()
                .flat_map(OutboundRouteUpdate::unicast_withdrawals)
                .count(),
            0
        );
    }

    let (mut m, _rx, _enc) = eorr_fixture(true, vec![v4], vec![key_r.clone()], None);
    peer_up(&mut m, backup, 1);
    send_unicast(&mut m, src, vec![make_route(p_r, src_ip)], vec![]);
    send_unicast(&mut m, backup, vec![make_route(p_r, backup_ip)], vec![]);
    finish_source_refresh(&mut m, src, v4, 0).await;
    assert!(m.peer_unexportable[&target].contains(&key_r));

    eorr_retires_all_typed_families(src_ip, src, target, p_r, &key_r);
}

fn eorr_sweep(m: &mut RibManager, peer: PeerId, fam: (Afi, Safi)) {
    m.handle_update(RibUpdate::BeginRouteRefresh {
        peer,
        session_id: 1,
        afi: fam.0,
        safi: fam.1,
    });
    m.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id: 1,
        afi: fam.0,
        safi: fam.1,
    });
}

fn typed_family_cases(
    src_ip: Ipv4Addr,
    src: PeerId,
) -> [((Afi, Safi), ExactExportKey, RibUpdate); 6] {
    let (vpn, fs, labeled, evpn, bgpls, rtc) = (
        make_vpn_rib_route(src_ip, 41, 1041, 100),
        make_flowspec_route(src_ip),
        make_labeled_rib_route(src_ip, 42, 1042, 100),
        make_evpn_imet(src_ip, 101),
        make_bgpls_route(src_ip, 0x41, 100),
        make_rtc_rib_route(src_ip, 43, 100),
    );
    let batch = |flowspec_announced, evpn_announced| RibUpdate::RoutesReceived {
        peer: src,
        session_id: 1,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced,
        flowspec_withdrawn: vec![],
        evpn_announced,
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    [
        (
            (Afi::Ipv4, Safi::MplsVpn),
            ExactExportKey::Vpn(vpn.key()),
            RibUpdate::VpnRoutesReceived {
                peer: src,
                session_id: 1,
                announced: vec![vpn],
                withdrawn: vec![],
            },
        ),
        (
            (Afi::Ipv4, Safi::FlowSpec),
            ExactExportKey::FlowSpec(fs.selection_key()),
            batch(vec![fs], vec![]),
        ),
        (
            (Afi::Ipv4, Safi::LabeledUnicast),
            ExactExportKey::Labeled(labeled.key()),
            RibUpdate::LabeledRoutesReceived {
                peer: src,
                session_id: 1,
                announced: vec![labeled],
                withdrawn: vec![],
            },
        ),
        (
            (Afi::L2Vpn, Safi::Evpn),
            ExactExportKey::Evpn(evpn.key()),
            batch(vec![], vec![evpn]),
        ),
        (
            (Afi::BgpLs, Safi::BgpLs),
            ExactExportKey::BgpLs(bgpls.key()),
            RibUpdate::BgpLsRoutesReceived {
                peer: src,
                session_id: 1,
                announced: vec![bgpls],
                withdrawn: vec![],
            },
        ),
        (
            (Afi::Ipv4, Safi::RtConstrain),
            ExactExportKey::Rtc(rtc.key()),
            RibUpdate::RtcRoutesReceived {
                peer: src,
                session_id: 1,
                announced: vec![rtc],
                withdrawn: vec![],
            },
        ),
    ]
}

fn eorr_retires_all_typed_families(
    src_ip: Ipv4Addr,
    src: PeerId,
    target: PeerId,
    p_r: Ipv4Prefix,
    key_r: &ExactExportKey,
) {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    for (fam, key, update) in typed_family_cases(src_ip, src) {
        let (mut m, _rx, _enc) =
            eorr_fixture(true, vec![v4, fam], vec![key_r.clone(), key.clone()], None);
        send_unicast(&mut m, src, vec![make_route(p_r, src_ip)], vec![]);
        m.handle_update(update);
        drain_route_chunks(&mut m);
        assert!(
            m.peer_unexportable
                .get(&target)
                .is_some_and(|s| s.contains(&key) && s.contains(key_r)),
            "family {fam:?} and unicast rejections must both be recorded before EoRR"
        );
        eorr_sweep(&mut m, src, fam);
        assert!(
            m.peer_unexportable
                .get(&target)
                .is_some_and(|s| !s.contains(&key) && s.contains(key_r)),
            "family {fam:?} EoRR must retire only its own rejection"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn proofless_dirty_grouped_guard_prevents_spurious_withdrawals_and_clears() {
    let (v4, src_ip) = ((Afi::Ipv4, Safi::Unicast), Ipv4Addr::new(198, 51, 100, 1));
    let (src, target) = (peer_v4(src_ip), peer_v4(Ipv4Addr::new(192, 0, 2, 10)));
    let p_r = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let key_r = ExactExportKey::Unicast(Prefix::V4(p_r), 0);
    let resync = |m: &mut RibManager, rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        while rx.try_recv().is_ok() {}
        m.resync_dirty_peers_bounded();
        std::iter::from_fn(|| rx.try_recv().ok().map(delivered)).collect::<Vec<_>>()
    };

    for trigger in [0_u8, 1, 2, 3] {
        let (mut m, mut rx, _enc) = eorr_fixture(false, vec![v4], vec![key_r.clone()], Some(true));
        match trigger {
            0 => finish_source_refresh(&mut m, src, v4, 0).await,
            1 => finish_source_refresh(&mut m, src, v4, 2).await,
            2 => send_unicast(&mut m, src, vec![], vec![(Prefix::V4(p_r), 0)]),
            _ => m.handle_update(RibUpdate::PeerDown {
                peer: src,
                session_id: 1,
            }),
        }
        assert!(m.peer_unexportable[&target].contains(&key_r));
        let envs = resync(&mut m, &mut rx);
        assert!(
            !envs
                .iter()
                .flat_map(OutboundRouteUpdate::unicast_withdrawals)
                .any(|k| *k == (Prefix::V4(p_r), 0))
        );
        assert!(!m.peer_unexportable.contains_key(&target));
    }

    let (mut m, mut rx, _enc) = eorr_fixture(false, vec![v4], vec![key_r.clone()], Some(false));
    finish_source_refresh(&mut m, src, v4, 0).await;
    assert!(!m.peer_unexportable.contains_key(&target));
    assert_eq!(
        resync(&mut m, &mut rx)
            .iter()
            .flat_map(OutboundRouteUpdate::unicast_withdrawals)
            .count(),
        0
    );

    let (mut m, mut rx, _enc) = eorr_fixture(false, vec![v4], vec![key_r.clone()], Some(true));
    finish_source_refresh(&mut m, src, v4, 0).await;
    let old_gid = m.grouped_member_of(target).unwrap();
    m.handle_update(RibUpdate::PeerSlowState {
        peer: target,
        session_id: 7,
        slow: true,
    });
    assert!(m.grouped_member_of(target).is_none() && !m.group_ribs.contains_key(&old_gid));
    m.prune_exact_export_rejections();
    assert!(m.peer_unexportable[&target].contains(&key_r));
    let envs = resync(&mut m, &mut rx);
    assert!(
        !envs
            .iter()
            .flat_map(OutboundRouteUpdate::unicast_withdrawals)
            .any(|k| *k == (Prefix::V4(p_r), 0))
    );
    assert!(!m.peer_unexportable.contains_key(&target));

    let (mut m, _rx, _enc) = eorr_fixture(false, vec![v4], vec![key_r.clone()], Some(true));
    finish_source_refresh(&mut m, src, v4, 0).await;
    m.handle_update(RibUpdate::PeerDown {
        peer: target,
        session_id: 7,
    });
    assert!(!m.peer_unexportable.contains_key(&target));

    for exportable in [true, false] {
        let (mut m, mut rx, enc) = eorr_fixture(false, vec![v4], vec![key_r.clone()], Some(true));
        finish_source_refresh(&mut m, src, v4, 0).await;
        if exportable {
            enc.set_profile(3, []);
        }
        send_unicast(&mut m, src, vec![make_route(p_r, src_ip)], vec![]);
        let envs = resync(&mut m, &mut rx);
        assert_eq!(
            envs.iter()
                .flat_map(|u| u.announce.iter().map(|r| r.prefix))
                .any(|p| p == Prefix::V4(p_r)),
            exportable
        );
        assert_eq!(m.peer_unexportable.contains_key(&target), !exportable);
        if !exportable {
            finish_source_refresh(&mut m, src, v4, 0).await;
            assert!(!m.peer_unexportable.contains_key(&target));
        }
    }

    proofless_dirty_grouped_vpn_guard(src_ip, src, target);
}

fn proofless_dirty_grouped_vpn_guard(src_ip: Ipv4Addr, src: PeerId, target: PeerId) {
    let vpn_fam = (Afi::Ipv4, Safi::MplsVpn);
    let vpn_r = make_vpn_rib_route(src_ip, 41, 1041, 100);
    let vpn_q = make_vpn_rib_route(src_ip, 42, 1042, 100);
    let vpn_r_key = ExactExportKey::Vpn(vpn_r.key());
    let vpn_r_nlri = vpn_r.key().nlri_key;
    let (mut m, mut rx, _enc) = eorr_fixture(false, vec![vpn_fam], vec![vpn_r_key.clone()], None);
    let out_tx = m.outbound_peers[&target].clone();
    m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: src,
        session_id: 1,
        announced: vec![vpn_r],
        withdrawn: vec![],
    });
    assert!(m.vpn_grouped_member_of(target).is_some());
    assert!(m.peer_unexportable[&target].contains(&vpn_r_key));
    while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
    m.pending_group_admitted.fail_next_allocation_for_test();
    m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: src,
        session_id: 1,
        announced: vec![vpn_q],
        withdrawn: vec![],
    });
    assert!(!m.pending_group_admitted.contains_key(&target) && m.dirty_peers.contains(&target));
    eorr_sweep(&mut m, src, vpn_fam);
    assert!(m.peer_unexportable[&target].contains(&vpn_r_key));
    while rx.try_recv().is_ok() {}
    m.resync_dirty_peers_bounded();
    let envs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok().map(delivered)).collect();
    assert!(
        !envs
            .iter()
            .any(|u| u.vpn_withdraw.iter().any(|k| k.nlri_key == vpn_r_nlri))
    );
    assert!(!m.peer_unexportable.contains_key(&target));
}

#[test]
fn eorr_rejection_retirement_answers_readiness_under_selection_owner() {
    let (v4, src_ip) = ((Afi::Ipv4, Safi::Unicast), Ipv4Addr::new(198, 51, 100, 1));
    let src = peer_v4(src_ip);
    let (mut m, readiness_tx) = super::llgr_promotion::readiness_manager();
    stable_overlay(&mut m);
    peer_up(&mut m, src, 1);
    send_unicast(
        &mut m,
        src,
        (1..=32_u8)
            .map(|i| make_route(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, i), 32), src_ip))
            .collect(),
        vec![],
    );
    m.handle_update(RibUpdate::BeginRouteRefresh {
        peer: src,
        session_id: 1,
        afi: v4.0,
        safi: v4.1,
    });
    let counts = super::ingest_readiness::count_answered_readiness(&mut m, readiness_tx, |m| {
        m.handle_update(RibUpdate::EndRouteRefresh {
            peer: src,
            session_id: 1,
            afi: v4.0,
            safi: v4.1,
        });
    });
    assert!(
        counts
            .get("exact_rejection_retirement")
            .copied()
            .unwrap_or(0)
            > 0,
        "EoRR rejection retirement must answer readiness under the selection owner: {counts:?}"
    );
}

#[test]
fn rtc_rejection_cleanup_answers_readiness_without_outer_owner() {
    let src_ip = Ipv4Addr::new(198, 51, 100, 1);
    let (src, target) = (peer_v4(src_ip), peer_v4(Ipv4Addr::new(192, 0, 2, 10)));
    let fill_overlay = |m: &mut RibManager, rtc_key: ExactExportKey| {
        let mut entries: HashSet<_> = (0..128_u8)
            .map(|i| {
                ExactExportKey::Unicast(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 45, 0, i), 32)),
                    0,
                )
            })
            .collect();
        entries.insert(rtc_key);
        m.peer_unexportable.insert(target, entries);
    };

    // `PeerDown` ends the refusal of its own route first and then prunes
    // (`prune_exact_export_rejections`), outside any readiness section. The
    // refused route is another one, so the prune finds it and walks no row.
    let (mut m, readiness_tx) = super::llgr_promotion::readiness_manager();
    peer_up(&mut m, src, 1);
    m.handle_update(RibUpdate::RtcRoutesReceived {
        peer: src,
        session_id: 1,
        announced: vec![rtc_rule(src_ip, 1, 0)],
        withdrawn: vec![],
    });
    fill_overlay(&mut m, ExactExportKey::Rtc(rtc_rule(src_ip, 2, 0).key()));
    assert!(m.replacement_readiness.is_none());
    let counts = super::ingest_readiness::count_answered_readiness(&mut m, readiness_tx, |m| {
        m.handle_update(RibUpdate::PeerDown {
            peer: src,
            session_id: 1,
        });
    });
    assert!(m.peer_unexportable.is_empty());
    assert!(
        counts
            .get("exact_rejection_retirement")
            .copied()
            .unwrap_or(0)
            >= 128,
        "PeerDown overlay prune with an RTC refusal must answer readiness without an outer owner: {counts:?}"
    );
}

fn fs_rule(ip: Ipv4Addr, id: u8, path_id: u32) -> crate::route::FlowSpecRoute {
    let mut r = make_flowspec_route(ip);
    r.path_id = path_id;
    r.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 44, id, 0), 24)),
    )];
    r
}

fn rtc_rule(ip: Ipv4Addr, id: u8, path_id: u32) -> crate::route::RtcRibRoute {
    let mut r = make_rtc_rib_route(ip, u16::from(id), 100);
    r.path_id = path_id;
    r
}

fn send_fs(m: &mut RibManager, peer: PeerId, flowspec_announced: Vec<crate::route::FlowSpecRoute>) {
    m.handle_update(RibUpdate::RoutesReceived {
        peer,
        session_id: 1,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced,
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(m);
}

fn run_unindexed_partial_eorr(is_rtc: bool, remaining: u8, removed: u8) -> u64 {
    let (src_ip, backup_ip) = (
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 2),
    );
    let (src, backup, target) = (
        peer_v4(src_ip),
        peer_v4(backup_ip),
        peer_v4(Ipv4Addr::new(192, 0, 2, 10)),
    );
    let fam = if is_rtc {
        (Afi::Ipv4, Safi::RtConstrain)
    } else {
        (Afi::Ipv4, Safi::FlowSpec)
    };
    let mut m = test_manager();
    peer_up(&mut m, src, 1);
    peer_up(&mut m, backup, 1);
    let mut rejected = HashSet::new();
    let shared_row = 250_u8;
    let backup_key = if is_rtc {
        let mut all: Vec<_> = (0..remaining + removed)
            .map(|id| rtc_rule(src_ip, id, 0))
            .collect();
        for r in &all[usize::from(remaining)..] {
            rejected.insert(ExactExportKey::Rtc(r.key()).nlri_identity());
        }
        let keep = all[..usize::from(remaining)].to_vec();
        let s = rtc_rule(src_ip, shared_row, 0);
        let key = ExactExportKey::Rtc(s.key()).nlri_identity();
        rejected.insert(key.clone());
        all.push(s);
        let send_rtc = |m: &mut RibManager, peer, announced| {
            m.handle_update(RibUpdate::RtcRoutesReceived {
                peer,
                session_id: 1,
                announced,
                withdrawn: vec![],
            });
        };
        send_rtc(&mut m, src, all);
        send_rtc(&mut m, backup, vec![rtc_rule(backup_ip, shared_row, 7)]);
        m.peer_unexportable.insert(target, rejected);
        m.handle_update(RibUpdate::BeginRouteRefresh {
            peer: src,
            session_id: 1,
            afi: fam.0,
            safi: fam.1,
        });
        send_rtc(&mut m, src, keep);
        key
    } else {
        let mut all: Vec<_> = (0..remaining + removed)
            .map(|id| fs_rule(src_ip, id, 0))
            .collect();
        for r in &all[usize::from(remaining)..] {
            rejected.insert(ExactExportKey::FlowSpec(r.selection_key()));
        }
        let keep = all[..usize::from(remaining)].to_vec();
        let s = fs_rule(src_ip, shared_row, 0);
        let key = ExactExportKey::FlowSpec(s.selection_key());
        rejected.insert(key.clone());
        all.push(s);
        send_fs(&mut m, src, all);
        send_fs(&mut m, backup, vec![fs_rule(backup_ip, shared_row, 7)]);
        m.peer_unexportable.insert(target, rejected);
        m.handle_update(RibUpdate::BeginRouteRefresh {
            peer: src,
            session_id: 1,
            afi: fam.0,
            safi: fam.1,
        });
        send_fs(&mut m, src, keep);
        key
    };
    m.test_exact_export_liveness_reads = 0;
    m.handle_update(RibUpdate::EndRouteRefresh {
        peer: src,
        session_id: 1,
        afi: fam.0,
        safi: fam.1,
    });
    assert_eq!(
        m.peer_unexportable.get(&target),
        Some(&HashSet::from([backup_key])),
        "fam={fam:?} k={removed}: only the backup path_id=7 identity must remain"
    );
    m.test_exact_export_liveness_reads
}

#[test]
fn eorr_unindexed_family_rejection_retirement_walks_remaining_rows_once() {
    const REMAINING: u8 = 100;
    for is_rtc in [false, true] {
        let r8 = run_unindexed_partial_eorr(is_rtc, REMAINING, 8);
        let r32 = run_unindexed_partial_eorr(is_rtc, REMAINING, 32);
        let delta = r32.saturating_sub(r8);
        assert!(
            delta < u64::from(REMAINING) * 2,
            "is_rtc={is_rtc}: reads grew by {delta} ({r8} -> {r32}), indicating repeated row walks"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn eorr_unrelated_sweep_performs_zero_exact_export_liveness_reads() {
    let (v4, src_ip) = ((Afi::Ipv4, Safi::Unicast), Ipv4Addr::new(198, 51, 100, 1));
    let src = peer_v4(src_ip);
    for (k, mode) in [(8_u8, 0_u8), (8, 2), (32, 0), (32, 2)] {
        let mut m = test_manager();
        stable_overlay(&mut m);
        peer_up(&mut m, src, 1);
        send_unicast(
            &mut m,
            src,
            (1..=k)
                .map(|i| make_route(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, i), 32), src_ip))
                .collect(),
            vec![],
        );
        m.test_exact_export_full_prune_calls = 0;
        m.test_exact_export_liveness_reads = 0;
        finish_source_refresh(&mut m, src, v4, mode).await;
        assert_eq!(
            (
                m.test_exact_export_full_prune_calls,
                m.test_exact_export_liveness_reads
            ),
            (0, 0)
        );
    }
}

/// Retiring the refusals of withdrawn routes costs the same however many
/// other routes the clients were refused or had been, and finds every path ID.
#[test]
fn retirement_work_does_not_grow_with_the_refusals_of_other_routes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let refusals = |row: u32| {
        let network = Ipv4Addr::from(0x0a00_0000 | row << 8);
        let prefix = Prefix::V4(Ipv4Prefix::new(network, 24));
        let labeled = |path_id| crate::route::LabeledRibRouteKey { prefix, path_id };
        [
            ExactExportKey::Unicast(prefix, 0),
            ExactExportKey::Unicast(prefix, 4),
            ExactExportKey::Labeled(labeled(0)),
            ExactExportKey::Labeled(labeled(3)),
        ]
    };
    let work = |others: u32, ended: u32| {
        let mut manager = test_manager();
        let clients = [1, 2, 3].map(|host| peer_v4(Ipv4Addr::new(192, 0, 2, host)));
        for client in clients {
            for key in (0..=others + ended).flat_map(refusals) {
                manager.set_exact_export_rejection(client, key, true);
            }
            for key in (others + 1..=others + ended).flat_map(refusals) {
                manager.set_exact_export_rejection(client, key, false);
            }
        }
        let reads = Arc::new(AtomicUsize::new(0));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let reads = Arc::clone(&reads);
            move |stage| {
                let read = usize::from(stage == "exact_rejection_retirement");
                reads.fetch_add(read, Ordering::Relaxed);
            }
        }));
        manager.with_ingest_readiness(|manager| {
            manager.retire_exact_export_rejections(refusals(0));
        });
        let left: HashSet<_> = (1..=others).flat_map(refusals).collect();
        for client in clients {
            let refused = manager.peer_unexportable.get(&client);
            assert_eq!(refused.cloned().unwrap_or_default(), left, "{client}");
        }
        reads.load(Ordering::Relaxed)
    };
    // A client with fewer refusals than lookups has its refusals read.
    work(0, 0);
    let few = work(25, 0);
    assert!(few > 0);
    assert_eq!(few, work(250, 0), "reads with 25 and 250 other routes");
    // Few are left, but the set still has the room of all that ended.
    assert_eq!(few, work(1, 5_000), "reads after 5,000 other routes ended");
}

/// The End-of-RIB of a source that did not restart ends no route, so it
/// reads no refusals.
#[test]
fn an_end_of_rib_without_a_restart_reads_no_refusals() {
    let source = peer_v4(Ipv4Addr::new(198, 51, 100, 12));
    let mut manager = test_manager();
    stable_overlay(&mut manager);
    peer_up(&mut manager, source, 1);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_eq!(manager.test_exact_export_full_prune_calls, 0);
}

/// A send looks its routes up in a set of refusals that was large once, and
/// does not read the set.
#[test]
fn a_send_does_not_read_the_room_of_ended_refusals() {
    let key = |row: u32| {
        let network = Ipv4Addr::from(0x0a00_0000 | row << 8);
        ExactExportKey::Unicast(Prefix::V4(Ipv4Prefix::new(network, 24)), 0)
    };
    let mut refused: HashSet<_> = (0..20_000).map(key).collect();
    refused.retain(|refusal| *refusal == key(7));
    let stale = crate::manager::distribution::stale_refusals(
        Some((&refused, 0)),
        None,
        [7, 8, 9]
            .map(|row| ((Afi::Ipv4, Safi::Unicast), move |_| key(row)))
            .into_iter(),
        |_| panic!("the set was read"),
        std::iter::empty(),
        &mut || {},
    );
    assert_eq!(stale, [key(7)]);
}
