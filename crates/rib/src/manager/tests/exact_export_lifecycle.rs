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

fn register_exact_export_receiver(
    m: &mut RibManager,
    target: PeerId,
    private: bool,
    families: Vec<(Afi, Safi)>,
    cap: usize,
    reject: Vec<ExactExportKey>,
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    Arc<super::exportability::MockExactExportEncoder>,
) {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let enc = super::exportability::MockExactExportEncoder::accepting(1);
    enc.set_profile(2, reject);
    m.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: target,
        session_id: 7,
        encoder: enc.clone(),
    });
    let (out_tx, mut out_rx) = mpsc::channel(cap);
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
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        add_path_send_max: 0,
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
    assert_eq!(m.grouped_member_of(target).is_none(), private);
    (out_tx, out_rx, enc)
}

fn send_v4_route(m: &mut RibManager, peer: PeerId, ip: Ipv4Addr, prefix: Ipv4Prefix) {
    m.handle_update(RibUpdate::RoutesReceived {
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
    drain_route_chunks(m);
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

/// All three refresh endings (`EndRouteRefresh`, `RouteRefreshTimeout`,
/// `expire_refresh_windows`) retire dead exact-export rejections for Unicast,
/// VPN, and unindexed `FlowSpec`, keep live multi-source entries, and re-count
/// `bgp_exact_export_rejections_total` when an unexportable route returns.
#[tokio::test(start_paused = true)]
async fn eorr_retires_exact_export_rejections_across_endings_and_families() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let vpn_fam = (Afi::Ipv4, Safi::MplsVpn);
    let fs_fam = (Afi::Ipv4, Safi::FlowSpec);
    let source_ip = Ipv4Addr::new(198, 51, 100, 1);
    let source = peer_v4(source_ip);
    let backup_ip = Ipv4Addr::new(198, 51, 100, 2);
    let backup = peer_v4(backup_ip);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let p_r = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let key_r = ExactExportKey::Unicast(Prefix::V4(p_r), 0);

    for mode in [0_u8, 1, 2] {
        let mut m = test_manager();
        peer_up(&mut m, source, 1);
        let (_tx, mut rx, enc) =
            register_exact_export_receiver(&mut m, target, true, vec![v4], 16, vec![key_r.clone()]);
        send_v4_route(&mut m, source, source_ip, p_r);
        assert!(m.peer_unexportable[&target].contains(&key_r));
        assert_eq!(rejection_metric_total(&m), 1.0);

        finish_source_refresh(&mut m, source, v4, mode).await;
        assert!(
            !m.peer_unexportable.contains_key(&target),
            "mode={mode}: refresh ending must retire dead rejection"
        );
        assert!(m.clean_policy_transition_peer_ready(target));
        assert_eq!(m.test_exact_export_full_prune_calls, 0);

        send_v4_route(&mut m, source, source_ip, p_r);
        assert_eq!(
            rejection_metric_total(&m),
            2.0,
            "mode={mode}: must re-count"
        );

        finish_source_refresh(&mut m, source, v4, mode).await;
        enc.set_profile(3, []);
        send_v4_route(&mut m, source, source_ip, p_r);
        let envs: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok().map(delivered)).collect();
        assert_eq!(
            envs.iter()
                .flat_map(|u| u.announce.iter().map(|r| r.prefix))
                .collect::<Vec<_>>(),
            vec![Prefix::V4(p_r)]
        );
        assert_eq!(
            envs.iter()
                .flat_map(|u| u.unicast_withdrawals().copied())
                .collect::<Vec<_>>(),
            [] as [(Prefix, u32); 0]
        );
    }

    // Second source still holds R -> record stays.
    {
        let mut m = test_manager();
        peer_up(&mut m, source, 1);
        peer_up(&mut m, backup, 1);
        let (_tx, _rx, _enc) =
            register_exact_export_receiver(&mut m, target, true, vec![v4], 16, vec![key_r.clone()]);
        send_v4_route(&mut m, source, source_ip, p_r);
        send_v4_route(&mut m, backup, backup_ip, p_r);
        finish_source_refresh(&mut m, source, v4, 0).await;
        assert!(m.peer_unexportable[&target].contains(&key_r));
    }

    // VPN and unindexed FlowSpec retire through normal EndRouteRefresh.
    {
        let mut m = test_manager();
        peer_up(&mut m, source, 1);
        let vpn = make_vpn_rib_route(source_ip, 41, 1041, 100);
        let vpn_key = ExactExportKey::Vpn(vpn.key());
        let fs = make_flowspec_route(source_ip);
        let fs_key = ExactExportKey::FlowSpec(fs.selection_key());
        let (_tx, _rx, _enc) = register_exact_export_receiver(
            &mut m,
            target,
            true,
            vec![v4, vpn_fam, fs_fam],
            16,
            vec![vpn_key.clone(), fs_key.clone()],
        );
        m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: source,
            session_id: 1,
            announced: vec![vpn],
            withdrawn: vec![],
        });
        m.handle_update(RibUpdate::RoutesReceived {
            peer: source,
            session_id: 1,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![fs],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut m);
        assert!(m.peer_unexportable[&target].contains(&vpn_key));
        assert!(m.peer_unexportable[&target].contains(&fs_key));

        finish_source_refresh(&mut m, source, vpn_fam, 0).await;
        assert!(!m.peer_unexportable[&target].contains(&vpn_key));
        assert!(m.peer_unexportable[&target].contains(&fs_key));

        finish_source_refresh(&mut m, source, fs_fam, 0).await;
        assert!(!m.peer_unexportable.contains_key(&target));
    }
}

/// A dirty grouped client without an admitted-key proof keeps its refusal
/// record while a withdrawal for that key is still owed across `EndRouteRefresh`,
/// `expire_refresh_windows`, `RoutesReceived` withdrawals, and source `PeerDown`
/// (preventing a spurious wire `WITHDRAW(R)`), and always clears the record on
/// resync, group leave + resync, disconnect, or exportable return.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "covers all four withdrawal triggers and every guard-termination path in one test"
)]
async fn proofless_dirty_grouped_guard_prevents_spurious_withdrawals_and_clears() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let source_ip = Ipv4Addr::new(198, 51, 100, 1);
    let source = peer_v4(source_ip);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let p_r = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let p_q = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24);
    let key_r = ExactExportKey::Unicast(Prefix::V4(p_r), 0);

    let dirty_fixture = |proofless: bool| {
        let mut m = test_manager();
        peer_up(&mut m, source, 1);
        let (out_tx, out_rx, enc) =
            register_exact_export_receiver(&mut m, target, false, vec![v4], 2, vec![key_r.clone()]);
        send_v4_route(&mut m, source, source_ip, p_r);
        while out_tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
        if proofless {
            m.pending_group_admitted.fail_next_allocation_for_test();
        }
        send_v4_route(&mut m, source, source_ip, p_q);
        assert!(m.dirty_peers.contains(&target));
        assert_eq!(m.pending_group_admitted.contains_key(&target), !proofless);
        assert_eq!(m.group_recovery_fallback(target).is_some(), proofless);
        (m, out_rx, enc)
    };
    let drain_resync = |m: &mut RibManager, out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        while out_rx.try_recv().is_ok() {}
        m.resync_dirty_peers_bounded();
        std::iter::from_fn(|| out_rx.try_recv().ok().map(delivered)).collect::<Vec<_>>()
    };

    // 1. All four withdrawal triggers for a proofless dirty grouped peer.
    for trigger in [0_u8, 1, 2, 3] {
        let (mut m, mut out_rx, _enc) = dirty_fixture(true);
        match trigger {
            0 => finish_source_refresh(&mut m, source, v4, 0).await,
            1 => finish_source_refresh(&mut m, source, v4, 2).await,
            2 => {
                m.handle_update(RibUpdate::RoutesReceived {
                    peer: source,
                    session_id: 1,
                    announced: vec![],
                    withdrawn: vec![(Prefix::V4(p_r), 0)],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                });
                drain_route_chunks(&mut m);
            }
            _ => m.handle_update(RibUpdate::PeerDown {
                peer: source,
                session_id: 1,
            }),
        }
        assert!(
            m.peer_unexportable
                .get(&target)
                .is_some_and(|s| s.contains(&key_r)),
            "trigger={trigger}: guard must hold record while tombstone is owed"
        );
        let envs = drain_resync(&mut m, &mut out_rx);
        let withdraws: Vec<_> = envs
            .iter()
            .flat_map(|u| u.unicast_withdrawals().copied())
            .collect();
        assert!(
            !withdraws.contains(&(Prefix::V4(p_r), 0)),
            "trigger={trigger}: must not emit spurious WITHDRAW(R), got {withdraws:?}"
        );
        assert!(
            !m.peer_unexportable.contains_key(&target),
            "trigger={trigger}: resync must clear retained record"
        );
    }

    // 2. Proof-backed dirty grouped peer retires immediately on EoRR, 0 spurious withdrawals.
    {
        let (mut m, mut out_rx, _enc) = dirty_fixture(false);
        finish_source_refresh(&mut m, source, v4, 0).await;
        assert!(!m.peer_unexportable.contains_key(&target));
        let envs = drain_resync(&mut m, &mut out_rx);
        let withdraws: Vec<_> = envs
            .iter()
            .flat_map(|u| u.unicast_withdrawals().copied())
            .collect();
        assert_eq!(withdraws, [] as [(Prefix, u32); 0]);
    }

    // 3. Proofless dirty peer leaves group to private (dissolving its group) ->
    // pending_extra_withdraws carries the tombstone across prune, and private
    // resync suppresses WITHDRAW(R) and clears the record.
    {
        let (mut m, mut out_rx, _enc) = dirty_fixture(true);
        finish_source_refresh(&mut m, source, v4, 0).await;
        let old_gid = m.grouped_member_of(target).unwrap();
        m.handle_update(RibUpdate::PeerSlowState {
            peer: target,
            session_id: 7,
            slow: true,
        });
        assert!(m.grouped_member_of(target).is_none());
        assert!(!m.group_ribs.contains_key(&old_gid));
        assert!(
            m.pending_extra_withdraws[&target]
                .unicast
                .contains(&(Prefix::V4(p_r), 0))
        );
        m.prune_exact_export_rejections();
        assert!(m.peer_unexportable[&target].contains(&key_r));
        let envs = drain_resync(&mut m, &mut out_rx);
        let withdraws: Vec<_> = envs
            .iter()
            .flat_map(|u| u.unicast_withdrawals().copied())
            .collect();
        assert!(!withdraws.contains(&(Prefix::V4(p_r), 0)));
        assert!(!m.peer_unexportable.contains_key(&target));
    }

    // 4. Proofless dirty peer disconnects -> cleared immediately.
    {
        let (mut m, _out_rx, _enc) = dirty_fixture(true);
        finish_source_refresh(&mut m, source, v4, 0).await;
        m.handle_update(RibUpdate::PeerDown {
            peer: target,
            session_id: 7,
        });
        assert!(!m.peer_unexportable.contains_key(&target));
    }

    // 5. Route R returns before resync (exportable -> announced & cleared;
    // still unexportable -> kept while live, cleared on subsequent clean EoRR).
    for now_exportable in [true, false] {
        let (mut m, mut out_rx, enc) = dirty_fixture(true);
        finish_source_refresh(&mut m, source, v4, 0).await;
        if now_exportable {
            enc.set_profile(3, []);
        }
        send_v4_route(&mut m, source, source_ip, p_r);
        let envs = drain_resync(&mut m, &mut out_rx);
        assert_eq!(
            envs.iter()
                .flat_map(|u| u.announce.iter().map(|r| r.prefix))
                .any(|p| p == Prefix::V4(p_r)),
            now_exportable
        );
        assert_eq!(m.peer_unexportable.contains_key(&target), !now_exportable);
        if !now_exportable {
            finish_source_refresh(&mut m, source, v4, 0).await;
            assert!(!m.peer_unexportable.contains_key(&target));
        }
    }
}

/// Work count: sweeping 8 and 32 unrelated routes while an unrelated refusal
/// record exists performs 0 full prunes and 0 liveness reads on both normal
/// `EndRouteRefresh` and `expire_refresh_windows` (red on main for timeout).
#[tokio::test(start_paused = true)]
async fn eorr_unrelated_sweep_performs_zero_exact_export_liveness_reads() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let source_ip = Ipv4Addr::new(198, 51, 100, 1);
    let source = peer_v4(source_ip);

    for k in [8_u8, 32] {
        for mode in [0_u8, 2] {
            let mut m = test_manager();
            stable_overlay(&mut m);
            peer_up(&mut m, source, 1);
            let announced = (1..=k)
                .map(|i| {
                    make_route(
                        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, i), 32),
                        source_ip,
                    )
                })
                .collect();
            m.handle_update(RibUpdate::RoutesReceived {
                peer: source,
                session_id: 1,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            });
            drain_route_chunks(&mut m);
            m.test_exact_export_full_prune_calls = 0;
            m.test_exact_export_liveness_reads = 0;

            finish_source_refresh(&mut m, source, v4, mode).await;
            assert_eq!(
                m.test_exact_export_full_prune_calls, 0,
                "k={k}, mode={mode}: must not full-prune"
            );
            assert_eq!(
                m.test_exact_export_liveness_reads, 0,
                "k={k}, mode={mode}: must perform zero liveness reads for unrelated sweep"
            );
        }
    }
}
