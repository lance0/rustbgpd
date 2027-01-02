//! Add-Path and ORR export looks at only the neighbors that hold routes of
//! the family; candidate order and withdrawals match the old all-neighbor
//! walk.

use super::*;
use crate::PeerId;
use crate::adj_rib_in::FAMILY_TABLE_VISITS;
use crate::loc_rib::{labeled_tiebreak, labeled_tiebreak_orr, vpn_tiebreak, vpn_tiebreak_orr};
use crate::manager::VpnLabeledStagingContext;
use crate::manager::distribution::ExportTarget;
use crate::orr::OrrTopology;
use crate::orr::fixtures::{X, square_topology};
use crate::route::{LabeledRibRoute, VpnRibRoute};
use crate::test_support::peer_v4;
use crate::update::NeighborPolicyStats;
use rustbgpd_wire::{
    Afi, MplsLabelEntry, Origin, PathAttribute, RouteDistinguisher, Safi, VpnNlri, VpnPrefix,
    VpnRouteKey,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const LABELED: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
const SITE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// An address of a router that the vantage reaches.
const REACHABLE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, X, 1));
const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

#[derive(Clone, Copy)]
enum Mode {
    AddPath(u32),
    Orr,
}

fn vpn_route(source: PeerId, ip: Ipv4Addr, index: u32, path_id: u32) -> VpnRibRoute {
    let rd = RouteDistinguisher([
        0,
        0,
        0xfd,
        0xe8,
        (index >> 24) as u8,
        u8::try_from((index >> 16) & 0xff).unwrap(),
        u8::try_from((index >> 8) & 0xff).unwrap(),
        u8::try_from(index & 0xff).unwrap(),
    ]);
    let nlri = VpnNlri {
        labels: vec![MplsLabelEntry::try_new(1000, 0, true).unwrap()],
        route_distinguisher: rd,
        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap(),
    };
    VpnRibRoute {
        nlri,
        next_hop: IpAddr::V4(ip),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: source,
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(100),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ebgp,
        peer_router_id: ip,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id,
    }
}

fn labeled_route(source: PeerId, ip: Ipv4Addr, index: u8, path_id: u32) -> LabeledRibRoute {
    let mut route = make_labeled_rib_route(ip, index, 100, 100);
    route.peer = source;
    route.origin_type = crate::route::RouteOrigin::Ebgp;
    route.peer_router_id = ip;
    route.path_id = path_id;
    route
}

struct Fixture {
    manager: RibManager,
    sources: Vec<PeerId>,
    client: PeerId,
    keys_vpn: Vec<VpnRouteKey>,
    keys_labeled: Vec<Prefix>,
    topo: OrrTopology,
    spf: crate::orr::SpfResult,
    peer_is_rr_client: HashMap<PeerId, bool>,
}

fn fixture(empty_neighbors: usize, key_count: u8) -> Fixture {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, Some(ROUTER), BgpMetrics::new());
    let total = 2 + empty_neighbors;
    let sources: Vec<PeerId> = (0..2)
        .map(|i| peer_v4(Ipv4Addr::new(10, 0, 0, u8::try_from(i + 1).unwrap())))
        .collect();
    let mut peer_is_rr_client = HashMap::new();
    let mut ribs: HashMap<PeerId, AdjRibIn> = HashMap::new();
    for i in 0..total {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 0, u8::try_from(i + 1).unwrap()));
        ribs.insert(peer, AdjRibIn::new(peer));
        peer_is_rr_client.insert(peer, true);
    }
    let client = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    peer_is_rr_client.insert(client, true);
    let mut keys_vpn = Vec::new();
    let mut keys_labeled = Vec::new();
    for index in 0..u32::from(key_count) {
        let a_ip = Ipv4Addr::new(10, 0, 0, 1);
        let b_ip = Ipv4Addr::new(10, 0, 0, 2);
        let a = vpn_route(sources[0], a_ip, index, 0);
        let mut b = vpn_route(sources[1], b_ip, index, 0);
        b.next_hop = REACHABLE;
        let vpn_key = a.nlri.key();
        ribs.get_mut(&sources[0]).unwrap().insert_vpn(a);
        ribs.get_mut(&sources[1]).unwrap().insert_vpn(b);
        keys_vpn.push(vpn_key);
        let idx = u8::try_from(index).unwrap();
        let la = labeled_route(sources[0], a_ip, idx + 10, 0);
        let mut lb = labeled_route(sources[1], b_ip, idx + 10, 0);
        lb.next_hop = REACHABLE;
        let labeled_key = la.nlri.key();
        ribs.get_mut(&sources[0]).unwrap().insert_labeled(la);
        ribs.get_mut(&sources[1]).unwrap().insert_labeled(lb);
        keys_labeled.push(labeled_key);
    }
    for (i, vpn_key) in keys_vpn.iter().enumerate() {
        let vpn_candidates: Vec<&VpnRibRoute> = ribs[&sources[0]]
            .iter_vpn_for_nlri(vpn_key)
            .chain(ribs[&sources[1]].iter_vpn_for_nlri(vpn_key))
            .collect();
        manager
            .loc_rib
            .recompute_vpn(*vpn_key, vpn_candidates.into_iter());
        let labeled_key = keys_labeled[i];
        let labeled_candidates: Vec<&LabeledRibRoute> = ribs[&sources[0]]
            .iter_labeled_for_prefix(&labeled_key)
            .chain(ribs[&sources[1]].iter_labeled_for_prefix(&labeled_key))
            .collect();
        manager
            .loc_rib
            .recompute_labeled(labeled_key, labeled_candidates.into_iter());
    }
    manager.ribs = ribs;
    manager.adj_ribs_out.insert(client, AdjRibOut::new(client));
    let routes = square_topology(SITE);
    let topo = OrrTopology::build(routes.iter());
    let vantage = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 3));
    let spf = topo.spf(topo.resolve_node(vantage).unwrap());
    // The second source ranks second, but only its next hop has a cost. So ORR
    // has to pick another route than the ordinary ranking.
    assert!(spf.cost_to(&topo, REACHABLE).is_some());
    assert_eq!(
        spf.cost_to(&topo, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        None
    );
    Fixture {
        manager,
        sources,
        client,
        keys_vpn,
        keys_labeled,
        topo,
        spf,
        peer_is_rr_client,
    }
}

fn stage_vpn(
    fx: &Fixture,
    keys: &[VpnRouteKey],
    mode: Mode,
) -> (Vec<VpnRibRoute>, Vec<crate::route::VpnRibRouteKey>) {
    let sendable = vec![VPN];
    let key_set: HashSet<VpnRouteKey> = keys.iter().copied().collect();
    let limits: HashMap<(Afi, Safi), u32> = match mode {
        Mode::AddPath(max) => HashMap::from([(VPN, max)]),
        Mode::Orr => HashMap::new(),
    };
    let families = [VPN];
    let metrics = BgpMetrics::new();
    let mut policy_stats = NeighborPolicyStats::default();
    let label = fx.client.label();
    let mut target = ExportTarget::Peer {
        peer: fx.client,
        peer_asn: Some(65000),
        peer_group: None,
        metrics: &metrics,
        policy_stats: &mut policy_stats,
        peer_label: &label,
    };
    let context = VpnLabeledStagingContext {
        loc_rib: &fx.manager.loc_rib,
        ribs: crate::manager::StagingRibs::new(&fx.manager.ribs),
        rib_out: &fx.manager.adj_ribs_out[&fx.client],
        peer_is_rr_client: &fx.peer_is_rr_client,
        target_is_ebgp: false,
        interpret_rfc1997: crate::Rfc1997Export::Enforce,
        target_is_rr_client: true,
        cluster_id: Some(ROUTER),
        sendable: Some(&sendable),
        llgr: None,
        orr_ctx: matches!(mode, Mode::Orr).then_some((&fx.topo, &fx.spf)),
        add_path_send_limits: matches!(mode, Mode::AddPath(_)).then_some(&limits),
        add_path_send_families: if matches!(mode, Mode::AddPath(_)) {
            &families
        } else {
            &[]
        },
        export_pol: None,
        force: false,
    };
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::stage_vpn_routes_with_checkpoint(
        &context,
        &key_set,
        &mut target,
        None,
        &mut announce,
        &mut withdraw,
        None,
        None,
        &mut || {},
    );
    (announce, withdraw)
}

fn stage_labeled(
    fx: &Fixture,
    keys: &[Prefix],
    mode: Mode,
) -> (Vec<LabeledRibRoute>, Vec<crate::route::LabeledRibRouteKey>) {
    let sendable = vec![LABELED];
    let key_set: HashSet<Prefix> = keys.iter().copied().collect();
    let limits: HashMap<(Afi, Safi), u32> = match mode {
        Mode::AddPath(max) => HashMap::from([(LABELED, max)]),
        Mode::Orr => HashMap::new(),
    };
    let families = [LABELED];
    let metrics = BgpMetrics::new();
    let mut policy_stats = NeighborPolicyStats::default();
    let label = fx.client.label();
    let mut target = ExportTarget::Peer {
        peer: fx.client,
        peer_asn: Some(65000),
        peer_group: None,
        metrics: &metrics,
        policy_stats: &mut policy_stats,
        peer_label: &label,
    };
    let context = VpnLabeledStagingContext {
        loc_rib: &fx.manager.loc_rib,
        ribs: crate::manager::StagingRibs::new(&fx.manager.ribs),
        rib_out: &fx.manager.adj_ribs_out[&fx.client],
        peer_is_rr_client: &fx.peer_is_rr_client,
        target_is_ebgp: false,
        interpret_rfc1997: crate::Rfc1997Export::Enforce,
        target_is_rr_client: true,
        cluster_id: Some(ROUTER),
        sendable: Some(&sendable),
        llgr: None,
        orr_ctx: matches!(mode, Mode::Orr).then_some((&fx.topo, &fx.spf)),
        add_path_send_limits: matches!(mode, Mode::AddPath(_)).then_some(&limits),
        add_path_send_families: if matches!(mode, Mode::AddPath(_)) {
            &families
        } else {
            &[]
        },
        export_pol: None,
        force: false,
    };
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::stage_labeled_routes_with_checkpoint(
        &context,
        &key_set,
        &mut target,
        &mut announce,
        &mut withdraw,
        None,
        None,
        &mut || {},
    );
    (announce, withdraw)
}

fn reference_vpn<'a>(fx: &'a Fixture, key: &'a VpnRouteKey) -> Vec<&'a VpnRibRoute> {
    let mut candidates = Vec::new();
    for rib in fx.manager.ribs.values() {
        for route in rib.iter_vpn_for_nlri(key) {
            if route.peer != fx.client {
                candidates.push(route);
            }
        }
    }
    candidates
}

fn reference_labeled<'a>(fx: &'a Fixture, key: &'a Prefix) -> Vec<&'a LabeledRibRoute> {
    let mut candidates = Vec::new();
    for rib in fx.manager.ribs.values() {
        for route in rib.iter_labeled_for_prefix(key) {
            if route.peer != fx.client {
                candidates.push(route);
            }
        }
    }
    candidates
}

fn insert_existing_vpn(fx: &mut Fixture, key: VpnRouteKey, path_ids: &[u32]) {
    let template = vpn_route(fx.sources[0], Ipv4Addr::new(192, 0, 2, 250), 9_999, 0);
    for &path_id in path_ids {
        let mut route = template.clone();
        route.nlri = VpnNlri {
            labels: route.nlri.labels.clone(),
            route_distinguisher: key.route_distinguisher,
            prefix: key.prefix,
        };
        route.path_id = path_id;
        route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250));
        fx.manager
            .adj_ribs_out
            .get_mut(&fx.client)
            .unwrap()
            .insert_vpn(route);
    }
}

fn insert_existing_labeled(fx: &mut Fixture, key: Prefix, path_ids: &[u32]) {
    let mut template = labeled_route(fx.sources[0], Ipv4Addr::new(192, 0, 2, 250), 250, 0);
    template.nlri = rustbgpd_wire::LabeledNlri {
        labels: template.nlri.labels.clone(),
        prefix: key,
    };
    for &path_id in path_ids {
        let mut route = template.clone();
        route.path_id = path_id;
        route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250));
        fx.manager
            .adj_ribs_out
            .get_mut(&fx.client)
            .unwrap()
            .insert_labeled(route);
    }
}

#[test]
fn addpath_and_orr_look_only_at_nonempty_family_tables_and_stay_flat() {
    let keys: Vec<u8> = (0..8).collect();
    for empty in [8usize, 64] {
        let fx = fixture(empty, u8::try_from(keys.len()).unwrap());
        for mode in [Mode::AddPath(2), Mode::Orr] {
            for labeled in [false, true] {
                FAMILY_TABLE_VISITS.set(0);
                if labeled {
                    let keys = fx.keys_labeled.clone();
                    let _ = stage_labeled(&fx, &keys, mode);
                } else {
                    let keys = fx.keys_vpn.clone();
                    let _ = stage_vpn(&fx, &keys, mode);
                }
                let visits = FAMILY_TABLE_VISITS.get();
                assert_eq!(
                    visits,
                    2 * keys.len(),
                    "empty={empty} mode={} labeled={labeled} visited {visits} tables",
                    matches!(mode, Mode::AddPath(_))
                );
            }
        }
    }
}

#[test]
fn addpath_and_orr_match_the_old_walk_on_random_histories() {
    let fx = fixture(0, 1);
    let key = (fx.keys_vpn[0], fx.keys_labeled[0]);
    let best = (
        fx.manager.loc_rib.get_vpn(&key.0).unwrap().peer,
        fx.manager.loc_rib.get_labeled(&key.1).unwrap().peer,
    );
    assert_eq!(best, (fx.sources[0], fx.sources[0]));
    let sent = (
        stage_vpn(&fx, &[key.0], Mode::Orr).0[0].peer,
        stage_labeled(&fx, &[key.1], Mode::Orr).0[0].peer,
    );
    assert_eq!(sent, (fx.sources[1], fx.sources[1]));

    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for seed in 0..24usize {
        let mut fx = fixture(usize::try_from(rng.below(7)).unwrap(), 6);
        for index in 0..fx.keys_vpn.len() {
            let vpn_key = fx.keys_vpn[index];
            let labeled_key = fx.keys_labeled[index];
            let keep_any = rng.below(5) != 0;
            let source_a = keep_any && rng.below(3) != 0;
            let source_b = keep_any && rng.below(3) != 0;
            if !source_a {
                fx.manager
                    .ribs
                    .get_mut(&fx.sources[0])
                    .unwrap()
                    .withdraw_vpn(&crate::route::VpnRibRouteKey {
                        nlri_key: vpn_key,
                        path_id: 0,
                    });
                fx.manager
                    .ribs
                    .get_mut(&fx.sources[0])
                    .unwrap()
                    .withdraw_labeled(&crate::route::LabeledRibRouteKey {
                        prefix: labeled_key,
                        path_id: 0,
                    });
            }
            if !source_b {
                fx.manager
                    .ribs
                    .get_mut(&fx.sources[1])
                    .unwrap()
                    .withdraw_vpn(&crate::route::VpnRibRouteKey {
                        nlri_key: vpn_key,
                        path_id: 0,
                    });
                fx.manager
                    .ribs
                    .get_mut(&fx.sources[1])
                    .unwrap()
                    .withdraw_labeled(&crate::route::LabeledRibRouteKey {
                        prefix: labeled_key,
                        path_id: 0,
                    });
            }
            let mut existing = Vec::new();
            for id in [0u32, 1, 2, 3, 5, 9] {
                if rng.below(2) == 0 {
                    existing.push(id);
                }
            }
            insert_existing_vpn(&mut fx, vpn_key, &existing);
            insert_existing_labeled(&mut fx, labeled_key, &existing);
        }
        let vpn_keys = fx.keys_vpn.clone();
        let labeled_keys = fx.keys_labeled.clone();
        let limit = 1 + u32::try_from(rng.below(4)).unwrap();
        let modes = [Mode::AddPath(limit), Mode::Orr];
        for mode in modes {
            let (vpn_announce, vpn_withdraw) = stage_vpn(&fx, &vpn_keys, mode);
            let (labeled_announce, labeled_withdraw) = stage_labeled(&fx, &labeled_keys, mode);
            compare_vpn(&fx, &vpn_keys, mode, &vpn_announce, &vpn_withdraw, seed);
            compare_labeled(
                &fx,
                &labeled_keys,
                mode,
                &labeled_announce,
                &labeled_withdraw,
                seed,
            );
        }
    }
}

fn compare_vpn(
    fx: &Fixture,
    keys: &[VpnRouteKey],
    mode: Mode,
    announce: &[VpnRibRoute],
    withdraw: &[crate::route::VpnRibRouteKey],
    seed: usize,
) {
    let mut expected_announce: Vec<(VpnRouteKey, u32, PeerId, IpAddr)> = Vec::new();
    let mut expected_withdraw: Vec<(VpnRouteKey, u32)> = Vec::new();
    for &key in keys {
        let mut candidates = reference_vpn(fx, &key);
        let existing = fx.manager.adj_ribs_out[&fx.client]
            .vpn_path_ids_for_key(&key)
            .to_vec();
        match mode {
            Mode::AddPath(max) => {
                candidates.sort_by(|a, b| vpn_tiebreak(a, b));
                let take = candidates.len().min(usize::try_from(max).unwrap());
                for (rank, route) in candidates[..take].iter().enumerate() {
                    let path_id = u32::try_from(rank + 1).unwrap();
                    expected_announce.push((key, path_id, route.peer, route.next_hop));
                }
                let next_rank = u32::try_from(take + 1).unwrap();
                for path_id in existing {
                    if path_id == 0 || path_id >= next_rank {
                        expected_withdraw.push((key, path_id));
                    }
                }
            }
            Mode::Orr => {
                let winner = candidates.into_iter().min_by(|a, b| {
                    vpn_tiebreak_orr(
                        a,
                        b,
                        fx.spf.cost_to(&fx.topo, a.next_hop),
                        fx.spf.cost_to(&fx.topo, b.next_hop),
                    )
                });
                if let Some(route) = winner {
                    expected_announce.push((key, 0, route.peer, route.next_hop));
                    for path_id in existing {
                        if path_id != 0 {
                            expected_withdraw.push((key, path_id));
                        }
                    }
                } else {
                    for path_id in existing {
                        expected_withdraw.push((key, path_id));
                    }
                }
            }
        }
    }
    let mut actual_announce: Vec<_> = announce
        .iter()
        .map(|route| (route.nlri.key(), route.path_id, route.peer, route.next_hop))
        .collect();
    actual_announce.sort_by_key(|entry| (format!("{:?}", entry.0), entry.1));
    expected_announce.sort_by_key(|entry| (format!("{:?}", entry.0), entry.1));
    assert_eq!(
        actual_announce, expected_announce,
        "seed={seed} vpn announce"
    );
    let mut actual_withdraw: Vec<_> = withdraw
        .iter()
        .map(|key| (key.nlri_key, key.path_id))
        .collect();
    expected_withdraw.sort_unstable();
    actual_withdraw.sort_unstable();
    assert_eq!(
        actual_withdraw, expected_withdraw,
        "seed={seed} vpn withdraw"
    );
}

fn compare_labeled(
    fx: &Fixture,
    keys: &[Prefix],
    mode: Mode,
    announce: &[LabeledRibRoute],
    withdraw: &[crate::route::LabeledRibRouteKey],
    seed: usize,
) {
    let mut expected_announce: Vec<(Prefix, u32, PeerId, IpAddr)> = Vec::new();
    let mut expected_withdraw: Vec<(Prefix, u32)> = Vec::new();
    for &key in keys {
        let mut candidates = reference_labeled(fx, &key);
        let existing = fx.manager.adj_ribs_out[&fx.client]
            .labeled_path_ids_for_key(&key)
            .to_vec();
        match mode {
            Mode::AddPath(max) => {
                candidates.sort_by(|a, b| labeled_tiebreak(a, b));
                let take = candidates.len().min(usize::try_from(max).unwrap());
                for (rank, route) in candidates[..take].iter().enumerate() {
                    let path_id = u32::try_from(rank + 1).unwrap();
                    expected_announce.push((key, path_id, route.peer, route.next_hop));
                }
                let next_rank = u32::try_from(take + 1).unwrap();
                for path_id in existing {
                    if path_id == 0 || path_id >= next_rank {
                        expected_withdraw.push((key, path_id));
                    }
                }
            }
            Mode::Orr => {
                let winner = candidates.into_iter().min_by(|a, b| {
                    labeled_tiebreak_orr(
                        a,
                        b,
                        fx.spf.cost_to(&fx.topo, a.next_hop),
                        fx.spf.cost_to(&fx.topo, b.next_hop),
                    )
                });
                if let Some(route) = winner {
                    expected_announce.push((key, 0, route.peer, route.next_hop));
                    for path_id in existing {
                        if path_id != 0 {
                            expected_withdraw.push((key, path_id));
                        }
                    }
                } else {
                    for path_id in existing {
                        expected_withdraw.push((key, path_id));
                    }
                }
            }
        }
    }
    let mut actual_announce: Vec<_> = announce
        .iter()
        .map(|route| (route.nlri.key(), route.path_id, route.peer, route.next_hop))
        .collect();
    actual_announce.sort_by_key(|entry| (format!("{:?}", entry.0), entry.1));
    expected_announce.sort_by_key(|entry| (format!("{:?}", entry.0), entry.1));
    assert_eq!(
        actual_announce, expected_announce,
        "seed={seed} labeled announce"
    );
    let mut actual_withdraw: Vec<_> = withdraw
        .iter()
        .map(|key| (key.prefix, key.path_id))
        .collect();
    expected_withdraw.sort_unstable();
    actual_withdraw.sort_unstable();
    assert_eq!(
        actual_withdraw, expected_withdraw,
        "seed={seed} labeled withdraw"
    );
}

/// Unicast Add-Path export policy sees the same rendered `AS_PATH` string as
/// single-best export; a regex deny must still suppress matching candidates.
#[test]
fn add_path_export_policy_as_path_regex_filters_unicast() {
    let (_tx, rx) = mpsc::channel(4);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: out_tx,
        export_policy: Some(super::policy::deny_as_path_65200()),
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

    let source = Ipv4Addr::new(10, 0, 0, 1);
    let source_peer = peer_v4(source);
    register_test_peer(&mut manager, source_peer, 0);
    let denied_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let permitted_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    manager.handle_update(super::lifecycle::test_routes_received(
        source_peer,
        vec![
            make_route_with_as_path(denied_prefix, source, vec![65100, 65200]),
            make_route_with_as_path(permitted_prefix, source, vec![65100, 65300]),
        ],
    ));
    drain_route_chunks(&mut manager);

    let mut announced = HashSet::new();
    while let Ok(update) = out_rx.try_recv() {
        let update = delivered(update);
        announced.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(
        announced,
        HashSet::from([Prefix::V4(permitted_prefix)]),
        "the export regex must see the candidate's AS_PATH string"
    );
}

/// An exact-export rejected blackholing replacement must not take the
/// departing RTBH key; the accepted replacement keeps it, so the receiver
/// never sees its last blackhole key withdrawn.
#[test]
fn add_path_exact_export_rejection_preserves_departing_rtbh_key() {
    let (_tx, rx) = mpsc::channel(4);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    manager.handle_update(super::exportability::refuse_odd_preferences(target, 0));
    let (out_tx, mut out_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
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
    while out_rx.try_recv().is_ok() {}

    let source = Ipv4Addr::new(10, 0, 0, 1);
    let source_peer = peer_v4(source);
    register_test_peer(&mut manager, source_peer, 0);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32);
    let blackhole = rustbgpd_wire::COMMUNITY_BLACKHOLE;
    let route = |path_id: u32, local_pref: u32| {
        let mut route = make_route_with_lp(prefix, source, local_pref);
        route.path_id = path_id;
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(vec![blackhole]));
        });
        route
    };
    manager.handle_update(super::lifecycle::test_routes_received(
        source_peer,
        vec![route(1, 200)],
    ));
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::BTreeMap::new();
    let drain_wire = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
                      wire: &mut std::collections::BTreeMap<u32, u32>| {
        while let Ok(update) = rx.try_recv() {
            let update = delivered(update);
            for (_, path_id) in update.unicast_withdrawals() {
                wire.remove(path_id);
            }
            for route in update.announce.iter() {
                wire.insert(route.path_id, route.local_pref());
            }
        }
    };
    drain_wire(&mut out_rx, &mut wire);
    assert_eq!(
        wire,
        std::collections::BTreeMap::from([(1, 200)]),
        "initial RTBH row"
    );

    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source_peer,
        session_id: 0,
        announced: vec![route(2, 301), route(3, 100)],
        withdrawn: vec![(Prefix::V4(prefix), 1)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    drain_wire(&mut out_rx, &mut wire);
    assert_eq!(
        wire,
        std::collections::BTreeMap::from([(1, 100)]),
        "the accepted blackholing path keeps the departing RTBH key"
    );
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) % n
    }
}
