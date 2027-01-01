//! Selection of VPN, EVPN, labeled and `FlowSpec` routes leaves out the
//! neighbors without a route of the family. Random histories compare every
//! best route with the best of a scan of all neighbors.

use super::*;
use crate::loc_rib::LocRib;
use crate::route::{FlowSpecKey, LabeledRibRoute};
use crate::test_support::{make_flowspec_route, peer_v4};
use crate::update::LocalEvpnOrigin;

const PEERS: u64 = 6;
const KEYS: u8 = 4;
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const LABELED: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const RULES: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
const VPN_RULES: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpecVpn);
const FAMILIES: [(Afi, Safi); 5] = [VPN, LABELED, EVPN, RULES, VPN_RULES];
const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) % n
    }

    fn key(&mut self) -> u8 {
        u8::try_from(self.below(KEYS.into())).unwrap()
    }
}

fn address(peer: u64) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, u8::try_from(peer).unwrap() + 1)
}

/// Few distinct ranks, so most pairs tie down to the neighbor.
fn attributes(rank: u64) -> Arc<AttrSet> {
    AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(if rank == 0 { 200 } else { 100 }),
        PathAttribute::Med(u32::try_from(rank).unwrap() / 2),
    ])
}

fn vpn(from: Ipv4Addr, key: u8, path_id: u32, rank: u64) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(from, key, 100, 100);
    route.attributes = attributes(rank);
    route.peer_router_id = ROUTER;
    route.path_id = path_id;
    route
}

fn labeled(from: Ipv4Addr, key: u8, path_id: u32, rank: u64) -> LabeledRibRoute {
    let mut route = make_labeled_rib_route(from, key, 100, 100);
    route.attributes = attributes(rank);
    route.peer_router_id = ROUTER;
    route.path_id = path_id;
    route
}

fn imet(from: Ipv4Addr, key: u8, rank: u64) -> EvpnRibRoute {
    let mut route = make_evpn_imet(ROUTER, key.into());
    route.peer = peer_v4(from);
    route.next_hop = IpAddr::V4(from);
    route.attributes = attributes(rank);
    route
}

fn rule(from: Ipv4Addr, key: u8, vpn: bool, rank: u64) -> FlowSpecRoute {
    let mut route = make_flowspec_route(from);
    route.rd = vpn.then_some(RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]));
    route.peer_router_id = ROUTER;
    route.attributes = attributes(rank);
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, key, 0), 24)),
    )];
    route
}

fn rule_key(key: u8, vpn: bool) -> FlowSpecKey {
    rule(ROUTER, key, vpn, 0).selection_key()
}

/// One UPDATE of one family, or of unicast routes only.
fn receive(random: &mut Random, manager: &mut RibManager, from: u64, session_id: u64) {
    let (peer, address) = (peer_v4(address(from)), address(from));
    let family = random.below(6);
    let rows: Vec<_> = (0..=random.below(3))
        .map(|_| {
            let path_id = u32::try_from(random.below(2)).unwrap();
            (random.key(), path_id, random.below(4), random.below(5) > 1)
        })
        .collect();
    let some = |add: bool| rows.iter().copied().filter(move |row| row.3 == add);
    let rules = matches!(family, 3 | 4);
    manager.handle_update(match family {
        0 => RibUpdate::VpnRoutesReceived {
            peer,
            session_id,
            announced: some(true)
                .map(|(k, id, rank, _)| vpn(address, k, id, rank))
                .collect(),
            withdrawn: some(false)
                .map(|(k, id, ..)| vpn(address, k, id, 0).key())
                .collect(),
        },
        1 => RibUpdate::LabeledRoutesReceived {
            peer,
            session_id,
            announced: some(true)
                .map(|(k, id, rank, _)| labeled(address, k, id, rank))
                .collect(),
            withdrawn: some(false)
                .map(|(k, id, ..)| labeled(address, k, id, 0).key())
                .collect(),
        },
        _ => RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced: some(family == 5)
                .filter(|_| family == 5)
                .map(|(k, ..)| make_indexed_route(k.into(), address))
                .collect(),
            withdrawn: vec![],
            flowspec_announced: some(true)
                .filter(|_| rules)
                .map(|(k, _, rank, _)| rule(address, k, family == 4, rank))
                .collect(),
            flowspec_withdrawn: some(false)
                .filter(|_| rules)
                .map(|(k, ..)| rule_key(k, family == 4))
                .collect(),
            evpn_announced: some(true)
                .filter(|_| family == 2)
                .map(|(k, _, rank, _)| imet(address, k, rank))
                .collect(),
            evpn_withdrawn: some(false)
                .filter(|_| family == 2)
                .map(|(k, ..)| imet(address, k, 0).key())
                .collect(),
            validated_with: None,
        },
    });
}

fn local(random: &mut Random, manager: &mut RibManager) {
    let (key, vpn, rank) = (random.key(), random.below(2) == 0, random.below(4));
    let origin = LocalEvpnOrigin::Api;
    manager.handle_update(match random.below(4) {
        0 => {
            let mut route = imet(ROUTER, key, rank);
            route.peer = LOCAL_PEER;
            route.origin_type = crate::route::RouteOrigin::Local;
            let reply = oneshot::channel().0;
            RibUpdate::InjectEvpn {
                route,
                origin,
                reply,
            }
        }
        1 => {
            let key = imet(ROUTER, key, 0).key();
            let reply = oneshot::channel().0;
            RibUpdate::WithdrawEvpn { key, origin, reply }
        }
        2 => {
            let mut route = rule(ROUTER, key, vpn, rank);
            route.peer = LOCAL_PEER;
            route.origin_type = crate::route::RouteOrigin::Local;
            let reply = oneshot::channel().0;
            RibUpdate::InjectFlowSpec { route, reply }
        }
        _ => RibUpdate::WithdrawFlowSpec {
            key: rule_key(key, vpn),
            allow_missing: true,
            owner: String::new(),
            override_owner: false,
            reply: oneshot::channel().0,
        },
    });
}

fn restart(random: &mut Random, peer: PeerId, session_id: u64) -> RibUpdate {
    let gr_families: Vec<_> = FAMILIES
        .into_iter()
        .filter(|_| random.below(4) > 0)
        .collect();
    let llgr = random.below(2) == 0;
    let long_lived = |&(afi, safi): &(Afi, Safi)| rustbgpd_wire::LlgrFamily {
        afi,
        safi,
        forwarding_preserved: true,
        stale_time: 3600,
    };
    RibUpdate::PeerGracefulRestart {
        peer,
        session_id,
        restart_time: 120,
        stale_routes_time: 360,
        peer_notification_gr: random.below(2) == 0,
        peer_llgr_capable: llgr,
        peer_llgr_families: gr_families
            .iter()
            .filter(|_| llgr)
            .map(long_lived)
            .collect(),
        llgr_stale_time: if llgr { 3600 } else { 0 },
        gr_families,
    }
}

macro_rules! same_best {
    ($context:expr, $full:expr, $chosen:expr) => {
        assert_eq!(
            $full.map(|r| (r.peer, r.is_stale, r.is_llgr_stale(), r.attributes.clone())),
            $chosen.map(|r| (r.peer, r.is_stale, r.is_llgr_stale(), r.attributes.clone())),
            "{}",
            $context
        );
    };
}

/// How many keys of each family have a best route.
fn compare(manager: &RibManager, validates: bool, context: &str) -> [usize; 5] {
    let mut full = LocRib::new();
    let chosen = &manager.loc_rib;
    let ribs = || manager.ribs.values();
    let mut found = [0; 5];
    for n in 0..KEYS {
        let context = format!("{context}, key {n}");
        if !manager.selection_deferred(VPN) {
            let key = vpn(ROUTER, n, 0, 0).nlri.key();
            full.recompute_vpn(key, ribs().flat_map(|rib| rib.iter_vpn_for_nlri(&key)));
            let id = |r: &VpnRibRoute| r.path_id;
            assert_eq!(
                full.get_vpn(&key).map(id),
                chosen.get_vpn(&key).map(id),
                "{context}"
            );
            same_best!(context, full.get_vpn(&key), chosen.get_vpn(&key));
            found[0] += usize::from(chosen.get_vpn(&key).is_some());
        }
        if !manager.selection_deferred(LABELED) {
            let key = labeled(ROUTER, n, 0, 0).nlri.key();
            full.recompute_labeled(
                key,
                ribs().flat_map(|rib| rib.iter_labeled_for_prefix(&key)),
            );
            let id = |r: &LabeledRibRoute| r.path_id;
            assert_eq!(
                full.get_labeled(&key).map(id),
                chosen.get_labeled(&key).map(id),
                "{context}"
            );
            same_best!(context, full.get_labeled(&key), chosen.get_labeled(&key));
            found[1] += usize::from(chosen.get_labeled(&key).is_some());
        }
        if !manager.selection_deferred(EVPN) {
            let key = imet(ROUTER, n, 0).key();
            full.recompute_evpn(key, ribs().filter_map(|rib| rib.get_evpn(&key)));
            same_best!(context, full.get_evpn(&key), chosen.get_evpn(&key));
            found[2] += usize::from(chosen.get_evpn(&key).is_some());
        }
        for (at, family) in [(3, RULES), (4, VPN_RULES)] {
            // RFC 9117 checks the global rules, so theirs is no plain scan.
            if manager.selection_deferred(family) || (at == 3 && validates) {
                continue;
            }
            let key = rule_key(n, at == 4);
            let single = key.route_key(0);
            full.recompute_flowspec(
                key.clone(),
                ribs().filter_map(|rib| rib.get_flowspec(&single)),
            );
            same_best!(context, full.get_flowspec(&key), chosen.get_flowspec(&key));
            found[at] += usize::from(chosen.get_flowspec(&key).is_some());
        }
    }
    found
}

fn history(seed: u64) -> [usize; 5] {
    let mut random = Random(0x9E37_79B9_7F4A_7C15 ^ (seed + 1).wrapping_mul(0xD1B5_4A32_D192_ED03));
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let validates = seed.is_multiple_of(2);
    if validates {
        manager = manager.with_flowspec_validation(65_000);
    }
    if seed.is_multiple_of(3) {
        // The first neighbor is waited for after a restart.
        manager = manager.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(address(0)).into(),
                families: FAMILIES.to_vec(),
            }],
        });
        for update in receive_only_waiter(peer_v4(address(0)), 0, &FAMILIES) {
            manager.handle_update(update);
        }
        assert!(manager.selection_deferred(VPN) && manager.selection_deferred(EVPN));
    }
    let mut sessions = vec![0u64; usize::try_from(PEERS).unwrap()];
    let mut found = [0; 5];
    for step in 0..120 {
        let from = random.below(PEERS);
        let peer = peer_v4(address(from));
        let session = &mut sessions[usize::try_from(from).unwrap()];
        let session_id = *session;
        let (afi, safi) = FAMILIES[usize::try_from(random.below(5)).unwrap()];
        let event = random.below(32);
        match event {
            0..=17 => {
                register_test_peer(&mut manager, peer, session_id);
                receive(&mut random, &mut manager, from, session_id);
            }
            18..=20 => local(&mut random, &mut manager),
            21 | 22 => manager.handle_update(RibUpdate::PeerDown { peer, session_id }),
            23 | 24 => {
                manager.handle_update(restart(&mut random, peer, session_id));
                *session += 1;
            }
            25 => manager.sweep_gr_stale(peer),
            26 => manager.sweep_llgr_stale(peer, &FAMILIES),
            27 => {
                // Another session replaces this one, whose end may follow.
                *session += 1;
                manager.handle_update(registering_peer_up(peer, *session));
                if random.below(2) == 0 {
                    manager.handle_update(RibUpdate::PeerDown { peer, session_id });
                }
            }
            28 => manager.handle_update(RibUpdate::BeginRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            }),
            29 => manager.handle_update(RibUpdate::EndRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            }),
            _ => manager.handle_update(RibUpdate::EndOfRib {
                peer,
                session_id,
                afi,
                safi,
            }),
        }
        drain_route_chunks(&mut manager);
        while manager.source_departure.is_some() {
            manager.advance_source_departure();
        }
        let context = format!("seed {seed}, step {step}, event {event}");
        for (all, now) in found.iter_mut().zip(compare(&manager, validates, &context)) {
            *all += now;
        }
    }
    found
}

#[test]
fn random_selection_matches_a_scan_of_every_neighbor() {
    let mut found = [0; 5];
    for seed in 0..60 {
        for (all, now) in found.iter_mut().zip(history(seed)) {
            *all += now;
        }
    }
    assert!(found.iter().all(|&count| count > 100), "{found:?}");
}
