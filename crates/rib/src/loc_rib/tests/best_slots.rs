//! Differential storage tests for the Loc-RIB VPN and EVPN best tables.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use rustbgpd_wire::{EvpnRouteKey, VpnPrefix, VpnRouteKey};

use super::super::LocRib;
use super::{make_vpn_route, vpn_nlri};
use crate::PeerId;
use crate::fast_hash::evpn::collisions::{MASK, route as evpn_route};
use crate::route::{EvpnRibRoute, VpnRibRoute};

fn draw(state: &mut u64, limit: u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    u32::try_from((*state >> 16) % u64::from(limit)).unwrap()
}
fn wrong_peer() -> PeerId {
    PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)))
}
fn vpn_row(index: u32, version: u32) -> VpnRibRoute {
    let mut nlri = vpn_nlri(
        (0x0a00_0000 + index).to_be_bytes(),
        32,
        100 + version % 1000,
    );
    if index % 2 == 1 {
        nlri.prefix = VpnPrefix::v6(Ipv6Addr::from(u128::from(index)), 128).unwrap();
    }
    let mut route = make_vpn_route(nlri, 1, 100 + version);
    route.path_id = version % 3;
    route.peer_router_id = Ipv4Addr::from(version);
    route
}
fn vpn_key(index: u32) -> VpnRouteKey {
    vpn_row(index, 0).nlri.key()
}
fn evpn_key(index: u32) -> EvpnRouteKey {
    evpn_route(index, 0).key()
}

#[test]
fn vpn_best_table_matches_keyed_map_across_churn() {
    let check = |loc: &LocRib, model: &BTreeMap<VpnRouteKey, (u32, bool)>, peak: usize| {
        assert_eq!(loc.vpn_len(), model.len());
        assert!(loc.vpn_bodies.slot_count() <= peak);
        let mut walked: Vec<_> = loc
            .iter_vpn()
            .map(|r| (r.nlri.key(), u32::from(r.peer_router_id), r.is_stale))
            .collect();
        walked.sort_unstable();
        let expected: Vec<_> = model.iter().map(|(&k, &(v, s))| (k, v, s)).collect();
        assert_eq!(walked, expected, "one visit per live row");
        let mut v6 = 0;
        for (&key, &(version, stale)) in model {
            let r = loc.get_vpn(&key).expect("modeled VPN key present");
            assert_eq!((u32::from(r.peer_router_id), r.is_stale), (version, stale));
            assert_eq!(r.path_id, version % 3);
            v6 += usize::from(matches!(key.prefix, VpnPrefix::V6 { .. }));
        }
        assert_eq!(loc.family_lens().vpn, [model.len() - v6, v6]);
        assert!(loc.get_vpn(&vpn_key(10_000)).is_none());
    };
    for mask in [u32::MAX, 7, 0] {
        MASK.set(mask);
        for seed in [1_u64, 0x9e37_79b9] {
            let keys: Vec<_> = (0..40_u32).map(vpn_key).collect();
            let mut loc = LocRib::new();
            let mut model = BTreeMap::new();
            let mut state = seed.wrapping_mul(0x9e37_79b9);
            let mut peak = 0;
            for step in 0..3_000_u32 {
                let index = draw(&mut state, 40);
                let key = keys[index as usize];
                match draw(&mut state, 100) {
                    0..=49 => {
                        loc.insert_vpn(vpn_row(index, step));
                        model.insert(key, (step, false));
                    }
                    50..=74 => assert_eq!(loc.remove_vpn(&key), model.remove(&key).is_some()),
                    75..=79 => {
                        let removed = model.remove(&key).is_some();
                        assert_eq!(loc.recompute_vpn(key, std::iter::empty()), removed);
                    }
                    _ => {
                        if let Some((version, stale)) = model.get(&key).copied() {
                            let mut probe = vpn_row(index, version);
                            let identity = (probe.peer, probe.path_id);
                            probe.is_stale = !stale;
                            if draw(&mut state, 3) == 0 {
                                probe.peer = wrong_peer();
                            }
                            if draw(&mut state, 3) == 0 {
                                probe.path_id += 1;
                            }
                            let before = loc.vpn_install_time(&key);
                            loc.copy_vpn_staleness(&probe);
                            assert_eq!(loc.vpn_install_time(&key), before);
                            if (probe.peer, probe.path_id) == identity {
                                model.insert(key, (version, probe.is_stale));
                            }
                        }
                    }
                }
                peak = peak.max(model.len());
                if step % 211 == 0 {
                    check(&loc, &model, peak);
                }
            }
            check(&loc, &model, peak);
        }
    }
    MASK.set(u32::MAX);
}
#[test]
fn best_walks_stay_in_memory_order_with_a_few_vacant_slots() {
    let backward = |rows: Vec<usize>| rows.windows(2).filter(|pair| pair[1] < pair[0]).count();
    let mut loc = LocRib::new();
    for index in 0..4000 {
        loc.insert_vpn(vpn_row(index, 0));
        let route = evpn_route(index, 0);
        assert!(loc.recompute_evpn(route.key(), std::iter::once(&route)));
    }
    assert!(loc.remove_vpn(&vpn_key(7)));
    assert!(loc.remove_evpn(&evpn_key(7)));
    let vpn: Vec<_> = loc
        .iter_vpn()
        .map(|r| std::ptr::from_ref(r).addr())
        .collect();
    let evpn: Vec<_> = loc
        .iter_evpn()
        .map(|r| std::ptr::from_ref(r).addr())
        .collect();
    assert_eq!((vpn.len(), backward(vpn)), (3999, 0));
    assert_eq!((evpn.len(), backward(evpn)), (3999, 0));
}

#[test]
fn vpn_install_time_keeps_noops_and_refreshes_replacements() {
    MASK.set(7);
    let mut loc = LocRib::new();
    let (key, v6_key) = (vpn_key(2), vpn_key(3));
    let r0 = vpn_row(2, 0);
    loc.insert_vpn(r0.clone());
    let sentinel = Instant::now()
        .checked_sub(std::time::Duration::from_secs(60))
        .expect("an instant before now");
    loc.vpn_routes
        .lookup_mut(&mut loc.vpn_bodies, &key)
        .unwrap()
        .1 = sentinel;
    assert!(!loc.recompute_vpn(key, std::iter::once(&r0)));
    assert_eq!(loc.vpn_install_time(&key), Some(sentinel));
    let r1 = vpn_row(2, 1);
    assert!(loc.recompute_vpn(key, std::iter::once(&r1)));
    assert_ne!(loc.vpn_install_time(&key), Some(sentinel));
    assert!(loc.remove_vpn(&key));
    assert!(loc.vpn_install_time(&key).is_none());
    assert_eq!(loc.vpn_bodies.slot_count(), 1);
    loc.insert_vpn(vpn_row(3, 0));
    assert_eq!(loc.vpn_bodies.slot_count(), 1, "withdrawal hole is reused");
    assert_eq!(
        loc.iter_vpn().map(|r| r.nlri.key()).collect::<Vec<_>>(),
        vec![v6_key]
    );
    assert_eq!(loc.family_lens().vpn, [0, 1]);
    MASK.set(u32::MAX);
}

#[test]
fn evpn_best_table_matches_keyed_map_across_churn() {
    let check = |loc: &LocRib, model: &BTreeMap<EvpnRouteKey, (u32, bool)>, peak: usize| {
        assert_eq!(loc.evpn_len(), model.len());
        assert!(loc.evpn_bodies.slot_count() <= peak);
        let mut walked: Vec<_> = loc
            .iter_evpn()
            .map(|r| (r.key(), u32::from(r.peer_router_id), r.is_stale))
            .collect();
        walked.sort_unstable();
        let expected: Vec<_> = model.iter().map(|(&k, &(v, s))| (k, v, s)).collect();
        assert_eq!(walked, expected, "one visit per live row");
        let es_expected: Vec<_> = expected
            .into_iter()
            .filter(|(key, _, _)| matches!(key, EvpnRouteKey::Es { .. }))
            .collect();
        assert_eq!(
            loc.iter_evpn_es()
                .map(|r| (r.key(), u32::from(r.peer_router_id), r.is_stale))
                .collect::<Vec<_>>(),
            es_expected
        );
        assert!(loc.get_evpn(&evpn_key(10_000)).is_none());
    };
    let peer = evpn_route(0, 0).peer;
    for mask in [u32::MAX, 7, 0] {
        MASK.set(mask);
        for seed in [1_u64, 0x9e37_79b9] {
            let keys: Vec<_> = (0..48_u32).map(evpn_key).collect();
            let mut loc = LocRib::new();
            let mut model = BTreeMap::new();
            let mut state = seed.wrapping_mul(0x9e37_79b9);
            let mut peak = 0;
            for step in 0..3_000_u32 {
                let index = draw(&mut state, 48);
                let key = keys[index as usize];
                match draw(&mut state, 100) {
                    0..=49 => {
                        let route = evpn_route(index, step);
                        assert!(loc.recompute_evpn(key, std::iter::once(&route)));
                        model.insert(key, (step, false));
                    }
                    50..=74 => assert_eq!(loc.remove_evpn(&key), model.remove(&key).is_some()),
                    75..=79 => {
                        let removed = model.remove(&key).is_some();
                        assert_eq!(loc.recompute_evpn(key, std::iter::empty()), removed);
                    }
                    _ => {
                        if let Some((version, stale)) = model.get(&key).copied() {
                            let probe_peer = if draw(&mut state, 4) == 0 {
                                wrong_peer()
                            } else {
                                peer
                            };
                            let probe_stale = if draw(&mut state, 4) == 0 {
                                stale
                            } else {
                                !stale
                            };
                            let changed = probe_peer == peer && probe_stale != stale;
                            let previous = loc.set_evpn_gr(&key, probe_peer, probe_stale);
                            assert_eq!(previous.is_some(), changed);
                            if changed {
                                let previous = previous.expect("changed");
                                assert_eq!(u32::from(previous.peer_router_id), version);
                                model.insert(key, (version, probe_stale));
                            }
                        } else {
                            assert!(loc.set_evpn_gr(&key, peer, true).is_none());
                        }
                    }
                }
                peak = peak.max(model.len());
                if step % 211 == 0 {
                    check(&loc, &model, peak);
                }
            }
            check(&loc, &model, peak);
        }
    }
    MASK.set(u32::MAX);
}

#[test]
fn type4_walk_keeps_key_order_and_gr_refuses_llgr() {
    MASK.set(0);
    let mut loc = LocRib::new();
    let mut es_keys = [4, 12, 20, 28, 36].map(evpn_key);
    es_keys.sort_unstable();
    for index in [36_u32, 28, 20, 12, 4] {
        let r = evpn_route(index, 0);
        assert!(loc.recompute_evpn(r.key(), std::iter::once(&r)));
    }
    let mut route = evpn_route(0, 3);
    let key = route.key();
    let peer = route.peer;
    assert!(loc.recompute_evpn(key, std::iter::once(&route)));
    route.is_llgr_stale = true;
    assert!(loc.recompute_evpn(key, std::iter::once(&route)));
    assert_eq!(
        loc.iter_evpn_es()
            .map(EvpnRibRoute::key)
            .collect::<Vec<_>>(),
        es_keys
    );
    assert!(
        loc.set_evpn_gr(&key, peer, true).is_none(),
        "llgr refuses GR"
    );
    MASK.set(u32::MAX);
}
