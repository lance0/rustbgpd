//! Compare both adjacency tables with full-key maps under forced collisions.
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustbgpd_wire::evpn::{
    EthernetSegmentIdentifier, EthernetTagId, EvpnEadPerEs, EvpnEadPerEvi, EvpnEs, EvpnImet,
    EvpnIpPrefixRoute, EvpnIpPrefixValue, EvpnMacIp, EvpnRoute, EvpnSmet, MacAddress, MplsLabel,
};
use rustbgpd_wire::{
    Afi, COMMUNITY_NO_LLGR, EvpnRouteKey, Ipv4Prefix, Ipv6Prefix, Origin, PathAttribute,
    RouteDistinguisher, Safi,
};

use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::{AdjRibOut, RetiringAdjRibOut};
use crate::attr_intern::AttrInternTable;
use crate::route::{EvpnRibRoute, RouteOrigin};
use crate::{AttrSet, PeerId};

thread_local! {
    // Only change this while the test thread owns no live index.
    pub(crate) static MASK: Cell<u32> = const { Cell::new(u32::MAX) };
}

const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);

fn peer() -> PeerId {
    PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn esi(index: u32) -> EthernetSegmentIdentifier {
    let bytes = index.to_be_bytes();
    EthernetSegmentIdentifier::new([0, 1, 2, 3, 4, 5, bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Replacements change non-key fields. The router ID records the last write.
pub(crate) fn route(index: u32, version: u32) -> EvpnRibRoute {
    let (kind, number) = (index % 8, index / 8);
    let rd = RouteDistinguisher([0, 1, 10, 0, 0, 1, 0, u8::try_from(number % 3).unwrap()]);
    let ethernet_tag = EthernetTagId(number / 3);
    let v4 = Ipv4Addr::from(0x0a00_0000 + number);
    let v6 = Ipv6Addr::from((0x2001_0db8_u128 << 96) + u128::from(number));
    let label = MplsLabel::new(version % 1000);
    let even = number.is_multiple_of(2);
    let route = match kind {
        0 => EvpnRoute::EadPerEs(EvpnEadPerEs {
            rd,
            esi: esi(number),
            ethernet_tag: EthernetTagId::MAX_ET,
            label,
        }),
        1 => EvpnRoute::EadPerEvi(EvpnEadPerEvi {
            rd,
            esi: esi(number),
            ethernet_tag,
            label,
        }),
        2 | 7 => EvpnRoute::MacIp(EvpnMacIp {
            rd,
            esi: esi(version),
            ethernet_tag,
            mac: MacAddress([2, 0, 0, 0, 0, 1]),
            ip: (kind == 7).then_some(if even { v4.into() } else { v6.into() }),
            label1: label,
            label2: version.is_multiple_of(2).then_some(label),
        }),
        3 => EvpnRoute::Imet(EvpnImet {
            rd,
            ethernet_tag,
            originator_ip: v6.into(),
        }),
        4 => EvpnRoute::Es(EvpnEs {
            rd,
            esi: esi(number),
            originator_ip: v4.into(),
        }),
        5 => EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi: esi(version),
            ethernet_tag,
            prefix: if even {
                EvpnIpPrefixValue::V4(Ipv4Prefix::new(v4, 32))
            } else {
                EvpnIpPrefixValue::V6(Ipv6Prefix::new(v6, 128))
            },
            gateway: if even {
                Ipv4Addr::from(version).into()
            } else {
                Ipv6Addr::from(u128::from(version)).into()
            },
            label,
        }),
        _ => EvpnRoute::Smet(EvpnSmet {
            rd,
            ethernet_tag,
            source_ip: None,
            group_ip: Some(v4.into()),
            originator_ip: v6.into(),
            flags: u8::try_from(version % 4).unwrap(),
        }),
    };
    let mut attrs = vec![PathAttribute::Origin(Origin::Igp)];
    if version.is_multiple_of(5) {
        attrs.push(PathAttribute::Communities(vec![COMMUNITY_NO_LLGR]));
    }
    EvpnRibRoute {
        route,
        next_hop: peer().addr(),
        link_local_next_hop: None,
        peer: peer(),
        attributes: AttrSet::new(attrs),
        received_at: std::time::Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: Ipv4Addr::from(version),
        is_stale: false,
        is_llgr_stale: false,
    }
}

fn version(row: &EvpnRibRoute) -> u32 {
    u32::from(row.peer_router_id)
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, limit: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        u32::try_from((self.0 >> 16) % u64::from(limit)).unwrap()
    }
}

fn check_out(rib: &AdjRibOut, model: &BTreeMap<EvpnRouteKey, u32>) {
    assert_eq!(rib.evpn_len(), model.len());
    let walked: BTreeMap<_, _> = rib.iter_evpn().map(|r| (r.key(), version(r))).collect();
    assert_eq!(&walked, model);
    assert_eq!(rib.iter_evpn().count(), model.len());
}

fn run_out(mask: u32, seed: u64, count: u32, operations: u32, reserve: u32) {
    MASK.set(mask);
    let keys: Vec<_> = (0..count).map(|i| route(i, 0).key()).collect();
    let mut rib = AdjRibOut::new(peer());
    let mut model = BTreeMap::new();
    let mut rng = Rng(seed);
    for step in 0..operations {
        let index = rng.below(count);
        let key = keys[index as usize];
        match rng.below(1000) {
            0 if rng.below(3) == 0 => {
                match rng.below(4) {
                    0 => rib.clear(),
                    1 => rib.retire_with(&mut || {}),
                    2 => rib.release_evpn_with(&mut || {}),
                    _ => {
                        let mut old = RetiringAdjRibOut::new(std::mem::replace(
                            &mut rib,
                            AdjRibOut::new(peer()),
                        ));
                        let mut pages = 0;
                        loop {
                            let mut budget = 1 + rng.below(300) as usize;
                            if old.retire_page(&mut budget, &mut || {}) {
                                break;
                            }
                            pages += 1;
                            assert!(pages < 1_000_000, "retirement stalled");
                        }
                        assert_eq!(old.remaining_rows(), 0);
                    }
                }
                model.clear();
                check_out(&rib, &model);
            }
            1..=3 => rib.reserve_evpn_with(rng.below(reserve) as usize, &mut || {}),
            0 | 4..=699 => {
                rib.insert_evpn(route(index, step));
                model.insert(key, step);
            }
            _ => assert_eq!(rib.remove_evpn(&key), model.remove(&key).is_some()),
        }
        let got = rib.get_evpn(&key).map(|r| (r.key(), version(r)));
        assert_eq!(got, model.get(&key).map(|&v| (key, v)));
        let other = &keys[rng.below(count) as usize];
        assert_eq!(rib.get_evpn(other).map(version), model.get(other).copied());
        if step.is_multiple_of(operations / 20) {
            check_out(&rib, &model);
        }
    }
    check_out(&rib, &model);
}

#[test]
fn out_small() {
    for seed in 1..=6 {
        run_out(7, seed * 0x9e37_79b9, 60, 20_000, 200);
        run_out(7, seed * 0x9e37_79b9, 900, 20_000, 3000);
        run_out(7, seed * 0x9e37_79b9, 900, 6000, 40_000);
        run_out(1, seed, 40, 5000, 50);
    }
    MASK.set(u32::MAX);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Fresh,
    Gr,
    Llgr,
}

type Rows = BTreeMap<EvpnRouteKey, (u32, State)>;

fn check_in(rib: &AdjRibIn, model: &Rows) {
    assert_eq!(rib.evpn_len(), model.len());
    let walked: Rows = rib
        .iter_evpn()
        .map(|row| {
            let state = match (row.is_stale, row.is_llgr_stale) {
                (false, false) => State::Fresh,
                (true, false) => State::Gr,
                (false, true) => State::Llgr,
                (true, true) => panic!("both retention flags set"),
            };
            (row.key(), (version(row), state))
        })
        .collect();
    assert_eq!(&walked, model);
    for (llgr, state) in [(false, State::Gr), (true, State::Llgr)] {
        let count = model.values().filter(|(_, s)| *s == state).count();
        assert_eq!(rib.retained_family_len(EVPN, llgr), count);
    }
}

fn run_in(seed: u64, count: u32, sweep_interval: u32) {
    let keys: Vec<_> = (0..count).map(|i| route(i, 0).key()).collect();
    let mut rib = AdjRibIn::new(peer());
    let mut intern = AttrInternTable::new();
    let mut model = Rows::new();
    let mut rng = Rng(seed);
    for step in 0..20_000 {
        let index = rng.below(count);
        let key = keys[index as usize];
        if rng.below(sweep_interval) == 0 {
            let affected = |state| {
                model
                    .iter()
                    .filter_map(|(&k, &(_, s))| (s == state).then_some(k))
                    .collect::<BTreeSet<_>>()
            };
            let set = |keys: Vec<EvpnRouteKey>| keys.into_iter().collect::<BTreeSet<_>>();
            match rng.below(6) {
                0 => {
                    assert_eq!(set(rib.mark_stale_evpn(EVPN)), affected(State::Gr));
                    model.retain(|_, (_, s)| *s != State::Gr);
                    for (_, state) in model.values_mut() {
                        if *state == State::Fresh {
                            *state = State::Gr;
                        }
                    }
                }
                1 => {
                    assert_eq!(set(rib.sweep_stale_evpn()), affected(State::Gr));
                    model.retain(|_, (_, s)| *s != State::Gr);
                }
                2 => {
                    let changed = rib.promote_to_llgr_stale_evpn(EVPN, &mut intern);
                    assert_eq!(set(changed), affected(State::Gr));
                    // Every fifth version carries NO_LLGR.
                    model.retain(|_, (v, s)| *s != State::Gr || !v.is_multiple_of(5));
                    for (_, state) in model.values_mut() {
                        if *state == State::Gr {
                            *state = State::Llgr;
                        }
                    }
                }
                3 => {
                    assert_eq!(set(rib.sweep_llgr_stale_evpn()), affected(State::Llgr));
                    model.retain(|_, (_, s)| *s != State::Llgr);
                }
                4 => {
                    rib.clear_stale_evpn(EVPN);
                    for (_, state) in model.values_mut() {
                        *state = State::Fresh;
                    }
                }
                _ if rng.below(4) == 0 => {
                    rib.clear();
                    model.clear();
                }
                _ => {}
            }
            check_in(&rib, &model);
        } else if rng.below(10) < 7 {
            let replaced = model.insert(key, (step, State::Fresh)).is_some();
            assert_eq!(rib.insert_evpn(route(index, step)), replaced);
        } else {
            assert_eq!(rib.withdraw_evpn(&key), model.remove(&key).is_some());
        }
        let got = rib.get_evpn(&key).map(|r| (r.key(), version(r)));
        assert_eq!(got, model.get(&key).map(|&(v, _)| (key, v)));
    }
    check_in(&rib, &model);
    rib.retire_with(&mut || {});
}

#[test]
fn in_small() {
    MASK.set(7);
    for seed in 1..=6 {
        run_in(seed * 0x9e37_79b9, 60, 40);
        run_in(seed * 0x9e37_79b9, 900, 200);
    }
    MASK.set(u32::MAX);
}
