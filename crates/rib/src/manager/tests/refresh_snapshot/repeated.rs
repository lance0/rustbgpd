//! A `BoRR` for a family whose window is open, and the `EoRR` that ends it.

use super::*;
use crate::{LabeledRibRoute, RtcRibRoute};

const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// An UPDATE of `family` that sends and withdraws the routes with these
/// numbers.
fn update(family: (Afi, Safi), sent: &[u32], gone: &[u32]) -> RibUpdate {
    let peer = peer_v4(ADDRESS);
    let [sent, gone] = [sent, gone].map(|numbers| {
        let mut rib = AdjRibIn::new(peer);
        for &n in numbers {
            insert_snapshot_routes(&mut rib, n, false, false);
        }
        rib
    });
    let session_id = 0;
    let is = |safi| family.1 == safi;
    match family.1 {
        Safi::BgpLs => RibUpdate::BgpLsRoutesReceived {
            peer,
            session_id,
            announced: sent.iter_bgpls().cloned().collect(),
            withdrawn: gone.iter_bgpls().map(BgpLsRibRoute::key).collect(),
        },
        Safi::MplsVpn => RibUpdate::VpnRoutesReceived {
            peer,
            session_id,
            announced: sent.iter_vpn().cloned().collect(),
            withdrawn: gone.iter_vpn().map(VpnRibRoute::key).collect(),
        },
        Safi::LabeledUnicast => RibUpdate::LabeledRoutesReceived {
            peer,
            session_id,
            announced: sent.iter_labeled().cloned().collect(),
            withdrawn: gone.iter_labeled().map(LabeledRibRoute::key).collect(),
        },
        Safi::RtConstrain => RibUpdate::RtcRoutesReceived {
            peer,
            session_id,
            announced: sent.iter_rtc().cloned().collect(),
            withdrawn: gone.iter_rtc().map(RtcRibRoute::key).collect(),
        },
        _ => RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced: (sent.iter().filter(|_| is(Safi::Unicast)).cloned()).collect(),
            withdrawn: (gone.iter().filter(|_| is(Safi::Unicast)))
                .map(|route| (route.prefix, route.path_id))
                .collect(),
            flowspec_announced: (sent.iter_flowspec().filter(|_| is(Safi::FlowSpec)))
                .cloned()
                .collect(),
            flowspec_withdrawn: (gone.iter_flowspec().filter(|_| is(Safi::FlowSpec)))
                .map(FlowSpecRoute::selection_key)
                .collect(),
            evpn_announced: (sent.iter_evpn().filter(|_| is(Safi::Evpn)))
                .cloned()
                .collect(),
            evpn_withdrawn: (gone.iter_evpn().filter(|_| is(Safi::Evpn)))
                .map(EvpnRibRoute::key)
                .collect(),
            validated_with: None,
        },
    }
}

fn marker(family: (Afi, Safi), begin: bool) -> RibUpdate {
    let (peer, session_id, (afi, safi)) = (peer_v4(ADDRESS), 0, family);
    if begin {
        RibUpdate::BeginRouteRefresh {
            peer,
            session_id,
            afi,
            safi,
        }
    } else {
        RibUpdate::EndRouteRefresh {
            peer,
            session_id,
            afi,
            safi,
        }
    }
}

/// A manager with a session that sent the routes `0..rows` of every family.
/// `stale` picks those kept from an earlier session.
fn manager(rows: u32, stale: impl Fn(u32) -> bool) -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(ADDRESS);
    manager.handle_update(registering_peer_up(peer, 0));
    let mut rib = AdjRibIn::new(peer);
    for n in 0..rows {
        insert_snapshot_routes(&mut rib, n, stale(n), false);
    }
    manager.ribs.insert(peer, rib);
    manager
}

fn deliver(manager: &mut RibManager, update: RibUpdate) {
    manager.handle_update(update);
    drain_route_chunks(manager);
}

fn work(manager: &mut RibManager, update: RibUpdate) -> usize {
    let before = crate::manager::slice_timing::checkpoint_count();
    deliver(manager, update);
    crate::manager::slice_timing::checkpoint_count() - before
}

/// A repeated `BoRR` puts back what was sent since the last one. The size of
/// the table does not matter.
#[test]
fn a_repeated_borr_costs_what_was_sent_again() {
    for family in FAMILIES {
        let work = [300, 3000].map(|rows| {
            let mut manager = manager(rows, |_| false);
            manager.handle_update(marker(family, true));
            deliver(&mut manager, update(family, &[1, 2, rows], &[3]));
            let count = |manager: &RibManager| {
                manager.refresh_stale_counts[&(peer_v4(ADDRESS), family.0, family.1)]
            };
            assert_eq!(count(&manager), rows as usize - 3, "{family:?}");
            let work = work(&mut manager, marker(family, true));
            assert_eq!(count(&manager), rows as usize, "{family:?}");
            work
        });
        assert_eq!(work[0], work[1], "{family:?}");
        assert!(work[1] < 20, "{family:?}: {work:?}");
    }
}

/// One announcement past the bound drops the resend list. A repeated
/// `BoRR` must then rebuild the stale set from the full table.
#[test]
fn a_repeated_borr_reads_the_table_after_the_resent_limit() {
    let family = FAMILIES[0];
    let limit = u32::try_from(crate::manager::route_refresh::RESENT_LIMIT).unwrap();
    let sent: Vec<u32> = (0..=limit).collect();
    let work = [limit + 100, limit + 1_100].map(|rows| {
        let mut manager = manager(rows, |_| false);
        manager.handle_update(marker(family, true));
        deliver(&mut manager, update(family, &sent, &[]));
        let count = |manager: &RibManager| {
            manager.refresh_stale_counts[&(peer_v4(ADDRESS), family.0, family.1)]
        };
        assert_eq!(count(&manager), rows as usize - sent.len(), "{family:?}");
        let work = work(&mut manager, marker(family, true));
        assert_eq!(count(&manager), rows as usize, "{family:?}");
        work
    });
    assert!(work[1] > work[0], "{family:?}: {work:?}");
}

/// The end of another family's window leaves alone what a window notes, even
/// if nothing is left to be replaced. An inventory goes with its last window.
#[test]
fn another_eorr_does_not_make_a_repeated_borr_read_the_table() {
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let flowspec = (Afi::Ipv4, Safi::FlowSpec);
    for family in FAMILIES {
        let sibling = match family {
            (Afi::Ipv4, safi) if safi != Safi::RtConstrain => (Afi::Ipv6, safi),
            (Afi::BgpLs, _) => (Afi::BgpLs, Safi::BgpLsVpn),
            _ => unicast,
        };
        for other in [unicast, flowspec, sibling] {
            if other == family {
                continue;
            }
            let work = [300, 3000].map(|rows| {
                let mut manager = manager(3, |_| false);
                deliver(&mut manager, marker(other, true));
                deliver(&mut manager, marker(family, true));
                let rib = manager.ribs.get_mut(&peer_v4(ADDRESS)).unwrap();
                (0..rows).for_each(|n| insert_snapshot_siblings(rib, n));
                deliver(&mut manager, update(family, &[0, 1, 2], &[]));
                deliver(&mut manager, marker(other, false));
                let work = work(&mut manager, marker(family, true));
                let count = manager.refresh_stale_counts[&(peer_v4(ADDRESS), family.0, family.1)];
                assert_eq!(count, 3, "{family:?} {other:?}");
                deliver(&mut manager, marker(family, false));
                let left = snapshot_inventory_shape(&manager, peer_v4(ADDRESS));
                assert_eq!(left, [(0, 0); 7], "{family:?} {other:?}");
                work
            });
            assert_eq!(work[0], work[1], "{family:?} {other:?}");
            assert!(work[1] < 20, "{family:?} {other:?}: {work:?}");
        }
    }
}

struct Rng(u64);

impl Rng {
    /// splitmix64.
    fn below(&mut self, bound: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        u32::try_from((z ^ (z >> 31)) % u64::from(bound)).unwrap()
    }
}

/// The keys still to be replaced and the keys in the table are the same.
fn assert_same(new: &RibManager, old: &RibManager, context: &str) {
    let peer = peer_v4(ADDRESS);
    assert_eq!(
        new.refresh_stale_counts, old.refresh_stale_counts,
        "{context}"
    );
    macro_rules! same {
        ($inventory:ident, $rows:ident, $key:expr) => {
            let [stale, held] = [new, old].map(|manager| {
                let stale = manager.$inventory.get(&peer).into_iter();
                let stale: HashSet<_> = stale.flat_map(|stale| stale.keys().cloned()).collect();
                let held: HashSet<_> = manager.ribs[&peer].$rows().map($key).collect();
                (stale, held)
            });
            assert!(stale == held, "{context}: {}", stringify!($inventory));
        };
    }
    same!(refresh_stale_routes, iter, |r| (r.prefix, r.path_id));
    same!(refresh_stale_flowspec, iter_flowspec, FlowSpecRoute::key);
    same!(refresh_stale_evpn, iter_evpn, EvpnRibRoute::key);
    same!(refresh_stale_bgpls, iter_bgpls, BgpLsRibRoute::key);
    same!(refresh_stale_vpn, iter_vpn, VpnRibRoute::key);
    same!(refresh_stale_labeled, iter_labeled, LabeledRibRoute::key);
    same!(refresh_stale_rtc, iter_rtc, RtcRibRoute::key);
}

/// Random UPDATEs and markers against a manager whose every `BoRR` reads the
/// table. After each message both have the same routes, and the same of them
/// are to be replaced.
#[test]
fn random_histories_sweep_what_a_full_snapshot_sweeps() {
    const MANY: u32 = 1300;
    assert!(MANY as usize > crate::manager::route_refresh::RESENT_LIMIT);
    let seeds = std::env::var("REFRESH_HISTORIES").map_or(6, |seeds| seeds.parse().unwrap());
    for family in FAMILIES {
        let sibling = match family {
            (Afi::Ipv4, Safi::RtConstrain) | (Afi::L2Vpn, _) => family,
            (Afi::Ipv4, safi) => (Afi::Ipv6, safi),
            _ => (Afi::BgpLs, Safi::BgpLsVpn),
        };
        let mut cheaper = 0;
        for seed in 0..seeds {
            let mut rng = Rng(seed);
            let few = 1 + rng.below(60);
            let mut managers = [(); 2].map(|()| {
                let mut manager = manager(few, |n| n % 7 == 0);
                let rib = manager.ribs.get_mut(&peer_v4(ADDRESS)).unwrap();
                (0..9).for_each(|n| insert_snapshot_siblings(rib, n));
                manager
            });
            for step in 0..60 {
                let mut some = |most| -> Vec<_> {
                    let count = rng.below(most);
                    (0..count).map(|_| rng.below(few + 5)).collect()
                };
                let (mut sent, gone) = (some(12), some(5));
                let choice = rng.below(16);
                if choice == 0 && rng.below(8) == 0 {
                    sent = (0..MANY).collect();
                }
                let message = || match choice {
                    0..=7 => update(family, &sent, &gone),
                    8 => marker(family, false),
                    9 => marker(sibling, false),
                    10 => marker(sibling, true),
                    _ => marker(family, true),
                };
                if choice >= 10 {
                    forget_resent(&mut managers[1], peer_v4(ADDRESS));
                }
                let [new, old] = managers.each_mut().map(|manager| work(manager, message()));
                cheaper += u32::from(new < old);
                let context = format!("{family:?} seed {seed} step {step}");
                assert_same(&managers[0], &managers[1], &context);
            }
        }
        assert!(cheaper > 20, "{family:?}: {cheaper}");
    }
}

/// An `EoRR` leaves the attribute sets of the routes that it removes to the
/// paged collection.
#[test]
fn an_eorr_does_not_read_every_attribute_set() {
    let work = [20_000, 60_000].map(|sets| {
        let mut manager = manager(8, |_| false);
        let family = FAMILIES[0];
        let held: Vec<_> = (0..sets)
            .map(|med| {
                let mut attributes = AttrSet::new(vec![PathAttribute::Med(med)]);
                manager.attr_intern.intern(&mut attributes);
                attributes
            })
            .collect();
        let mut sent = update(family, &[1], &[]);
        if let RibUpdate::RoutesReceived { announced, .. } = &mut sent {
            announced[0].attributes = AttrSet::new(vec![PathAttribute::Med(sets)]);
        }
        deliver(&mut manager, sent);
        manager.handle_update(marker(family, true));
        let work = work(&mut manager, marker(family, false));
        assert_eq!(manager.ribs[&peer_v4(ADDRESS)].len(), 0);
        while manager.attr_intern_gc_deadline.is_some() {
            super::attr_intern::collect_scheduled_attributes(&mut manager);
        }
        assert_eq!(manager.attr_intern.len(), held.len());
        work
    });
    assert_eq!(work[0], work[1]);
    assert!(work[1] < 200, "{work:?}");
}
