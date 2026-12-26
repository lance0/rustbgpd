//! Compare advertised VPN state with the two full-key maps it replaced.
use super::*;
use crate::fast_hash::evpn::Fingerprint;
use std::hash::BuildHasher;
use std::net::Ipv6Addr;

fn row(n: u32, path: u32, revision: u32) -> VpnRibRoute {
    let mut nlri = vpn_nlri((0x0a00_0000 + n).to_be_bytes(), 32, 100 + revision);
    if n % 2 == 1 {
        nlri.prefix = VpnPrefix::v6(Ipv6Addr::from(u128::from(n)), 128).unwrap();
    }
    nlri.route_distinguisher = RouteDistinguisher::new(u64::from(n % 3).to_be_bytes());
    let mut route = make_vpn_route(nlri, u8::try_from(revision % 200 + 1).unwrap());
    route.path_id = path;
    route
}

/// Steps of a walk that go to an earlier address.
fn backward_steps(rib: &AdjRibOut) -> usize {
    let rows: Vec<_> = rib
        .iter_vpn()
        .map(|row| std::ptr::from_ref(row).addr())
        .collect();
    rows.windows(2).filter(|pair| pair[1] < pair[0]).count()
}

#[test]
fn walk_stays_in_memory_order_with_a_few_vacant_slots() {
    const ROWS: u32 = 4000; // One slab segment.
    let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    (0..ROWS).for_each(|n| rib.insert_vpn(row(n, 0, 0)));
    assert_eq!(backward_steps(&rib), 0, "no vacant slot");
    assert!(rib.remove_vpn(&row(7, 0, 0).key()));
    assert_eq!(backward_steps(&rib), 0, "one vacant slot");
    assert_eq!(rib.iter_vpn().count(), 3999);
    // Mostly vacant: the walk returns the live rows alone, in any order.
    (8..ROWS - 3).for_each(|n| assert!(rib.remove_vpn(&row(n, 0, 0).key())));
    assert_eq!(rib.iter_vpn().count(), 10);
}

#[test]
fn walk_counts_live_rows_across_clustered_holes() {
    let mut rib = AdjRibOut::new(PeerId::LOCAL);
    for id in 0..27 {
        rib.insert_vpn(row(0, id, 0));
    }
    for id in 7..10 {
        assert!(rib.remove_vpn(&row(0, id, 0).key()));
    }
    let mut ids = rib.iter_vpn().map(|route| route.path_id);
    assert_eq!(ids.size_hint(), (24, Some(24)));
    assert!(ids.by_ref().take(7).eq(0..7));
    assert_eq!(ids.size_hint(), (17, Some(17)));
    assert_eq!(ids.next(), Some(10));
    assert_eq!(ids.size_hint(), (16, Some(16)));
    assert!(ids.eq(11..27));
}

#[test]
fn walk_switches_at_one_hole_per_eight_live_rows_and_back() {
    fn check(rib: &AdjRibOut, expected: std::ops::Range<u32>, slot_visits: usize) {
        use crate::test_support::VISITED_SLAB_SLOTS;

        let before = VISITED_SLAB_SLOTS.get();
        let mut rows = rib.iter_vpn();
        let mut ids = Vec::with_capacity(expected.len());
        for remaining in (1..=expected.len()).rev() {
            assert_eq!(rows.size_hint(), (remaining, Some(remaining)));
            ids.push(rows.next().unwrap().path_id);
        }
        assert_eq!(rows.size_hint(), (0, Some(0)));
        assert!(rows.next().is_none());
        assert_eq!(VISITED_SLAB_SLOTS.get() - before, slot_visits);
        ids.sort_unstable();
        assert!(ids.into_iter().eq(expected));
    }

    let mut rib = AdjRibOut::new(PeerId::LOCAL);
    for id in 0..9 {
        rib.insert_vpn(row(0, id, 0));
    }
    assert!(rib.remove_vpn(&row(0, 0, 0).key()));
    check(&rib, 1..9, 9);
    assert!(rib.remove_vpn(&row(0, 1, 0).key()));
    check(&rib, 2..9, 0);
    rib.insert_vpn(row(0, 1, 1));
    check(&rib, 1..9, 9);
}

#[derive(Default)]
struct OldTable {
    routes: ShardedMap<VpnRibRouteKey, VpnRibRoute>,
    paths: ShardedMap<rustbgpd_wire::VpnRouteKey, SmallVec<[u32; 1]>>,
}

impl OldTable {
    /// Apply the same export decision to both layouts, including no-op
    /// withdrawals and replacements that must not advance the key version.
    fn apply(
        &mut self,
        rib: &mut AdjRibOut,
        key: &VpnRibRouteKey,
        permitted: Option<&VpnRibRoute>,
    ) {
        let version = rib.vpn_key_version();
        let changed = if let Some(route) = permitted {
            rib.insert_vpn(route.clone());
            let new = self.routes.insert(key.clone(), route.clone()).is_none();
            if new {
                self.paths.get_or_default(key.nlri_key).push(key.path_id);
            }
            new
        } else {
            let had = self.routes.remove(key).is_some();
            assert_eq!(rib.remove_vpn(key), had);
            if let Some(ids) = self.paths.get_mut(&key.nlri_key) {
                ids.retain(|id| *id != key.path_id);
                if ids.is_empty() {
                    self.paths.remove(&key.nlri_key);
                }
            }
            had
        };
        assert_eq!(version != rib.vpn_key_version(), changed);
        let ids = self
            .paths
            .get(&key.nlri_key)
            .map_or(&[][..], SmallVec::as_slice);
        assert_eq!(rib.vpn_path_ids_for_key(&key.nlri_key), ids);
        assert_eq!(
            rib.get_vpn(key).map(|r| (&r.nlri, r.peer)),
            permitted.map(|r| (&r.nlri, r.peer))
        );
    }

    fn check(&self, rib: &AdjRibOut) {
        assert_eq!(rib.vpn_key_len(), self.paths.len());
        assert_eq!(rib.vpn_len(), self.routes.len());
        let actual: HashMap<_, _> = rib
            .iter_vpn()
            .map(|r| (r.key(), (&r.nlri, r.peer)))
            .collect();
        assert_eq!(actual.len(), self.routes.len());
        for (key, route) in self.routes.iter() {
            assert_eq!(actual.get(key), Some(&(&route.nlri, route.peer)));
        }
        let v6 = self
            .routes
            .values()
            .filter(|r| r.afi_safi().0 == Afi::Ipv6)
            .count();
        assert_eq!(rib.family_lens().vpn, [self.routes.len() - v6, v6]);
    }
}

#[test]
fn advertised_history_matches_full_keys_across_policy_changes_and_reconnects() {
    for mut seed in [8912_u64, 881, 1380, 1, 782, 643, 197, 11772] {
        let mut rib = AdjRibOut::new(PeerId::LOCAL).with_vpn_key_log();
        let mut old = OldTable::default();
        let mut input = BTreeMap::new();
        let mut deny = 0;
        for revision in 1..=4096 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let bits = u32::try_from(seed >> 32).unwrap();
            let n = bits % 59;
            let id = [0, 17, 23, u32::MAX][(bits as usize >> 8) % 4];
            let event = (bits >> 19) % 128;
            match event {
                0 => {
                    rib = AdjRibOut::new(PeerId::LOCAL).with_vpn_key_log();
                    old = OldTable::default();
                }
                1..=3 => deny = (deny + 1) % 5,
                4..=45 => {
                    input.remove(&(n, id));
                }
                _ => {
                    input.insert((n, id), row(n, id, revision));
                }
            }
            // On reconnect or a new policy, replay the entire input. A
            // withdrawal must still touch the key just removed from input.
            if event <= 3 {
                for (&(prefix, _), route) in &input {
                    old.apply(
                        &mut rib,
                        &route.key(),
                        (prefix % 5 != deny).then_some(route),
                    );
                }
            } else {
                let permitted = input.get(&(n, id)).filter(|_| n % 5 != deny);
                old.apply(&mut rib, &row(n, id, 0).key(), permitted);
            }
            if revision % 64 == 0 {
                old.check(&rib);
            }
        }
    }
}

#[test]
fn colliding_rows_survive_replacement_reuse_and_single_slot_departure_pages() {
    let mut seen = HashMap::default();
    let (a, b) = (0..500_000)
        .find_map(|n| {
            let word = Fingerprint::of(&row(n, 0, 0).key());
            seen.insert(FastState::default().hash_one(word), n)
                .map(|old| (old, n))
        })
        .expect("fixture includes a fingerprint collision");
    let mut rib = AdjRibOut::new(PeerId::LOCAL);
    let ka = row(a, 0, 0).key();
    let kb = row(b, 0, 0).key();
    assert_ne!(ka, kb);
    assert_eq!(Fingerprint::of(&ka), Fingerprint::of(&kb));
    rib.insert_vpn(row(a, 0, 1));
    assert!(!rib.remove_vpn(&kb));
    rib.insert_vpn(row(b, 0, 2));
    rib.insert_vpn(row(b, 0, 3));
    assert_eq!(rib.get_vpn(&kb).unwrap().nlri, row(b, 0, 3).nlri);
    assert!(rib.remove_vpn(&ka));
    assert!(rib.get_vpn(&ka).is_none());
    rib.insert_vpn(row(a, 0, 4));
    rib.insert_vpn(row(600_000, 0, 5));
    assert!(rib.remove_vpn(&row(600_000, 0, 0).key()));
    rib.reserve_vpn_count_with(3 * SEGMENT, 2, &mut || {});
    let mut remaining = vec![row(a, 0, 4), row(b, 0, 3)];
    let mut steps = 0;
    while !rib.group_vpn_retired() {
        let mut budget = 1;
        if let Some((key, peer)) = rib.retire_group_vpn_row(&mut budget) {
            let i = remaining
                .iter()
                .position(|r| (r.nlri.key(), r.peer) == (key, peer))
                .unwrap();
            remaining.remove(i);
            assert_eq!(rib.vpn_path_ids_for_key(&key), [0_u32; 0]);
        }
        assert_eq!(budget, 0);
        steps += 1;
        assert_eq!(rib.vpn_len(), remaining.len());
        for r in &remaining {
            assert_eq!(rib.get_vpn(&r.key()).unwrap().nlri, r.nlri);
        }
    }
    assert_eq!(steps, 6, "three spare segments, one hole and two live rows");
    assert!(remaining.is_empty());
}

#[test]
fn growth_stops_moving_bodies_after_one_segment_and_churn_reuses_slots() {
    use crate::test_support::{GROWING_SLAB_SLOTS, VISITED_SLAB_SLOTS};
    for paths in [1, 2] {
        for n in [8192, 32_768] {
            let route = |i| row(i / paths, i % paths, 1);
            let mut rib = AdjRibOut::new(PeerId::LOCAL);
            for i in 0..u32::try_from(SEGMENT).unwrap() {
                rib.insert_vpn(route(i));
            }
            GROWING_SLAB_SLOTS.set(0);
            VISITED_SLAB_SLOTS.set(0);
            for i in u32::try_from(SEGMENT).unwrap()..n {
                rib.insert_vpn(route(i));
            }
            for i in 0..8192 {
                let r = route(i);
                assert!(rib.remove_vpn(&r.key()));
                rib.insert_vpn(r);
            }
            assert_eq!(rib.vpn_bodies.slot_count(), n as usize);
            for i in 1..n {
                assert!(rib.remove_vpn(&route(i).key()));
            }
            assert_eq!(rib.iter_vpn().next().unwrap().key(), route(0).key());
            assert_eq!(GROWING_SLAB_SLOTS.get(), 0);
            assert_eq!(VISITED_SLAB_SLOTS.get(), 0);
        }
    }
}
