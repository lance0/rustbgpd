//! Both EVPN adjacency tables store the identity once, in the route body.
use hashbrown::hash_table::Entry;
use rustbgpd_wire::EvpnRouteKey;

use super::{ShardedMap, hash_of, rehash_entry};
use crate::route::EvpnRibRoute;
use crate::slab::RouteSlab;

/// Deliberately not `Eq`: the ordinary keyed map operations must not be
/// available. Two entries with the same fingerprint may name distinct routes.
#[derive(Debug, Clone, Copy, PartialEq, Hash)]
pub(crate) struct Fingerprint(u32);

pub(crate) type EvpnIndex = ShardedMap<Fingerprint, u32>;
type Bodies = RouteSlab<EvpnRibRoute>;
type Row = (Fingerprint, u32);

impl Fingerprint {
    pub(crate) fn of(key: &EvpnRouteKey) -> Self {
        let bytes = hash_of(key).to_ne_bytes();
        let (halves, _) = bytes.as_chunks::<4>();
        let word = u32::from_ne_bytes(halves[0]) ^ u32::from_ne_bytes(halves[1]);
        #[cfg(test)]
        let word = word & collisions::MASK.get();
        Self(word)
    }

    // As in rehash_entry, hash only the stored word. On 64-bit targets Fx
    // multiplies it by an odd 64-bit constant and rotates, spreading both
    // bucket and tag bits. shard_of mixes the digest again before slicing it.
    fn digest(self) -> u64 {
        hash_of(&self)
    }

    fn resolve<'a>(
        self,
        (stored, slot): Row,
        bodies: &'a Bodies,
        key: &EvpnRouteKey,
    ) -> Option<&'a EvpnRibRoute> {
        if stored.0 != self.0 {
            return None;
        }
        let route = bodies.get(slot).expect("EVPN index names a live slot");
        (route.key() == *key).then_some(route)
    }
}

impl EvpnIndex {
    pub(crate) const ENTRY_BYTES: usize = size_of::<Row>();

    /// Return the body we already read to check equality.
    pub(crate) fn lookup<'a>(
        &self,
        bodies: &'a Bodies,
        key: &EvpnRouteKey,
    ) -> Option<(u32, &'a EvpnRibRoute)> {
        let word = Fingerprint::of(key);
        let hash = word.digest();
        let mut found = None;
        let &(_, slot) = self.shard(hash).find(hash, |row| {
            found = word.resolve(*row, bodies, key);
            found.is_some()
        })?;
        Some((slot, found?))
    }

    /// One probe. On replacement, read any retention state from the matched
    /// body before overwriting it in place. Only a vacancy allocates a slot.
    pub(crate) fn insert_route<T>(
        &mut self,
        bodies: &mut Bodies,
        key: &EvpnRouteKey,
        route: EvpnRibRoute,
        previous: impl FnOnce(&EvpnRibRoute) -> T,
    ) -> Option<T> {
        self.split_if_full();
        let word = Fingerprint::of(key);
        let hash = word.digest();
        let mut found = None;
        let shared = &*bodies;
        let matches = |row: &Row| {
            found = word.resolve(*row, shared, key);
            found.is_some()
        };
        let table = self.shard_mut(hash);
        super::compact_if_tombstone_full(table);
        match table.entry(hash, matches, rehash_entry) {
            Entry::Occupied(entry) => {
                let old = previous(found.expect("occupied entry matched a live route"));
                bodies.set(entry.get().1, route);
                Some(old)
            }
            Entry::Vacant(entry) => {
                entry.insert((word, bodies.insert(route)));
                None
            }
        }
    }

    /// Unlink the handle before the caller frees the slot.
    pub(crate) fn remove_slot(&mut self, bodies: &Bodies, key: &EvpnRouteKey) -> Option<u32> {
        let word = Fingerprint::of(key);
        let hash = word.digest();
        let entry = self
            .shard_mut(hash)
            .find_entry(hash, |row| word.resolve(*row, bodies, key).is_some())
            .ok()?;
        Some(entry.remove().0.1)
    }
}

#[cfg(test)]
mod collisions;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fast_hash::{SHARDS, shard_index};
    use rustbgpd_wire::{EthernetTagId, MacAddress, RouteDistinguisher};
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn sequential_macs_spread_tags_and_starting_buckets_within_each_shard() {
        for with_ip in [false, true] {
            let mut tags = [[false; 128]; SHARDS];
            let mut starts: [HashSet<_>; SHARDS] = std::array::from_fn(|_| HashSet::new());
            for i in 0..65_536_u32 {
                let [_, _, a, b] = i.to_be_bytes();
                let word = Fingerprint::of(&EvpnRouteKey::MacIp {
                    rd: RouteDistinguisher([0; 8]),
                    ethernet_tag: EthernetTagId(0),
                    mac: MacAddress([2, 0, 0, 0, a, b]),
                    ip: with_ip.then(|| Ipv4Addr::from(i).into()),
                });
                let shard = shard_index(&word);
                let hash = word.digest();
                tags[shard][usize::try_from(hash >> (usize::BITS - 7)).unwrap()] = true;
                starts[shard].insert(hash & 4095);
            }
            for shard in 0..SHARDS {
                assert!(tags[shard].iter().filter(|&&used| used).count() >= 120);
                assert!(starts[shard].len() >= 2300);
            }
        }
    }

    #[test]
    fn evpn_index_steady_churn_keeps_shard_capacity() {
        use crate::route::EvpnRibRoute;
        use rustbgpd_wire::{EvpnMacIp, EvpnRoute, MplsLabel};
        use std::sync::Arc;

        const ROUTES: u32 = 37_250;
        const SHIFT: u32 = 3_750;
        const ROUNDS: u32 = 120;
        let attrs = Arc::new(crate::AttrSet::new(Vec::new()));
        let make = |i: u32| {
            let [_, a, b, c] = i.to_be_bytes();
            let key = EvpnRouteKey::MacIp {
                rd: RouteDistinguisher([0, 1, 240, 1, 0, 1, 0, 1]),
                ethernet_tag: EthernetTagId(0),
                mac: MacAddress([2, 0, 0, a, b, c]),
                ip: Some(Ipv4Addr::new(10, a, b, c).into()),
            };
            let route = EvpnRibRoute {
                route: EvpnRoute::MacIp(EvpnMacIp {
                    rd: RouteDistinguisher([0, 1, 240, 1, 0, 1, 0, 1]),
                    esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
                    ethernet_tag: EthernetTagId(0),
                    mac: MacAddress([2, 0, 0, a, b, c]),
                    ip: Some(Ipv4Addr::new(10, a, b, c).into()),
                    label1: MplsLabel::new(100),
                    label2: None,
                }),
                next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                link_local_next_hop: None,
                peer: crate::PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                attributes: Arc::clone(&attrs),
                received_at: std::time::Instant::now(),
                origin_type: crate::route::RouteOrigin::Ibgp,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                is_stale: false,
                is_llgr_stale: false,
            };
            (key, route)
        };

        let mut bodies = Bodies::default();
        let mut index = EvpnIndex::default();
        for i in 0..ROUTES {
            let (key, route) = make(i);
            assert!(
                index
                    .insert_route(&mut bodies, &key, route, |_| ())
                    .is_none()
            );
        }
        let initial_allocated = index.allocated_capacity();
        assert_eq!(index.shards().len(), SHARDS);
        assert_eq!(initial_allocated, SHARDS * 3_584);

        let mut head = 0_u32;
        let mut tail = ROUTES;
        for _ in 0..ROUNDS {
            for _ in 0..SHIFT {
                let (key, route) = make(tail);
                assert!(
                    index
                        .insert_route(&mut bodies, &key, route, |_| ())
                        .is_none()
                );
                tail += 1;
            }
            for _ in 0..SHIFT {
                let (key, _) = make(head);
                let slot = index.remove_slot(&bodies, &key).expect("present");
                bodies.remove(slot);
                head += 1;
            }
        }
        assert_eq!(index.len(), ROUTES as usize);
        assert_eq!(
            index.allocated_capacity(),
            initial_allocated,
            "steady EVPN index churn at constant size doubled one or more shards"
        );
    }
}
