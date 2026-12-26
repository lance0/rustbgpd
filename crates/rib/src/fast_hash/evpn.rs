//! EVPN and VPN route indexes keep the exact key in the body.
use hashbrown::hash_table::Entry;
use rustbgpd_wire::EvpnRouteKey;

use super::{ShardedMap, hash_of, rehash_entry};
use crate::route::{EvpnRibRoute, VpnRibRoute, VpnRibRouteKey};
use crate::slab::RouteSlab;

/// Deliberately not `Eq`: the ordinary keyed map operations must not be
/// available. Two entries with the same fingerprint may name distinct routes.
#[derive(Debug, Clone, Copy, PartialEq, Hash)]
pub(crate) struct Fingerprint(u32);

pub(crate) type RouteIndex = ShardedMap<Fingerprint, u32>;
type Row = (Fingerprint, u32);

pub(crate) trait IndexedRoute {
    type Key: std::hash::Hash + Eq;
    fn index_key(&self) -> Self::Key;
}

impl IndexedRoute for EvpnRibRoute {
    type Key = EvpnRouteKey;
    fn index_key(&self) -> Self::Key {
        self.key()
    }
}

impl IndexedRoute for VpnRibRoute {
    type Key = VpnRibRouteKey;
    fn index_key(&self) -> Self::Key {
        self.key()
    }
}

// The selected VPN route carries its install time. Unlike an advertised
// path, its identity excludes the winning Add-Path ID.
impl IndexedRoute for (VpnRibRoute, std::time::SystemTime) {
    type Key = rustbgpd_wire::VpnRouteKey;
    fn index_key(&self) -> Self::Key {
        self.0.nlri.key()
    }
}

impl Fingerprint {
    pub(crate) fn of(key: &impl std::hash::Hash) -> Self {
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

    fn resolve<'a, R: IndexedRoute>(
        self,
        (stored, slot): Row,
        bodies: &'a RouteSlab<R>,
        key: &R::Key,
    ) -> Option<&'a R> {
        if stored.0 != self.0 {
            return None;
        }
        let route = bodies.get(slot).expect("index names a live slot");
        (route.index_key() == *key).then_some(route)
    }
}

impl RouteIndex {
    pub(crate) const ENTRY_BYTES: usize = size_of::<Row>();

    /// Return the body we already read to check equality.
    pub(crate) fn lookup<'a, R: IndexedRoute>(
        &self,
        bodies: &'a RouteSlab<R>,
        key: &R::Key,
    ) -> Option<(u32, &'a R)> {
        let word = Fingerprint::of(key);
        let hash = word.digest();
        let mut found = None;
        let &(_, slot) = self.shard(hash).find(hash, |row| {
            found = word.resolve(*row, bodies, key);
            found.is_some()
        })?;
        Some((slot, found?))
    }

    /// Only non-key fields (such as GR state) may change through this borrow.
    pub(crate) fn lookup_mut<'a, R: IndexedRoute>(
        &self,
        bodies: &'a mut RouteSlab<R>,
        key: &R::Key,
    ) -> Option<&'a mut R> {
        let (slot, _) = self.lookup(bodies, key)?;
        bodies.get_mut(slot)
    }

    /// Walk in slot order for locality while there is at most one hole per
    /// eight live rows. All the holes can fall between two row checkpoints.
    /// At ~1 ns per hole even that gap costs only ~0.11 ms per million slots.
    /// Sparser tables follow live handles. Neither order is stable across
    /// writes; cursors must use route keys.
    pub(crate) fn rows<'a, R: IndexedRoute>(
        &'a self,
        bodies: &'a RouteSlab<R>,
    ) -> impl Iterator<Item = &'a R> {
        let live = bodies.len();
        debug_assert_eq!(self.len(), live);
        let mut handles = (bodies.slot_count() - live > live / 8).then(|| self.values());
        let mut slots = bodies.iter();
        // Drive both walks by the live count so collectors can reserve once
        // even though the slab iterator filters out vacant slots.
        (0..live).map(move |_| {
            match &mut handles {
                Some(index) => index.next().and_then(|&slot| bodies.get(slot)),
                None => slots.next(),
            }
            .expect("index and slab cover the same live routes")
        })
    }

    /// Unlink before freeing the slot for reuse by another key.
    pub(crate) fn discard_route<R: IndexedRoute>(
        &mut self,
        bodies: &mut RouteSlab<R>,
        key: &R::Key,
    ) -> bool {
        self.remove_slot(bodies, key)
            .is_some_and(|slot| bodies.discard(slot))
    }

    /// One probe. On replacement, read any retention state from the matched
    /// body before overwriting it in place. Only a vacancy allocates a slot.
    pub(crate) fn insert_route<R: IndexedRoute, T>(
        &mut self,
        bodies: &mut RouteSlab<R>,
        key: &R::Key,
        route: R,
        previous: impl FnOnce(&R) -> T,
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
    pub(crate) fn remove_slot<R: IndexedRoute>(
        &mut self,
        bodies: &RouteSlab<R>,
        key: &R::Key,
    ) -> Option<u32> {
        let word = Fingerprint::of(key);
        let hash = word.digest();
        let entry = self
            .shard_mut(hash)
            .find_entry(hash, |row| word.resolve(*row, bodies, key).is_some())
            .ok()?;
        Some(entry.remove().0.1)
    }

    /// Terminal retirement already popped the row, so compare its unique
    /// slot rather than looking through the index into the shortened slab.
    pub(crate) fn unlink_popped(&mut self, key: &VpnRibRouteKey, slot: usize) {
        let hash = Fingerprint::of(key).digest();
        self.shard_mut(hash)
            .find_entry(hash, |row| row.1 as usize == slot)
            .expect("retired slot was indexed")
            .remove();
    }

    pub(crate) fn reserve_routes_with<R: IndexedRoute>(
        &mut self,
        bodies: &mut RouteSlab<R>,
        keys: impl IntoIterator<Item = R::Key>,
        checkpoint: &mut impl FnMut(),
    ) {
        let additional = self.reserve_missing_with(
            keys,
            |index, key| {
                let word = Fingerprint::of(&key);
                let hash = word.digest();
                index
                    .shard(hash)
                    .find(hash, |row| word.resolve(*row, bodies, &key).is_some())
                    .is_none()
                    .then_some(hash)
            },
            checkpoint,
        );
        bodies.reserve_with(additional, checkpoint);
    }
}

#[cfg(test)]
pub(crate) mod collisions;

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
        let attrs = crate::AttrSet::new(Vec::new());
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

        let mut bodies = RouteSlab::default();
        let mut index = RouteIndex::default();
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
