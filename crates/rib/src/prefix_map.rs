//! Family-split prefix map.
//!
//! `prefix_trie::PrefixMap` is single-family, while the RIB keys its maps by the
//! mixed-family [`rustbgpd_wire::Prefix`] enum. This wraps one IPv4 and one IPv6 trie behind the
//! `HashMap<Prefix, V>` subset the RIB's prefix indexes actually use
//! (`entry_or_default` / `get` / `get_mut` / `remove` / `clear`).
//!
//! Motivation (2026-06-02 whole-daemon dhat profile): the live-at-peak heap is
//! ~76% RIB map/index `hashbrown` bucket arrays. A trie stores prefixes in a
//! bit-tree rather than an over-allocated bucket array, which is more compact for
//! large prefix sets. Backs `AdjRibIn::prefix_index` and
//! `AdjRibOut::prefix_path_ids`; the Loc-RIB best-path map deliberately stays on
//! `HashMap` because the trie regressed its lookup-hot recompute (see
//! `docs/benchmarks.md`).

use crate::adj_rib_out::{RetirementCheckpoint, RetirementProgress};

use ipnet::{Ipv4Net, Ipv6Net};
use prefix_trie::PrefixMap;
use rustbgpd_wire::{Afi, Ipv4Prefix, Ipv6Prefix, Prefix};

#[cfg(test)]
thread_local! {
    /// Entries the ordered walks have read on this thread.
    pub(crate) static WALKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A `Prefix`-keyed map backed by per-family prefix tries.
#[derive(Debug, Clone)]
pub(crate) struct FamilyPrefixMap<V> {
    v4: PrefixMap<Ipv4Net, V>,
    v6: PrefixMap<Ipv6Net, V>,
}

impl<V> Default for FamilyPrefixMap<V> {
    fn default() -> Self {
        Self {
            v4: PrefixMap::new(),
            v6: PrefixMap::new(),
        }
    }
}

// rustbgpd's `Prefix` is canonical by construction: `Ipv4Prefix::new` /
// `Ipv6Prefix::new` clamp the length and zero host bits. The fields are public,
// so this debug-asserts that callers preserved the constructor invariant, then
// canonicalizes defensively before building the trie key. `Ipv?Net::new` only
// validates the length; it preserves host bits rather than rejecting them.
fn v4_net(p: Ipv4Prefix) -> Ipv4Net {
    let canonical = Ipv4Prefix::new(p.addr, p.len);
    debug_assert_eq!(p, canonical, "non-canonical IPv4 prefix reached RIB map");
    if let Ok(net) = Ipv4Net::new(canonical.addr, canonical.len) {
        net
    } else {
        debug_assert!(false, "Ipv4Prefix::new must clamp IPv4 prefix length");
        Ipv4Net::new_assert(canonical.addr, canonical.len.min(32))
    }
}
fn v6_net(p: Ipv6Prefix) -> Ipv6Net {
    let canonical = Ipv6Prefix::new(p.addr, p.len);
    debug_assert_eq!(p, canonical, "non-canonical IPv6 prefix reached RIB map");
    if let Ok(net) = Ipv6Net::new(canonical.addr, canonical.len) {
        net
    } else {
        debug_assert!(false, "Ipv6Prefix::new must clamp IPv6 prefix length");
        Ipv6Net::new_assert(canonical.addr, canonical.len.min(128))
    }
}

impl<V> FamilyPrefixMap<V> {
    #[cfg(feature = "bench-internals")]
    pub(crate) fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn mem_size(&self) -> usize {
        self.v4.mem_size() + self.v6.mem_size()
    }

    /// Number of stored prefixes in one address family. Zero for an AFI this
    /// map never keys.
    pub(crate) fn family_len(&self, afi: Afi) -> usize {
        match afi {
            Afi::Ipv4 => self.v4.len(),
            Afi::Ipv6 => self.v6.len(),
            _ => 0,
        }
    }

    pub(crate) fn get(&self, prefix: &Prefix) -> Option<&V> {
        match prefix {
            Prefix::V4(p) => self.v4.get(&v4_net(*p)),
            Prefix::V6(p) => self.v6.get(&v6_net(*p)),
        }
    }

    pub(crate) fn get_mut(&mut self, prefix: &Prefix) -> Option<&mut V> {
        match prefix {
            Prefix::V4(p) => self.v4.get_mut(&v4_net(*p)),
            Prefix::V6(p) => self.v6.get_mut(&v6_net(*p)),
        }
    }

    pub(crate) fn remove(&mut self, prefix: &Prefix) -> Option<V> {
        match prefix {
            Prefix::V4(p) => self.v4.remove(&v4_net(*p)),
            Prefix::V6(p) => self.v6.remove(&v6_net(*p)),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.v4.clear();
        self.v6.clear();
    }

    /// Remove prefixes one at a time so the trie prunes each retired branch.
    /// Collect a small stack batch first to amortize iterator startup, without
    /// leaving a whole table's structural cleanup to its final destructor.
    pub(crate) fn retire_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        self.retire_values_with(checkpoint, |value, _| drop(value));
    }

    /// [`Self::retire_with`], handing each removed value to `retire`.
    fn retire_values_with<C: RetirementCheckpoint>(
        &mut self,
        checkpoint: &mut C,
        mut retire: impl FnMut(V, &mut C),
    ) {
        while self.retire_prefix_batch(usize::MAX, checkpoint, &mut retire) != 0 {}
    }

    /// Remove at most the caller's remaining prefix entries, pruning each branch.
    pub(crate) fn retire_page(
        &mut self,
        budget: &mut usize,
        checkpoint: &mut impl RetirementCheckpoint,
    ) -> bool {
        while *budget > 0 {
            let removed =
                self.retire_prefix_batch(*budget, checkpoint, &mut |value, _| drop(value));
            if removed == 0 {
                return true;
            }
            *budget -= removed;
        }
        self.v4.is_empty() && self.v6.is_empty()
    }

    fn retire_prefix_batch<C: RetirementCheckpoint>(
        &mut self,
        limit: usize,
        checkpoint: &mut C,
        retire: &mut impl FnMut(V, &mut C),
    ) -> usize {
        let mut prefixes = [None; 32];
        let mut count = 0;
        for (slot, (prefix, _)) in prefixes.iter_mut().take(limit).zip(self.iter_from(None)) {
            *slot = Some(prefix);
            count += 1;
            checkpoint.checkpoint(RetirementProgress::Progress);
        }
        for prefix in prefixes.into_iter().flatten() {
            checkpoint.checkpoint(RetirementProgress::Progress);
            let retired = self.remove(&prefix);
            debug_assert!(retired.is_some(), "iterated prefix must still be present");
            if let Some(value) = retired {
                retire(value, checkpoint);
            }
            checkpoint.checkpoint(RetirementProgress::Progress);
        }
        count
    }

    /// Retire every prefix, then release the empty trie roots.
    pub(crate) fn release_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        self.release_values_with(checkpoint, |value, _| drop(value));
    }

    /// [`Self::release_with`], handing each removed value to `retire`.
    pub(crate) fn release_values_with<C: RetirementCheckpoint>(
        &mut self,
        checkpoint: &mut C,
        retire: impl FnMut(V, &mut C),
    ) {
        self.retire_values_with(checkpoint, retire);

        let v4 = std::mem::replace(&mut self.v4, PrefixMap::new());
        checkpoint.checkpoint(RetirementProgress::Boundary);
        drop(v4);
        checkpoint.checkpoint(RetirementProgress::Boundary);

        let v6 = std::mem::replace(&mut self.v6, PrefixMap::new());
        checkpoint.checkpoint(RetirementProgress::Boundary);
        drop(v6);
        checkpoint.checkpoint(RetirementProgress::Boundary);
    }

    /// Iterate from `prefix` (inclusive) in [`Prefix`]'s derived order.
    ///
    /// Inclusive prefix traversal is intentional: a route-page cursor also
    /// contains source peer and path ID, so callers must still inspect the
    /// cursor prefix for identities ordered after those secondary fields.
    pub(crate) fn iter_from(&self, prefix: Option<Prefix>) -> impl Iterator<Item = (Prefix, &V)> {
        self.seek(prefix, true)
    }

    fn seek(&self, prefix: Option<Prefix>, inclusive: bool) -> impl Iterator<Item = (Prefix, &V)> {
        let v4 = match prefix {
            None => self.v4.iter(),
            Some(Prefix::V4(prefix)) => self.v4.iter_from(&v4_net(prefix), inclusive),
            Some(Prefix::V6(_)) => self.v4.iter_from(
                &Ipv4Net::new_assert(std::net::Ipv4Addr::BROADCAST, 32),
                false,
            ),
        };
        let v6 = match prefix {
            None | Some(Prefix::V4(_)) => self.v6.iter(),
            Some(Prefix::V6(prefix)) => self.v6.iter_from(&v6_net(prefix), inclusive),
        };
        v4.map(|(prefix, value)| {
            (
                Prefix::V4(Ipv4Prefix::new(prefix.addr(), prefix.prefix_len())),
                value,
            )
        })
        .chain(v6.map(|(prefix, value)| {
            (
                Prefix::V6(Ipv6Prefix::new(prefix.addr(), prefix.prefix_len())),
                value,
            )
        }))
        .inspect(|_| {
            #[cfg(test)]
            WALKED.set(WALKED.get() + 1);
        })
    }

    /// Iterate strictly after `prefix` in [`Prefix`]'s derived order.
    ///
    /// Dataplane continuation cursors identify a complete prefix rather than
    /// a route identity, so unlike [`Self::iter_from`] they must never revisit
    /// the cursor prefix.
    pub(crate) fn iter_after(&self, prefix: Option<Prefix>) -> impl Iterator<Item = (Prefix, &V)> {
        self.seek(prefix, false)
    }
}

impl<V> FamilyPrefixMap<V> {
    /// Values of every stored prefix that covers `prefix`, including
    /// `prefix` itself, shortest first. Walks only the trie path to `prefix`.
    pub(crate) fn cover(&self, prefix: &Prefix) -> impl Iterator<Item = &V> {
        let (v4, v6) = match prefix {
            Prefix::V4(p) => (Some(self.v4.cover_values(&v4_net(*p))), None),
            Prefix::V6(p) => (None, Some(self.v6.cover_values(&v6_net(*p)))),
        };
        v4.into_iter().flatten().chain(v6.into_iter().flatten())
    }

    /// Iterate `covering` and every stored more-specific prefix contained
    /// within it (network containment), with their values. The other address
    /// family contributes nothing.
    pub(crate) fn children(&self, covering: &Prefix) -> impl Iterator<Item = (Prefix, &V)> {
        let (v4, v6) = match covering {
            Prefix::V4(p) => (Some(self.v4.children(&v4_net(*p))), None),
            Prefix::V6(p) => (None, Some(self.v6.children(&v6_net(*p)))),
        };
        v4.into_iter()
            .flatten()
            .map(|(prefix, value)| {
                (
                    Prefix::V4(Ipv4Prefix::new(prefix.addr(), prefix.prefix_len())),
                    value,
                )
            })
            .chain(v6.into_iter().flatten().map(|(prefix, value)| {
                (
                    Prefix::V6(Ipv6Prefix::new(prefix.addr(), prefix.prefix_len())),
                    value,
                )
            }))
    }
}

impl<V: Default> FamilyPrefixMap<V> {
    /// Return a mutable reference to the value for `prefix`, inserting `V::default()`
    /// if absent — mirrors `HashMap::entry(_).or_default()`.
    pub(crate) fn entry_or_default(&mut self, prefix: Prefix) -> &mut V {
        match prefix {
            Prefix::V4(p) => self.v4.entry(v4_net(p)).or_default(),
            Prefix::V6(p) => self.v6.entry(v6_net(p)).or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_continuation_matches_prefix_derived_order() {
        let mut map = FamilyPrefixMap::<()>::default();
        let prefixes = [
            Prefix::V6(Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 48)),
            Prefix::V4(Ipv4Prefix::new("10.2.0.0".parse().unwrap(), 16)),
            Prefix::V4(Ipv4Prefix::new("10.0.0.0".parse().unwrap(), 8)),
            Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
            Prefix::V4(Ipv4Prefix::new("10.1.0.0".parse().unwrap(), 16)),
            Prefix::V4(Ipv4Prefix::new("10.0.0.0".parse().unwrap(), 16)),
        ];
        for prefix in prefixes {
            map.entry_or_default(prefix);
        }

        let mut expected = prefixes.to_vec();
        expected.sort_unstable();
        let all: Vec<_> = map.iter_from(None).map(|(prefix, ())| prefix).collect();
        assert_eq!(all, expected);

        for cursor in [
            Prefix::V4(Ipv4Prefix::new("10.0.0.0".parse().unwrap(), 16)),
            Prefix::V4(Ipv4Prefix::new("10.1.128.0".parse().unwrap(), 17)),
            Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
        ] {
            let actual: Vec<_> = map
                .iter_from(Some(cursor))
                .map(|(prefix, ())| prefix)
                .collect();
            let authoritative: Vec<_> = expected
                .iter()
                .copied()
                .filter(|prefix| *prefix >= cursor)
                .collect();
            assert_eq!(actual, authoritative, "cursor {cursor}");
        }
    }

    #[test]
    fn exclusive_continuation_never_revisits_cursor_prefix() {
        let mut map = FamilyPrefixMap::<()>::default();
        let prefixes = [
            Prefix::V4(Ipv4Prefix::new("10.0.0.0".parse().unwrap(), 8)),
            Prefix::V4(Ipv4Prefix::new("10.0.0.0".parse().unwrap(), 16)),
            Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
        ];
        for prefix in prefixes {
            map.entry_or_default(prefix);
        }

        assert_eq!(
            map.iter_after(Some(prefixes[0]))
                .map(|(prefix, ())| prefix)
                .collect::<Vec<_>>(),
            prefixes[1..]
        );
        assert!(
            map.iter_after(Some(prefixes[2])).next().is_none(),
            "the last prefix has no continuation"
        );
    }

    #[test]
    fn retire_prunes_every_prefix_and_calls_back() {
        let mut map = FamilyPrefixMap::<()>::default();
        for prefix in [
            Prefix::V4(Ipv4Prefix::new("10.0.0.0".parse().unwrap(), 8)),
            Prefix::V4(Ipv4Prefix::new("10.0.1.0".parse().unwrap(), 24)),
            Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
        ] {
            map.entry_or_default(prefix);
        }
        let mut checkpoints = 0;

        map.retire_with(&mut || checkpoints += 1);

        assert!(checkpoints >= 6);
        assert!(map.iter_from(None).next().is_none());
    }

    #[test]
    fn retirement_checkpoints_between_value_drops_across_batches_and_families() {
        use std::{cell::Cell, rc::Rc};

        struct DropProbe(Rc<Cell<usize>>);

        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }

        for count in [0, 1, 31, 32, 33, 65] {
            let dropped = Rc::new(Cell::new(0));
            let mut map = FamilyPrefixMap::<Option<DropProbe>>::default();
            for index in 0..count {
                for prefix in [
                    Prefix::V4(Ipv4Prefix::new(
                        std::net::Ipv4Addr::new(10, index, 0, 0),
                        16,
                    )),
                    Prefix::V6(Ipv6Prefix::new(
                        std::net::Ipv6Addr::new(0x2001, 0xdb8, u16::from(index), 0, 0, 0, 0, 0),
                        48,
                    )),
                ] {
                    *map.entry_or_default(prefix) = Some(DropProbe(Rc::clone(&dropped)));
                }
            }
            let mut last_observed = 0;
            map.retire_with(&mut || {
                let now = dropped.get();
                assert!(now - last_observed <= 1, "value drops must be checkpointed");
                last_observed = now;
            });
            assert_eq!(last_observed, usize::from(count) * 2);
            assert_eq!(map.family_len(Afi::Ipv4), 0);
            assert_eq!(map.family_len(Afi::Ipv6), 0);
            assert!(map.iter_from(None).next().is_none());

            // The map remains usable after complete retirement.
            let prefix = Prefix::V4(Ipv4Prefix::new(std::net::Ipv4Addr::UNSPECIFIED, 0));
            *map.entry_or_default(prefix) = Some(DropProbe(Rc::clone(&dropped)));
            assert!(map.remove(&prefix).is_some());
            assert_eq!(dropped.get(), usize::from(count) * 2 + 1);
        }
    }
}
