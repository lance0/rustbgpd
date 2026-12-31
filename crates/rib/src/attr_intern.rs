//! Global cross-peer path-attribute interning (LAN-336).
//!
//! One table for the whole daemon, owned by the `RibManager` actor —
//! the analog of BIRD's refcounted `rta`/`ea_list` cache and OpenBGPD's
//! attribute hash. Interning used to live per `AdjRibIn` (one table per
//! peer), which deduplicated identical attribute sets *within* a peer
//! but stored one copy *per peer* when many peers carry the same set —
//! the common route-reflector / route-server reality (reflection
//! preserves `NEXT_HOP`, so dual-fed clients advertise byte-identical
//! attribute vectors). Once due, a deferred sweep runs in one pass on an
//! unsplit table or one shard per actor turn on a split table.
//!
//! Ownership makes this lock-free: the manager task is the only writer,
//! so the table is a plain field threaded by `&mut` — no `Mutex`, no
//! atomics beyond the `Arc` counters that already exist.
//!
//! Reclaim is the `Arc::strong_count` sweep the per-peer tables already
//! used: an entry whose only reference is the table itself is dropped by
//! [`AttrInternTable::gc`]. Received batches, local injections and EVPN
//! export commits amortize sweeps across as many displacements as the table's
//! capacity, capped by the displaced-route limit and an actor deadline.
//! Explicit teardown, final unicast withdrawal, GR/LLGR and refresh seams
//! still trigger collection without waiting for that deadline.
//! `Arc`'s reference count *is* the refcount; there is no separate bookkeeping
//! to drift out of sync.
use crate::adj_rib_out::{RetirementCheckpoint, RetirementProgress};

use std::sync::Arc;

use crate::attr_set::AttrSet;
use crate::fast_hash::ShardedMap;

/// Deduplicates identical `Arc<AttrSet>` allocations across
/// all peers and route families. See the module docs for ownership and
/// reclaim rules.
#[derive(Debug, Default)]
pub struct AttrInternTable {
    /// Sharded because a rehash hashes every attribute set's full content
    /// again, and a route server's table holds hundreds of thousands of them.
    set: ShardedMap<Arc<AttrSet>, ()>,
    /// Whole-table sweeps run, for work-count tests.
    #[cfg(test)]
    pub(crate) sweeps: usize,
    /// Replacements of an incoming Arc on an intern hit.
    #[cfg(test)]
    replacements: usize,
    /// Zero between rounds. A single table splits only once, before any
    /// page can be outstanding; later grows never move keys across shards.
    gc_cursor: usize,
}

#[cfg(test)]
thread_local! {
    pub(crate) static GC_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl AttrInternTable {
    /// Create an empty intern table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Intern `attrs` in place: if identical content is already in the
    /// table, `attrs` is rewritten to the shared allocation and the
    /// caller's copy drops; otherwise this allocation is recorded as the
    /// canonical one.
    ///
    /// Normal announce callers intern before storing a route. The one mutation
    /// exception is GR-to-LLGR promotion: it copy-on-write transforms a stored
    /// attribute set, immediately re-interns the replacement, then recomputes
    /// every affected route before distribution. That ordering invalidates any
    /// old pointer-keyed export memo before the transformed route is emitted.
    pub fn intern(&mut self, attrs: &mut Arc<AttrSet>) {
        attrs.debug_check_cached();
        if let Some((existing, ())) = self.set.get_key_value(attrs) {
            // Routes in one UPDATE can already share the canonical allocation.
            if Arc::ptr_eq(existing, attrs) {
                return;
            }
            #[cfg(test)]
            {
                self.replacements += 1;
            }
            *attrs = Arc::clone(existing);
        } else {
            self.set.insert(Arc::clone(attrs), ());
        }
    }

    /// The interned allocation equal to `attrs`, without inserting it.
    #[must_use]
    pub fn get(&self, attrs: &Arc<AttrSet>) -> Option<Arc<AttrSet>> {
        self.set
            .get_key_value(attrs)
            .map(|(existing, ())| Arc::clone(existing))
    }

    /// Drop the entry for `attrs` if only the table and the caller still hold
    /// it. Constant time, for an owner that lets go of one route at a time and
    /// cannot afford a whole-table [`Self::gc`].
    pub fn release(&mut self, attrs: &Arc<AttrSet>) {
        if Arc::strong_count(attrs) == 2
            && self
                .set
                .get_key_value(attrs)
                .is_some_and(|(held, ())| Arc::ptr_eq(held, attrs))
        {
            self.set.remove(attrs);
        }
    }

    /// Drop entries whose only remaining reference is the table itself
    /// (`strong_count == 1`): no route in any RIB, Loc-RIB clone, or
    /// in-flight export still uses them.
    pub fn gc(&mut self) {
        self.gc_with_checkpoint(&mut || {});
    }

    pub(crate) fn gc_with_checkpoint(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        checkpoint.checkpoint(RetirementProgress::Boundary);
        #[cfg(test)]
        {
            self.sweeps += 1;
        }
        self.gc_cursor = 0;
        self.set.retain(|a, ()| {
            checkpoint.checkpoint(RetirementProgress::Progress);
            #[cfg(test)]
            GC_VISITS.set(GC_VISITS.get() + 1);
            Arc::strong_count(a) > 1
        });
        checkpoint.checkpoint(RetirementProgress::Boundary);
    }

    /// Retire a single shard. Return true after the last one.
    pub(crate) fn sweep_gc_page(&mut self) -> bool {
        #[cfg(test)]
        {
            self.sweeps += usize::from(self.gc_cursor == 0);
        }
        let shards = self.set.shards_mut();
        shards[self.gc_cursor].retain(|(a, ())| {
            #[cfg(test)]
            GC_VISITS.set(GC_VISITS.get() + 1);
            Arc::strong_count(a) > 1
        });
        self.gc_cursor += 1;
        if self.gc_cursor == shards.len() {
            self.gc_cursor = 0;
        }
        self.gc_cursor == 0
    }

    pub(crate) fn gc_split(&self) -> bool {
        self.set.shards().len() > 1
    }

    pub(crate) fn gc_round_active(&self) -> bool {
        self.gc_cursor != 0
    }

    /// Number of unique interned attribute sets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.set.len()
    }

    /// `true` if the table holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// Backing capacity of the table, for memory-profile harnesses.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.set.capacity()
    }
}

#[cfg(test)]
mod tests {
    use rustbgpd_wire::{Origin, PathAttribute};

    use super::*;

    fn attrs(med: u32) -> Arc<AttrSet> {
        AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::Med(med),
        ])
    }

    #[test]
    fn intern_set_grows_one_shard_per_insert() {
        crate::fast_hash::assert_growth_bounded(
            "attribute intern set",
            &mut AttrInternTable::new(),
            |table, i| table.intern(&mut attrs(i)),
            AttrInternTable::capacity,
        );
    }

    #[test]
    fn intern_deduplicates_identical_content() {
        let mut table = AttrInternTable::new();
        let mut a = attrs(1);
        let mut b = attrs(1);
        assert!(!Arc::ptr_eq(&a, &b));
        table.intern(&mut a);
        table.intern(&mut b);
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn intern_skips_replacement_for_canonical_batch_members() {
        for count in [8, 32] {
            let mut table = AttrInternTable::new();
            let mut batch = vec![attrs(1); count];
            for value in &mut batch {
                table.intern(value);
            }
            assert_eq!(table.replacements, 0);

            let mut other = attrs(1);
            table.intern(&mut other);
            assert!(Arc::ptr_eq(&batch[0], &other));
            assert_eq!(table.replacements, 1);
        }
    }

    #[test]
    fn intern_separates_different_content() {
        let mut table = AttrInternTable::new();
        let mut a = attrs(1);
        let mut b = attrs(2);
        table.intern(&mut a);
        table.intern(&mut b);
        assert!(!Arc::ptr_eq(&a, &b));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn release_drops_an_entry_with_its_last_holder() {
        let mut table = AttrInternTable::new();
        let mut a = attrs(1);
        table.intern(&mut a);
        let sibling = Arc::clone(&a);
        table.release(&a);
        assert_eq!(table.len(), 1, "another holder remains");
        drop(sibling);
        // Two references to equal content that is not the table's allocation.
        let foreign = attrs(1);
        let other = Arc::clone(&foreign);
        table.release(&foreign);
        assert_eq!(table.len(), 1);
        drop(other);
        table.release(&a);
        assert!(table.is_empty());
    }

    #[test]
    fn gc_removes_unreferenced_entries_only() {
        let mut table = AttrInternTable::new();
        let mut a = attrs(1);
        let mut b = attrs(2);
        table.intern(&mut a);
        table.intern(&mut b);
        drop(b);
        assert_eq!(table.len(), 2, "entries persist until gc");
        table.gc();
        assert_eq!(table.len(), 1, "unreferenced entry reclaimed");
        table.gc();
        assert_eq!(table.len(), 1, "referenced entry survives repeated gc");
        drop(a);
        table.gc();
        assert!(table.is_empty());
    }
}
