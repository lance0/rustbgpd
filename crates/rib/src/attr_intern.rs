//! Global cross-peer path-attribute interning (LAN-336).
//!
//! One table for the whole daemon, owned by the `RibManager` actor —
//! the analog of BIRD's refcounted `rta`/`ea_list` cache and OpenBGPD's
//! attribute hash. Interning used to live per `AdjRibIn` (one table per
//! peer), which deduplicated identical attribute sets *within* a peer
//! but stored one copy *per peer* when many peers carry the same set —
//! the common route-reflector / route-server reality (reflection
//! preserves `NEXT_HOP`, so dual-fed clients advertise byte-identical
//! attribute vectors). A split table is reclaimed one shard per actor turn
//! for large callers; small or unsplit tables keep the immediate full sweep.
//!
//! Ownership makes this lock-free: the manager task is the only writer,
//! so the table is a plain field threaded by `&mut` — no `Mutex`, no
//! atomics beyond the `Arc` counters that already exist.
//!
//! Reclaim is the `Arc::strong_count` sweep the per-peer tables already
//! used: an entry whose only reference is the table itself is dropped by
//! [`AttrInternTable::gc`]. On a large table, received batches of every
//! family, local injections and EVPN export commits amortize sweeps with a
//! displaced-route limit and an actor deadline; explicit teardown, final
//! unicast withdrawal, GR/LLGR and refresh seams retain immediate sweeps.
//! `Arc`'s reference count *is* the refcount; there is no separate bookkeeping
//! to drift out of sync.
use crate::adj_rib_out::{RetirementCheckpoint, RetirementProgress};

//
// The gc pass is paged by shard on a split table. Receive-path frequency is
// bounded, and a single actor turn visits at most one shard; unsplit tables
// are small enough that their one shard is the whole table.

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
    /// Entries visited by full and paged sweeps, for work-count tests.
    #[cfg(test)]
    pub(crate) visits: usize,
    /// Next shard to sweep in a paged round, and whether one is active.
    gc_cursor: usize,
    gc_active: bool,
    gc_shards: usize,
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
        if let Some((existing, ())) = self.set.get_key_value(attrs) {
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
        self.gc_active = false;
        self.gc_cursor = 0;
        self.set.retain(|a, ()| {
            checkpoint.checkpoint(RetirementProgress::Progress);
            #[cfg(test)]
            {
                self.visits += 1;
            }
            Arc::strong_count(a) > 1
        });
        checkpoint.checkpoint(RetirementProgress::Boundary);
    }

    /// Begin a paged sweep, restarting at shard 0. Called when the caller
    /// needs every shard after this point visited, even if one was running.
    pub(crate) fn begin_gc_round(&mut self) {
        self.gc_active = true;
        self.gc_cursor = 0;
        self.gc_shards = self.set.shards().len();
    }

    /// Sweep one shard. Returns true when this step completed the round.
    /// A split or grow between steps restarts the cursor at shard 0.
    pub(crate) fn sweep_gc_page(&mut self, checkpoint: &mut impl RetirementCheckpoint) -> bool {
        if !self.gc_active {
            return true;
        }
        let shards = self.set.shards().len();
        if shards != self.gc_shards {
            self.gc_shards = shards;
            self.gc_cursor = 0;
        }
        checkpoint.checkpoint(RetirementProgress::Boundary);
        #[cfg(test)]
        {
            self.sweeps += usize::from(self.gc_cursor == 0);
        }
        self.set.shards_mut()[self.gc_cursor].retain(|(a, ())| {
            checkpoint.checkpoint(RetirementProgress::Progress);
            #[cfg(test)]
            {
                self.visits += 1;
            }
            Arc::strong_count(a) > 1
        });
        self.gc_cursor += 1;
        checkpoint.checkpoint(RetirementProgress::Boundary);
        if self.gc_cursor >= shards {
            self.gc_active = false;
            self.gc_cursor = 0;
            true
        } else {
            false
        }
    }

    pub(crate) fn gc_split(&self) -> bool {
        self.set.shards().len() > 1
    }

    pub(crate) fn gc_round_active(&self) -> bool {
        self.gc_active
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
