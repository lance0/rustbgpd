//! Adj-RIB-Out: the routes currently advertised to one peer, per address
//! family, keyed by `(Prefix, path_id)` for unicast so Add-Path and
//! single-best export share one table.

mod local_sources;
mod retirement;
pub(crate) use retirement::{BucketCursor, RetiringAdjRibOut, retire_owned_iter};

use crate::PeerId;
use std::collections::BTreeMap;
use std::sync::Arc;

use rustbgpd_policy::NextHopAction;
use rustbgpd_wire::{Afi, EvpnRouteKey, Prefix, Safi};
// FxHash (rustc-hash) on the route-bearing maps — see `adj_rib_in` for the
// rationale (internal keys, faster hasher on the convergence hot path).
// Aliased to the std name so the storage types read unchanged.
use smallvec::SmallVec;

use local_sources::LocalSources;
pub(crate) use local_sources::SharedLocalSources;

use crate::fast_hash::evpn::RouteIndex;
use crate::fast_hash::{FastMap as HashMap, FastState, ShardedMap};
use crate::loc_rib::{FamilyLens, REGISTRATION_PAGE_SIZE, SecondFamilyCounts, split, track};
use crate::prefix_map::FamilyPrefixMap;
use crate::route::{
    BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FlowSpecKey, FlowSpecRoute,
    LabeledRibRoute, LabeledRibRouteKey, Route, RtcRibRoute, RtcRibRouteKey, VpnRibRoute,
    VpnRibRouteKey,
};
use crate::slab::{RouteSlab, SEGMENT};
use crate::update::{RouteQueryKey, route_query_key};

/// Original local intent behind an exported unicast key. Export policy and
/// Add-Path rank rewriting cannot reconstruct this from the stored route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalExportSource {
    pub(crate) path_id: u32,
    pub(crate) deferral_exempt: bool,
}

impl LocalExportSource {
    pub(crate) fn from_route(route: &Route) -> Option<Self> {
        (route.peer == PeerId::LOCAL).then(|| Self {
            path_id: route.path_id,
            deferral_exempt: is_unicast_host(&route.prefix)
                || route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE),
        })
    }
}

/// The one unicast host-prefix predicate: an IPv4 `/32` or an IPv6 `/128`.
/// Admission and the RTBH receipt classify prefixes with this, and the
/// Adj-RIB-Out host counters below use the same rule.
#[must_use]
pub(crate) fn is_unicast_host(prefix: &Prefix) -> bool {
    match prefix {
        Prefix::V4(prefix) => prefix.len == 32,
        Prefix::V6(prefix) => prefix.len == 128,
    }
}

/// Family slot of a unicast prefix: `0` for IPv4, `1` for IPv6.
fn unicast_slot(prefix: &Prefix) -> usize {
    usize::from(matches!(prefix, Prefix::V6(_)))
}

/// Family slot of a unicast AFI, or `None` for an AFI this table never keys.
fn afi_slot(afi: Afi) -> Option<usize> {
    match afi {
        Afi::Ipv4 => Some(0),
        Afi::Ipv6 => Some(1),
        _ => None,
    }
}

/// Per-family counts the held-route receipt compares without scanning a
/// table. Indexed `[IPv4, IPv6]`; every unicast writer keeps them exact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UnicastKeyCounts {
    /// Admitted unicast host keys, `/32` or `/128`.
    hosts: [usize; 2],
    /// Local admission provenance keys of any length.
    local: [usize; 2],
    /// Local admission provenance host keys.
    local_hosts: [usize; 2],
}

type RouteRowKey = (Prefix, u32);

/// A paced group keeps its ordered index after publication. Growing one fixed
/// fanout tree path avoids relocating a populated hash shard in a staging poll.
enum RouteRows<V> {
    Hashed(ShardedMap<RouteRowKey, V>),
    Ordered(BTreeMap<RouteRowKey, V>),
}

impl<V> Default for RouteRows<V> {
    fn default() -> Self {
        Self::Hashed(ShardedMap::default())
    }
}

impl<V> RouteRows<V> {
    /// Insert `value` under `key`, returning whether the key is new.
    fn insert(&mut self, key: RouteRowKey, value: V) -> bool {
        match self {
            Self::Hashed(table) => table.insert(key, value).is_none(),
            Self::Ordered(table) => table.insert(key, value).is_none(),
        }
    }

    fn get(&self, key: &RouteRowKey) -> Option<&V> {
        match self {
            Self::Hashed(table) => table.get(key),
            Self::Ordered(table) => table.get(key),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Hashed(table) => table.len(),
            Self::Ordered(table) => table.len(),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Hashed(table) => table.is_empty(),
            Self::Ordered(table) => table.is_empty(),
        }
    }

    #[cfg(test)]
    fn hashed_capacity(&self) -> usize {
        match self {
            Self::Hashed(table) => table.capacity(),
            Self::Ordered(_) => panic!("fixture requires the ordinary hash table"),
        }
    }

    /// Remove `key`, returning whether it was present.
    fn remove(&mut self, key: &RouteRowKey) -> bool {
        match self {
            Self::Hashed(table) => table.remove(key).is_some(),
            Self::Ordered(table) => table.remove(key).is_some(),
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Hashed(table) => table.clear(),
            Self::Ordered(table) => table.clear(),
        }
    }

    fn release_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        match self {
            Self::Hashed(table) => release_sharded_map(table, checkpoint),
            Self::Ordered(_) => self.retire_with(checkpoint),
        }
    }

    fn retire_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        match self {
            Self::Hashed(table) => retire_sharded_map(table, checkpoint),
            Self::Ordered(table) => {
                for _ in std::mem::take(table) {
                    checkpoint.checkpoint(RetirementProgress::Progress);
                }
                checkpoint.checkpoint(RetirementProgress::Boundary);
            }
        }
    }
}

enum LocalSourceIter<H, O> {
    Hashed(H),
    Ordered(O),
}

impl<H: ExactSizeIterator, O: ExactSizeIterator<Item = H::Item>> Iterator
    for LocalSourceIter<H, O>
{
    type Item = H::Item;

    fn next(&mut self) -> Option<Self::Item> {
        let next = match self {
            Self::Hashed(iter) => iter.next(),
            Self::Ordered(iter) => iter.next(),
        };
        #[cfg(test)]
        if next.is_some() {
            LOCAL_SOURCE_ITER_VISITS.with(|visits| visits.set(visits.get() + 1));
        }
        next
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Hashed(iter) => iter.size_hint(),
            Self::Ordered(iter) => iter.size_hint(),
        }
    }
}

impl<H: ExactSizeIterator, O: ExactSizeIterator<Item = H::Item>> ExactSizeIterator
    for LocalSourceIter<H, O>
{
}

#[cfg(test)]
thread_local! {
    /// Calls to [`AdjRibOut::family_counts`], so tests can pin that a query
    /// path reads maintained counters instead of walking every family table.
    pub(crate) static FAMILY_COUNT_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Actual entries visited by a provenance scan (not keyed lookups).
    pub(crate) static LOCAL_SOURCE_ITER_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
type EvpnGrowthProbe = (Vec<usize>, usize, Vec<usize>);

#[cfg(test)]
type LabeledGrowthProbe = (Vec<usize>, usize, Vec<usize>, usize, Vec<usize>);

// One stored EVPN, VPN or labeled route and one index entry. A change to either
// changes the memory per advertised route and the bytes an index rehash moves.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const _: () = {
    assert!(std::mem::size_of::<Option<EvpnRibRoute>>() == 144);
    assert!(std::mem::size_of::<Option<VpnRibRoute>>() == 144);
    assert!(RouteIndex::ENTRY_BYTES == 8);
    assert!(std::mem::size_of::<Option<LabeledRibRoute>>() == 136);
    assert!(std::mem::size_of::<(LabeledRibRouteKey, u32)>() == 28);
};

/// Route indexes contain handles only for occupied slots.
fn indexed_body<R>(bodies: &RouteSlab<R>, handle: u32) -> &R {
    bodies.get(handle).expect("route index names a live slot")
}

/// Slots per independent labeled-unicast body chunk (`4,096` routes, ~544 KiB
/// of 136-byte bodies). Bounding each chunk's `RouteSlab` caps both single-insert
/// body growth (<= 272 KiB in chunk 0, 0 B thereafter) and per-chunk free-list
/// capacity (<= 16 KiB, max copy 8 KiB) while releasing vacant chunks promptly
/// on withdrawal (retaining at most one warm empty chunk as bounded reusable
/// slack to avoid 544 KiB alloc/free thrashing on single-row boundary churn).
const LABELED_CHUNK_SHIFT: u32 = 12;
pub(crate) const LABELED_CHUNK_SLOTS: usize = 1 << LABELED_CHUNK_SHIFT;
const LABELED_CHUNK_MASK: u32 = (1_u32 << LABELED_CHUNK_SHIFT) - 1;
const MAX_LABELED_CHUNK_INDEX: usize = (u32::MAX >> LABELED_CHUNK_SHIFT) as usize;
const NOT_IN_OPEN: u32 = u32::MAX;

#[derive(Debug)]
struct AllocatedChunk {
    slab: RouteSlab<LabeledRibRoute>,
    /// Exact allocated slot capacity of `slab` (`0` or a power of two in
    /// `4..=LABELED_CHUNK_SLOTS`), kept here so `allocated_capacity` stays O(1)
    /// without widening `RouteSlab`'s production API.
    cap: u16,
    /// Position of this chunk's index in `LabeledBodySlab::allocated_open`, or
    /// `NOT_IN_OPEN` when the chunk is full (`slab.len() == LABELED_CHUNK_SLOTS`).
    open_pos: u32,
}

/// Bounded-chunk storage for labeled-unicast route bodies built on `RouteSlab`.
///
/// Representation invariants (all transitions O(1), no linear scans):
/// - `chunks` is a permanent directory up to high water; `chunks.len() <= MAX_LABELED_CHUNK_INDEX + 1`.
/// - Every directory index `i` in `0..chunks.len()` is in **exactly one** of:
///   1. Full (`Some(c)` with `c.slab.len() == LABELED_CHUNK_SLOTS`, `c.open_pos == NOT_IN_OPEN`)
///   2. Allocated non-full (`Some(c)` with `c.slab.len() < LABELED_CHUNK_SLOTS`), present
///      **once** in `allocated_open` at `c.open_pos`
///   3. Vacant (`None`), present **once** in `vacant_dirs`
/// - `allocated_capacity` equals the sum of `c.cap` across all `Some(c)` chunks.
/// - `warm_empty`, when `Some(ci)`, names the at-most-one empty allocated chunk
///   kept warm (`slab.slot_count() == 0`) to absorb single-row churn at a chunk boundary.
#[derive(Debug, Default)]
pub(crate) struct LabeledBodySlab {
    chunks: Vec<Option<AllocatedChunk>>,
    allocated_open: Vec<u32>,
    vacant_dirs: Vec<u32>,
    len: usize,
    allocated_capacity: usize,
    warm_empty: Option<u32>,
}

impl LabeledBodySlab {
    fn capped_chunk_capacity(want: usize) -> usize {
        want.next_power_of_two().clamp(4, LABELED_CHUNK_SLOTS)
    }

    fn encode_handle(chunk_idx: usize, local_slot: u32) -> u32 {
        assert!(
            chunk_idx <= MAX_LABELED_CHUNK_INDEX,
            "labeled chunk index {chunk_idx} exceeds u32 handle space (max {MAX_LABELED_CHUNK_INDEX})"
        );
        debug_assert!((local_slot as usize) < LABELED_CHUNK_SLOTS);
        let hi = u32::try_from(chunk_idx).expect("checked against MAX_LABELED_CHUNK_INDEX")
            << LABELED_CHUNK_SHIFT;
        hi | local_slot
    }

    fn decode_handle(handle: u32) -> (usize, u32) {
        (
            (handle >> LABELED_CHUNK_SHIFT) as usize,
            handle & LABELED_CHUNK_MASK,
        )
    }

    fn allocate_chunk(&mut self, initial_capacity: usize) -> usize {
        debug_assert!(
            initial_capacity == 0
                || (initial_capacity.is_power_of_two()
                    && (4..=LABELED_CHUNK_SLOTS).contains(&initial_capacity))
        );
        let slab = if initial_capacity == 0 {
            RouteSlab::default()
        } else {
            RouteSlab::with_capacity(initial_capacity)
        };
        let open_pos =
            u32::try_from(self.allocated_open.len()).expect("open labeled chunks exceed u32");
        let chunk = AllocatedChunk {
            slab,
            cap: u16::try_from(initial_capacity).expect("chunk capacity fits u16"),
            open_pos,
        };
        #[cfg(test)]
        debug_assert_eq!(usize::from(chunk.cap), chunk.slab.capacity());

        let chunk_idx = if let Some(reused) = self.vacant_dirs.pop() {
            let idx = reused as usize;
            debug_assert!(self.chunks[idx].is_none(), "vacant dir slot must be None");
            self.chunks[idx] = Some(chunk);
            idx
        } else {
            let idx = self.chunks.len();
            assert!(
                idx <= MAX_LABELED_CHUNK_INDEX,
                "labeled chunk index {idx} exceeds u32 handle space (max {MAX_LABELED_CHUNK_INDEX})"
            );
            self.chunks.push(Some(chunk));
            let dir_len = self.chunks.len();
            // Amortized reserve up to directory length on growth so later
            // withdrawals never reallocate either metadata stack.
            if self.allocated_open.capacity() < dir_len {
                self.allocated_open
                    .reserve(dir_len - self.allocated_open.len());
            }
            if self.vacant_dirs.capacity() < dir_len {
                self.vacant_dirs.reserve(dir_len - self.vacant_dirs.len());
            }
            idx
        };
        self.allocated_open
            .push(u32::try_from(chunk_idx).expect("checked against MAX_LABELED_CHUNK_INDEX"));
        self.allocated_capacity += initial_capacity;
        chunk_idx
    }

    pub(crate) fn insert_new(&mut self, route: &mut Option<LabeledRibRoute>) -> u32 {
        let value = route.take().expect("a new key stores its route once");
        self.insert(value)
    }

    pub(crate) fn insert(&mut self, value: LabeledRibRoute) -> u32 {
        let chunk_idx = if let Some(&top) = self.allocated_open.last() {
            top as usize
        } else {
            // Chunk 0 grows from empty so small tables stay tiny; later chunks
            // pre-size to one full chunk so bodies never move after chunk 0.
            let init_cap = if self.chunks.is_empty() {
                0
            } else {
                LABELED_CHUNK_SLOTS
            };
            self.allocate_chunk(init_cap)
        };
        let chunk_idx_u32 =
            u32::try_from(chunk_idx).expect("checked against MAX_LABELED_CHUNK_INDEX");
        if self.warm_empty == Some(chunk_idx_u32) {
            self.warm_empty = None;
        }
        let chunk = self.chunks[chunk_idx]
            .as_mut()
            .expect("allocated_open names a live chunk");
        let local_slot = chunk.slab.insert(value);
        if chunk.slab.slot_count() > usize::from(chunk.cap) {
            let old_cap = usize::from(chunk.cap);
            let new_cap = if old_cap == 0 {
                4
            } else {
                (old_cap * 2).min(LABELED_CHUNK_SLOTS)
            };
            chunk.cap = u16::try_from(new_cap).expect("chunk capacity fits u16");
            self.allocated_capacity += new_cap - old_cap;
        }
        #[cfg(test)]
        debug_assert_eq!(usize::from(chunk.cap), chunk.slab.capacity());

        if chunk.slab.len() == LABELED_CHUNK_SLOTS {
            let popped = self.allocated_open.pop();
            debug_assert_eq!(popped, Some(chunk_idx_u32));
            chunk.open_pos = NOT_IN_OPEN;
        }
        self.len += 1;
        Self::encode_handle(chunk_idx, local_slot)
    }

    pub(crate) fn set(&mut self, handle: u32, value: LabeledRibRoute) {
        let (chunk_idx, local_slot) = Self::decode_handle(handle);
        self.chunks[chunk_idx]
            .as_mut()
            .expect("labeled index names a live chunk")
            .slab
            .set(local_slot, value);
    }

    pub(crate) fn get(&self, handle: u32) -> Option<&LabeledRibRoute> {
        let (chunk_idx, local_slot) = Self::decode_handle(handle);
        self.chunks.get(chunk_idx)?.as_ref()?.slab.get(local_slot)
    }

    pub(crate) fn discard(&mut self, handle: u32) -> bool {
        let (chunk_idx, local_slot) = Self::decode_handle(handle);
        let Some(chunk) = self.chunks.get_mut(chunk_idx).and_then(Option::as_mut) else {
            return false;
        };
        let was_full = chunk.slab.len() == LABELED_CHUNK_SLOTS;
        if !chunk.slab.discard(local_slot) {
            return false;
        }
        self.len -= 1;
        let chunk_idx_u32 =
            u32::try_from(chunk_idx).expect("checked against MAX_LABELED_CHUNK_INDEX");

        if chunk.slab.is_empty() {
            debug_assert!(
                !was_full,
                "a full chunk of >= 2 slots cannot empty in one discard"
            );
            if self.warm_empty.is_none() || self.warm_empty == Some(chunk_idx_u32) {
                // Keep at most one empty chunk warm (slab cleared -> 0 holes,
                // 0 free-list entries) to avoid 544 KiB alloc/free thrashing on
                // single-row churn across a chunk boundary.
                chunk.slab.clear();
                self.warm_empty = Some(chunk_idx_u32);
            } else {
                // Drop ONLY this chunk in O(1); never clear other directory slots.
                let pos = chunk.open_pos as usize;
                let cap = usize::from(chunk.cap);
                let removed = self.allocated_open.swap_remove(pos);
                debug_assert_eq!(removed, chunk_idx_u32);
                if let Some(&moved) = self.allocated_open.get(pos) {
                    self.chunks[moved as usize]
                        .as_mut()
                        .expect("allocated_open names a live chunk")
                        .open_pos = u32::try_from(pos).expect("open_pos fits u32");
                }
                self.chunks[chunk_idx] = None;
                self.allocated_capacity -= cap;
                self.vacant_dirs.push(chunk_idx_u32);
            }
        } else if was_full {
            // Transition full -> nonfull: push onto allocated_open exactly once.
            debug_assert_eq!(chunk.open_pos, NOT_IN_OPEN);
            chunk.open_pos =
                u32::try_from(self.allocated_open.len()).expect("open labeled chunks exceed u32");
            self.allocated_open.push(chunk_idx_u32);
        }
        true
    }

    /// Ensure at least `additional` free allocated slots exist in O(1) when
    /// already satisfied, otherwise pre-sizing chunk 0 (capped power-of-two)
    /// and allocating only the missing full chunks.
    pub(crate) fn reserve_with(&mut self, additional: usize, checkpoint: &mut impl FnMut()) {
        if additional == 0 {
            return;
        }
        let unused = self.allocated_capacity - self.len;
        if unused >= additional {
            return;
        }
        let mut missing = additional - unused;
        if let Some(Some(first)) = self.chunks.first_mut()
            && usize::from(first.cap) < LABELED_CHUNK_SLOTS
        {
            let old_cap = usize::from(first.cap);
            let want = Self::capped_chunk_capacity(old_cap + missing);
            if want > old_cap {
                first.slab.reserve_with(want - first.slab.len(), checkpoint);
                first.cap = u16::try_from(want).expect("chunk capacity fits u16");
                #[cfg(test)]
                debug_assert_eq!(usize::from(first.cap), first.slab.capacity());
                let gained = want - old_cap;
                self.allocated_capacity += gained;
                missing = missing.saturating_sub(gained);
            }
        }
        while missing > 0 {
            let chunk_cap = if self.chunks.is_empty() && missing < LABELED_CHUNK_SLOTS {
                Self::capped_chunk_capacity(missing)
            } else {
                LABELED_CHUNK_SLOTS
            };
            checkpoint();
            self.allocate_chunk(chunk_cap);
            checkpoint();
            missing = missing.saturating_sub(chunk_cap);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn clear(&mut self) {
        self.chunks.clear();
        self.allocated_open.clear();
        self.vacant_dirs.clear();
        self.len = 0;
        self.allocated_capacity = 0;
        self.warm_empty = None;
    }

    /// Synchronous terminal retirement of the chunk directory after all live
    /// entries have been discarded through `labeled_index`. Pops every directory
    /// slot (allocated or vacant) with `Boundary` checkpoints.
    pub(crate) fn retire_directory(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        debug_assert_eq!(
            self.len, 0,
            "live labeled rows must be retired before directory"
        );
        while let Some(slot) = self.chunks.pop() {
            if let Some(chunk) = &slot {
                debug_assert!(chunk.slab.is_empty());
            }
            checkpoint.checkpoint(RetirementProgress::Boundary);
            drop(slot);
            checkpoint.checkpoint(RetirementProgress::Boundary);
        }
        self.allocated_open.clear();
        self.vacant_dirs.clear();
        self.allocated_capacity = 0;
        self.warm_empty = None;
    }

    /// Paged terminal retirement: pop **one** directory slot (even if `None`)
    /// per budget unit, never scanning an unbounded run of `None`s.
    pub(crate) fn pop_retiring_dir_slot(&mut self) -> bool {
        debug_assert_eq!(
            self.len, 0,
            "live labeled rows must be retired before directory"
        );
        let Some(slot) = self.chunks.pop() else {
            self.allocated_open.clear();
            self.vacant_dirs.clear();
            self.allocated_capacity = 0;
            self.warm_empty = None;
            return false;
        };
        if let Some(chunk) = slot {
            debug_assert!(chunk.slab.is_empty());
            self.allocated_capacity = self
                .allocated_capacity
                .saturating_sub(usize::from(chunk.cap));
            drop(chunk);
        }
        true
    }

    pub(crate) fn directory_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn chunk_capacities(&self) -> Vec<usize> {
        self.chunks
            .iter()
            .map(|chunk| chunk.as_ref().map_or(0, |c| c.slab.capacity()))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.allocated_capacity
    }

    #[cfg(test)]
    pub(crate) fn slot_count(&self) -> usize {
        self.chunks
            .iter()
            .filter_map(Option::as_ref)
            .map(|c| c.slab.slot_count())
            .sum()
    }

    #[cfg(test)]
    pub(crate) fn max_chunk_free_len(&self) -> usize {
        self.chunks
            .iter()
            .filter_map(Option::as_ref)
            .map(|c| c.slab.slot_count() - c.slab.len())
            .max()
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn live_chunk_count(&self) -> usize {
        self.chunks.iter().filter(|c| c.is_some()).count()
    }

    #[cfg(test)]
    pub(crate) fn directory_len(&self) -> usize {
        self.chunks.len()
    }

    #[cfg(test)]
    pub(crate) fn open_chunk_count(&self) -> usize {
        self.allocated_open.len()
    }

    #[cfg(test)]
    pub(crate) fn metadata_stack_capacities(&self) -> (usize, usize) {
        (self.allocated_open.capacity(), self.vacant_dirs.capacity())
    }

    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &LabeledRibRoute> {
        self.chunks
            .iter()
            .filter_map(Option::as_ref)
            .flat_map(|c| c.slab.iter())
    }
}

/// The route a labeled-unicast index entry names.
fn labeled_body(bodies: &LabeledBodySlab, handle: u32) -> &LabeledRibRoute {
    bodies.get(handle).expect("labeled index names a live slot")
}

/// `(path ID, route handle)` pairs of a prefix advertised with two or more
/// paths, sorted by path ID.
type PathList = SmallVec<[(u32, u32); 2]>;

/// What the unicast prefix trie stores per prefix: the route's handle in
/// `routes` when the prefix has one path (its path ID is on the route), or
/// the tagged slot of its [`PathList`] in `path_lists`. The trie keeps its
/// cells in one vector that doubles by copying, so the cell is 4 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathCell(u32);

// The cell sets the bytes a trie doubling moves per prefix; a path list
// slot is what an Add-Path prefix adds to it.
const _: () = assert!(std::mem::size_of::<PathCell>() == 4);
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<Option<PathList>>() == 32);

impl Default for PathCell {
    /// The cell of a prefix the trie has just created; never left stored.
    fn default() -> Self {
        Self::VACANT
    }
}

impl PathCell {
    const LIST: u32 = 1 << 31;
    const VACANT: Self = Self(u32::MAX);

    fn one(handle: u32) -> Self {
        assert!(handle < Self::LIST, "route handle exceeds the cell");
        Self(handle)
    }

    fn list(slot: u32) -> Self {
        assert!(slot < Self::LIST - 1, "path-list slot exceeds the cell");
        Self(slot | Self::LIST)
    }

    /// The single route's handle, or the path-list slot.
    fn route(self) -> Result<u32, u32> {
        if self.0 < Self::LIST {
            Ok(self.0)
        } else {
            Err(self.0 & !Self::LIST)
        }
    }
}

const LIVE_ROUTE: &str = "a prefix cell names a live route";
const LIVE_LIST: &str = "a tagged prefix cell names a live path list";

/// Single-lookup snapshot of a prefix in [`AdjRibOut`]: its `path_id = 0`
/// route handle/reference (if present) plus every advertised path ID
/// (including any non-zero Add-Path residue).
pub(crate) struct PrefixLookup<'a> {
    pub(crate) handle: Option<u32>,
    pub(crate) route: Option<&'a Route>,
    pub(crate) path_ids: SmallVec<[u32; 1]>,
}

/// Per-peer Adj-RIB-Out: routes advertised to a specific peer.
///
/// Routes are keyed by `(Prefix, path_id)` for Add-Path (RFC 7911).
/// In single-best mode, `path_id` is always 0.
pub struct AdjRibOut {
    peer: PeerId,
    /// Only attached during a silent group/private handoff. A bulk replacement
    /// drops the witness; the actor then cannot publish the staged copy.
    pub(crate) handoff: Option<Box<crate::loc_rib::RegistrationScan>>,
    /// Unicast route bodies, stored densely behind `u32` handles (LAN-335).
    /// The `(prefix, path_id)` identity lives on the routes themselves and in
    /// `prefix_path_ids`; there is no separate keyed route map — this struct
    /// also backs the group RIB-Out table (`GroupRibOut`), whose route map
    /// was the largest heap component in docs/perf/rebaseline-2026-07.md.
    routes: RouteSlab<Route>,
    /// Only local rows need pre-policy identity; received route bodies grow no field.
    local_export_sources: LocalSources,
    /// Explicit `Specific` unicast actions admitted alongside route bodies.
    /// None uses the immutable session profile's default and needs no entry;
    /// `Self_` lives in `self_next_hop`. A hashed entry is 44 B plus one
    /// control byte, about 51-103 B per action with hashbrown's power-of-two
    /// growth (94 B per route measured at 1M entries). Paced policy groups
    /// keep these entries in their ordered staging table after publication.
    next_hop_overrides: RouteRows<NextHopAction>,
    /// `Self_` action per slab slot, indexed by route handle. A paced build
    /// with a policy that can set this action grows the flags alongside the
    /// routes. Other tables start allocating on the first admitted action.
    self_next_hop: Vec<bool>,
    /// Set entries in `self_next_hop`, keeping the empty check O(1).
    self_next_hop_count: usize,
    /// Inbound path ID of received unicast Add-Path rows (`path_id != 0`),
    /// indexed by route handle; `0` means inbound ID 0 or not recorded, and
    /// the vector stays empty until a non-zero ID is stored.
    received_source_path_ids: Vec<u32>,
    /// Primary index: prefix → its route handle or path list (see
    /// [`PathCell`]), backed by a family-split prefix trie.
    prefix_path_ids: FamilyPrefixMap<PathCell>,
    /// Path lists of the prefixes advertised with two or more paths. A list
    /// is created with the second path and freed when one path is left, in
    /// the same methods that change the cell naming it.
    path_lists: RouteSlab<PathList>,
    /// `FlowSpec` routes advertised to this peer (always single-best, `path_id=0`).
    flowspec_routes: HashMap<FlowSpecKey, FlowSpecRoute>,
    /// RFC 7432 route identity → slot in `evpn_bodies`. The two change
    /// together in the EVPN methods below and a handle never leaves this
    /// struct, so the index cannot name a freed or reused slot.
    evpn_index: RouteIndex,
    /// EVPN routes advertised to this peer, behind the handles in
    /// `evpn_index`: a growing index moves its 8-byte entries and no route.
    evpn_bodies: RouteSlab<EvpnRibRoute>,
    /// BGP-LS routes advertised to this peer, keyed by opaque RFC 9552 identity.
    bgpls_routes: HashMap<BgpLsRouteKey, BgpLsRibRoute>,
    /// VPNv4/VPNv6 index. A fingerprint match must also match the body's
    /// RD, prefix and path ID. Growing the index never moves route bodies.
    vpn_routes: RouteIndex,
    vpn_bodies: RouteSlab<VpnRibRoute>,
    /// Secondary index: VPN RD+prefix identity → advertised Add-Path path IDs
    /// (the SAFI 128 analog of `prefix_path_ids`). `SmallVec<[u32; 1]>` inlines
    /// the single-best case (`path_id=0`) without heap allocation.
    vpn_key_path_ids: ShardedMap<rustbgpd_wire::VpnRouteKey, SmallVec<[u32; 1]>>,
    /// Labeled-unicast route identity → slot in `labeled_bodies`. The two
    /// change together in the labeled methods below and a handle never leaves
    /// this struct, so the index cannot name a freed or reused slot.
    /// Deliberately separate from the unicast `routes` map (ADR-0077 §2).
    labeled_index: ShardedMap<LabeledRibRouteKey, u32>,
    /// Labeled-unicast routes advertised to this peer, behind the handles in
    /// `labeled_index`: stored in bounded independent chunks so neither inserts
    /// nor withdrawals grow a table-wide vector and vacant chunks drop immediately.
    labeled_bodies: LabeledBodySlab,
    /// Secondary index: labeled prefix → advertised Add-Path path IDs (the
    /// SAFI 4 analog of `vpn_key_path_ids`).
    labeled_key_path_ids: ShardedMap<Prefix, SmallVec<[u32; 1]>>,
    /// RT-Constrain routes advertised to this peer, keyed by RFC 4684 identity.
    rtc_routes: HashMap<RtcRibRouteKey, RtcRibRoute>,
    /// Changes whenever the set of VPN keys may have changed.
    vpn_keys: VpnKeyVersion,
    /// Recent VPN key-set changes, kept only by tables that recovery pools index.
    vpn_key_log: Option<Box<VpnKeyLog>>,
    /// Second-family counts for the mixed-AFI maps (see
    /// [`crate::loc_rib::FamilyLens`]), maintained at every insert/remove.
    second_family: SecondFamilyCounts,
    /// O(1) host-key and local-provenance counts per family, maintained by
    /// the same writers that change `routes` and `local_export_sources`.
    unicast_key_counts: UnicastKeyCounts,
    /// Cursor steps that sized this table for the rest of the walk.
    #[cfg(test)]
    pub(crate) walk_presizes: usize,
}

/// The VPN key-set changes after version `base` of this table, oldest first:
/// `(key, inserted)`, one entry per version step. Bounded; a full log restarts.
struct VpnKeyLog {
    base: u64,
    entries: Vec<(VpnRibRouteKey, bool)>,
}

const VPN_KEY_LOG_LIMIT: usize = 4096;

/// Identifies one VPN key set of one table: a process-unique table id and a
/// count of key-set changes. Replacing an existing route's value keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VpnKeyVersion(u64, u64);

impl VpnKeyVersion {
    fn new() -> Self {
        static NEXT_TABLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self(
            NEXT_TABLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            0,
        )
    }

    fn bump(&mut self) {
        self.1 = self.1.wrapping_add(1);
    }
}

/// Whether this callback surrounds a real retired element or only storage boundaries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetirementProgress {
    Progress,
    Boundary,
}

/// Existing zero-argument consumers retain exactly the same callback sequence.
pub(crate) trait RetirementCheckpoint {
    fn checkpoint(&mut self, progress: RetirementProgress);
}

impl<F: FnMut()> RetirementCheckpoint for F {
    fn checkpoint(&mut self, _progress: RetirementProgress) {
        self();
    }
}

pub(crate) struct ClassifiedCheckpoint<F>(pub(crate) F);

impl<F: FnMut(RetirementProgress)> RetirementCheckpoint for ClassifiedCheckpoint<F> {
    fn checkpoint(&mut self, progress: RetirementProgress) {
        (self.0)(progress);
    }
}

pub(crate) fn retire_hash_map<K, V, S>(
    map: &mut std::collections::HashMap<K, V, S>,
    checkpoint: &mut impl RetirementCheckpoint,
) {
    let mut entries = map.drain();
    for entry in entries.by_ref() {
        checkpoint.checkpoint(RetirementProgress::Progress);
        drop(entry);
        checkpoint.checkpoint(RetirementProgress::Progress);
    }
    checkpoint.checkpoint(RetirementProgress::Boundary);
    drop(entries);
    checkpoint.checkpoint(RetirementProgress::Boundary);
}

pub(crate) fn release_hash_map<K, V, S: Default>(
    map: &mut std::collections::HashMap<K, V, S>,
    checkpoint: &mut impl RetirementCheckpoint,
) {
    retire_hash_map(map, checkpoint);
    let retired = std::mem::take(map);
    checkpoint.checkpoint(RetirementProgress::Boundary);
    drop(retired);
    checkpoint.checkpoint(RetirementProgress::Boundary);
}

/// Rebuild a route-bearing map before a known batch of inserts so no commit
/// insert triggers a rehash. Entries move one at a time, keeping ownership
/// and the map's keys intact.
pub(crate) fn reserve_hash_map<K: Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    additional: usize,
    checkpoint: &mut impl FnMut(),
) {
    let required = map
        .len()
        .checked_add(additional)
        .expect("Adj-RIB-Out map exceeds addressable capacity");
    if map.capacity() >= required {
        return;
    }

    let old = std::mem::take(map);
    let mut replacement = HashMap::with_capacity_and_hasher(required, FastState::default());
    let mut entries = old.into_iter();
    for (key, value) in entries.by_ref() {
        checkpoint();
        let previous = replacement.insert(key, value);
        debug_assert!(previous.is_none(), "moved map entry must be unique");
        drop(previous);
        checkpoint();
    }
    checkpoint();
    drop(entries);
    checkpoint();
    *map = replacement;
}

/// [`retire_hash_map`] for each shard of a [`ShardedMap`].
pub(crate) fn retire_sharded_map<K, V, const SPLIT: usize, const N: usize, const PRESIZE: usize>(
    map: &mut ShardedMap<K, V, SPLIT, N, PRESIZE>,
    checkpoint: &mut impl RetirementCheckpoint,
) {
    retire_sharded_map_values(map, checkpoint, |entry, _| drop(entry));
}

/// [`retire_sharded_map`], handing each drained entry to `retire`.
fn retire_sharded_map_values<
    K,
    V,
    C: RetirementCheckpoint,
    const SPLIT: usize,
    const N: usize,
    const PRESIZE: usize,
>(
    map: &mut ShardedMap<K, V, SPLIT, N, PRESIZE>,
    checkpoint: &mut C,
    mut retire: impl FnMut((K, V), &mut C),
) {
    for shard in map.shards_mut() {
        let mut entries = shard.drain();
        for entry in entries.by_ref() {
            checkpoint.checkpoint(RetirementProgress::Progress);
            retire(entry, checkpoint);
            checkpoint.checkpoint(RetirementProgress::Progress);
        }
        checkpoint.checkpoint(RetirementProgress::Boundary);
        drop(entries);
        checkpoint.checkpoint(RetirementProgress::Boundary);
    }
}

/// [`release_hash_map`] for a [`ShardedMap`]: retire every shard, then drop
/// the shard tables.
pub(crate) fn release_sharded_map<
    K,
    V,
    const SPLIT: usize,
    const N: usize,
    const PRESIZE: usize,
>(
    map: &mut ShardedMap<K, V, SPLIT, N, PRESIZE>,
    checkpoint: &mut impl RetirementCheckpoint,
) {
    release_sharded_map_values(map, checkpoint, |entry, _| drop(entry));
}

/// [`release_sharded_map`], handing each drained entry to `retire`.
pub(crate) fn release_sharded_map_values<
    K,
    V,
    C: RetirementCheckpoint,
    const SPLIT: usize,
    const N: usize,
    const PRESIZE: usize,
>(
    map: &mut ShardedMap<K, V, SPLIT, N, PRESIZE>,
    checkpoint: &mut C,
    retire: impl FnMut((K, V), &mut C),
) {
    retire_sharded_map_values(map, checkpoint, retire);
    let retired = std::mem::take(map);
    checkpoint.checkpoint(RetirementProgress::Boundary);
    drop(retired);
    checkpoint.checkpoint(RetirementProgress::Boundary);
}

impl AdjRibOut {
    /// Create a new empty Adj-RIB-Out for the given peer.
    #[must_use]
    pub fn new(peer: PeerId) -> Self {
        Self::with_capacity(peer, 0)
    }

    /// A Loc-RIB estimate can be large even when export admits no routes.
    /// Allocate at most one segment before the checkpointed batch reserve.
    pub(crate) fn with_hint(peer: PeerId, rows: usize) -> Self {
        Self::with_capacity(peer, rows.min(SEGMENT))
    }

    /// Create a new Adj-RIB-Out with pre-sized unicast capacity.
    #[must_use]
    pub fn with_capacity(peer: PeerId, capacity: usize) -> Self {
        Self {
            peer,
            handoff: None,
            routes: RouteSlab::with_capacity(capacity),
            local_export_sources: LocalSources::default(),
            next_hop_overrides: RouteRows::default(),
            self_next_hop: Vec::new(),
            self_next_hop_count: 0,
            received_source_path_ids: Vec::new(),
            prefix_path_ids: FamilyPrefixMap::default(),
            path_lists: RouteSlab::default(),
            flowspec_routes: HashMap::default(),
            evpn_index: RouteIndex::default(),
            evpn_bodies: RouteSlab::default(),
            bgpls_routes: HashMap::default(),
            vpn_routes: RouteIndex::default(),
            vpn_bodies: RouteSlab::default(),
            vpn_key_path_ids: ShardedMap::default(),
            labeled_index: ShardedMap::default(),
            labeled_bodies: LabeledBodySlab::default(),
            labeled_key_path_ids: ShardedMap::default(),
            rtc_routes: HashMap::default(),
            vpn_keys: VpnKeyVersion::new(),
            vpn_key_log: None,
            second_family: SecondFamilyCounts::default(),
            unicast_key_counts: UnicastKeyCounts::default(),
            #[cfg(test)]
            walk_presizes: 0,
        }
    }

    /// Record recent VPN key-set changes so an older recovery pool built from
    /// this table can be brought current without probing every row.
    #[must_use]
    pub(crate) fn with_vpn_key_log(mut self) -> Self {
        self.vpn_key_log = Some(Box::new(VpnKeyLog {
            base: self.vpn_keys.1,
            entries: Vec::new(),
        }));
        self
    }

    /// One VPN key-set step: `None` clears every key and restarts the log.
    fn vpn_keys_changed(&mut self, change: Option<(VpnRibRouteKey, bool)>) {
        self.vpn_keys.bump();
        if let Some(log) = &mut self.vpn_key_log {
            match change {
                Some(entry) if log.entries.len() < VPN_KEY_LOG_LIMIT => log.entries.push(entry),
                _ => {
                    log.entries.clear();
                    log.base = self.vpn_keys.1;
                }
            }
        }
    }

    /// Clear every VPN key and free the log's storage with the released maps.
    fn vpn_keys_released(&mut self) {
        self.vpn_keys_changed(None);
        if let Some(log) = &mut self.vpn_key_log {
            log.entries = Vec::new();
        }
    }

    #[cfg(test)]
    pub(crate) fn vpn_key_log_capacity(&self) -> Option<usize> {
        self.vpn_key_log.as_ref().map(|log| log.entries.capacity())
    }

    /// Every VPN key-set change since `version` of this table, if all are known.
    pub(crate) fn vpn_key_changes_since(
        &self,
        version: VpnKeyVersion,
    ) -> Option<&[(VpnRibRouteKey, bool)]> {
        if version.0 != self.vpn_keys.0 {
            return None;
        }
        if version.1 == self.vpn_keys.1 {
            return Some(&[]);
        }
        let log = self.vpn_key_log.as_deref()?;
        let start = usize::try_from(version.1.checked_sub(log.base)?).ok()?;
        log.entries.get(start..)
    }

    /// Return the peer address this RIB belongs to.
    #[must_use]
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Insert or replace an advertised route.
    pub fn insert(&mut self, route: Route) {
        self.insert_with(route, &mut || {});
    }

    /// Insert or replace an advertised route with checkpoints around index
    /// walks and possible allocation edges.
    pub(crate) fn insert_with(&mut self, route: Route, checkpoint: &mut impl FnMut()) {
        let key = (route.prefix, route.path_id);
        let source = LocalExportSource::from_route(&route);
        self.insert_with_next_hop(route, None, checkpoint);
        self.set_local_export_source(key, source);
    }

    pub(crate) fn insert_with_next_hop(
        &mut self,
        route: Route,
        action: Option<NextHopAction>,
        checkpoint: &mut impl FnMut(),
    ) -> Option<PeerId> {
        self.insert_with_next_hop_and_source(route, action, 0, checkpoint)
    }

    pub(crate) fn insert_with_next_hop_and_source(
        &mut self,
        route: Route,
        action: Option<NextHopAction>,
        received_source_path_id: u32,
        checkpoint: &mut impl FnMut(),
    ) -> Option<PeerId> {
        let received_source = if route.peer != PeerId::LOCAL && route.path_id != 0 {
            received_source_path_id
        } else {
            0
        };
        if let Some(scan) = &mut self.handoff {
            scan.record(route.prefix, None);
        }
        let key = (route.prefix, route.path_id);
        self.next_hop_overrides.remove(&key);
        checkpoint();
        let cell = self.prefix_path_ids.entry_or_default(route.prefix);
        checkpoint();
        let v6 = matches!(key.0, Prefix::V6(_));
        let mut added_key = false;
        let mut replaced_peer = None;
        let handle = match cell.route() {
            Err(_) if *cell == PathCell::VACANT => {
                checkpoint();
                track(&mut self.second_family.unicast, v6, true, false);
                let handle = self.routes.insert(route);
                checkpoint();
                *cell = PathCell::one(handle);
                checkpoint();
                added_key = true;
                handle
            }
            Ok(first) => {
                let first_route = self.routes.get(first).expect(LIVE_ROUTE);
                let (first_id, first_peer) = (first_route.path_id, first_route.peer);
                checkpoint();
                if first_id == key.1 {
                    replaced_peer = Some(first_peer);
                    self.routes.set(first, route);
                    checkpoint();
                    first
                } else {
                    // A second path: the prefix gets a list.
                    track(&mut self.second_family.unicast, v6, true, false);
                    let handle = self.routes.insert(route);
                    checkpoint();
                    let mut ids = PathList::from_buf([(first_id, first), (key.1, handle)]);
                    if key.1 < first_id {
                        ids.swap(0, 1);
                    }
                    *cell = PathCell::list(self.path_lists.insert(ids));
                    checkpoint();
                    added_key = true;
                    handle
                }
            }
            Err(slot) => {
                let ids = self.path_lists.get_mut(slot).expect(LIVE_LIST);
                let position = if ids.last().is_none_or(|(id, _)| *id < key.1) {
                    Err(ids.len())
                } else {
                    ids.binary_search_by(|(id, _)| {
                        checkpoint();
                        id.cmp(&key.1)
                    })
                };
                match position {
                    Ok(position) => {
                        let handle = ids[position].1;
                        replaced_peer = Some(self.routes.get(handle).expect(LIVE_ROUTE).peer);
                        checkpoint();
                        self.routes.set(handle, route);
                        checkpoint();
                        handle
                    }
                    Err(position) => {
                        checkpoint();
                        track(&mut self.second_family.unicast, v6, true, false);
                        let handle = self.routes.insert(route);
                        checkpoint();
                        ids.push((key.1, handle));
                        for index in (position..ids.len() - 1).rev() {
                            checkpoint();
                            ids[index + 1] = ids[index];
                        }
                        ids[position] = (key.1, handle);
                        checkpoint();
                        added_key = true;
                        handle
                    }
                }
            }
        };
        if added_key {
            self.track_unicast_key(&key.0, true);
        }
        let is_self = matches!(action, Some(NextHopAction::Self_));
        self.set_self_next_hop(handle, is_self);
        self.set_received_source_path_id(handle, received_source);
        if let Some(action) = action.filter(|_| !is_self) {
            checkpoint();
            self.next_hop_overrides.insert(key, action);
            checkpoint();
        }
        replaced_peer
    }

    pub(crate) fn has_local_export_sources(&self) -> bool {
        !self.local_export_sources.is_empty()
    }

    /// Every admitted key's original local provenance.
    pub(crate) fn local_export_sources(
        &self,
    ) -> impl ExactSizeIterator<Item = (&(Prefix, u32), &LocalExportSource)> {
        self.local_export_sources.iter()
    }

    pub(crate) fn local_export_source(
        &self,
        prefix: &Prefix,
        path_id: u32,
    ) -> Option<LocalExportSource> {
        self.local_export_sources.get(&(*prefix, path_id)).copied()
    }

    /// The outbound path ID of a frozen admission: the local injection with
    /// `source_path_id`, admitted as ordinary (not deferral-exempt). An
    /// exempt admission is never frozen; selection deferral lets its
    /// withdrawal or replacement go out.
    pub(crate) fn frozen_local_outbound_path_id(
        &self,
        prefix: &Prefix,
        source_path_id: u32,
    ) -> Option<u32> {
        self.path_ids_for_prefix(prefix)
            .into_iter()
            .find(|&path_id| {
                self.local_export_source(prefix, path_id)
                    .is_some_and(|source| {
                        source.path_id == source_path_id && !source.deferral_exempt
                    })
            })
    }

    /// A paced policy group records specific actions in an ordered table. One
    /// insert into a growing hash shard can rehash thousands of route keys.
    /// If the policy can set next-hop self, grow slot flags alongside routes:
    /// the first matching route might be the last row of a large inventory.
    pub(crate) fn prepare_first_group_next_hops(&mut self, chain: &rustbgpd_policy::PolicyChain) {
        use rustbgpd_policy::ir::TermAction;

        debug_assert_eq!(self.routes.slot_count(), 0);
        self.next_hop_overrides = RouteRows::Ordered(BTreeMap::new());
        let sets_self = |term: &rustbgpd_policy::ir::Term| {
            matches!(&term.action, TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods)
                if matches!(mods.set_next_hop, Some(NextHopAction::Self_)))
        };
        if chain
            .compiled()
            .policies
            .iter()
            .flat_map(|policy| &policy.terms)
            .any(|term| term.any_term(&sets_self))
        {
            self.self_next_hop.push(false);
        }
    }

    /// The handoff visits each initial slot once and then at most one
    /// repair budget of new keys. Reserve flags only, not route bodies.
    pub(crate) fn prepare_handoff_next_hops(
        &mut self,
        chain: &rustbgpd_policy::PolicyChain,
        max_slots: usize,
    ) {
        self.prepare_first_group_next_hops(chain);
        if !self.self_next_hop.is_empty() {
            self.self_next_hop.reserve_exact(max_slots);
        }
    }

    /// A new private unicast row can grow the first segment geometrically
    /// until one page is full. Reserve the rest before a later growth could
    /// relocate more than one page of initialized route bodies.
    pub(crate) fn prepare_first_group_insert(&mut self) {
        if !self.self_next_hop.is_empty()
            && self.self_next_hop.len() == self.routes.slot_count()
            && self.routes.len() == self.routes.slot_count()
        {
            #[cfg(test)]
            if self.self_next_hop.len() == self.self_next_hop.capacity() {
                crate::manager::grouped_move_work::count(
                    "next-hop flag relocation",
                    self.self_next_hop.len(),
                );
            }
            self.self_next_hop.push(false);
        }
        if self.routes.slot_count() == REGISTRATION_PAGE_SIZE
            && self.routes.len() == REGISTRATION_PAGE_SIZE
        {
            self.routes
                .reserve_with(SEGMENT - REGISTRATION_PAGE_SIZE, &mut || {});
        }
    }

    /// Called only when a private first-group page is about to commit local
    /// injection provenance. Network-only groups keep the inline empty map.
    pub(crate) fn prepare_first_group_local_sources(&mut self) {
        if let RouteRows::Hashed(table) = &self.local_export_sources.own {
            assert!(
                table.is_empty(),
                "select the index before the first local row"
            );
            self.local_export_sources.own = RouteRows::Ordered(BTreeMap::new());
        }
    }

    #[cfg(test)]
    pub(crate) fn uses_ordered_local_sources(&self) -> bool {
        matches!(self.local_export_sources.own, RouteRows::Ordered(_))
    }

    /// Adjust the admitted host-key count of one unicast key that entered or
    /// left `routes`. A replacement of the same key is not a change.
    fn track_unicast_key(&mut self, prefix: &Prefix, added: bool) {
        if !is_unicast_host(prefix) {
            return;
        }
        let slot = unicast_slot(prefix);
        let count = &mut self.unicast_key_counts.hosts[slot];
        if added {
            *count += 1;
        } else {
            *count -= 1;
        }
    }

    /// Adjust the local-provenance counts of one key that entered or left
    /// `local_export_sources`.
    fn track_local_key(&mut self, prefix: &Prefix, added: bool) {
        let slot = unicast_slot(prefix);
        let counts = &mut self.unicast_key_counts;
        if added {
            counts.local[slot] += 1;
            counts.local_hosts[slot] += usize::from(is_unicast_host(prefix));
        } else {
            counts.local[slot] -= 1;
            counts.local_hosts[slot] -= usize::from(is_unicast_host(prefix));
        }
    }

    pub(crate) fn set_local_export_source(
        &mut self,
        key: (Prefix, u32),
        source: Option<LocalExportSource>,
    ) {
        if self.local_export_sources.set(key, source) {
            self.track_local_key(&key.0, source.is_some());
        }
    }

    /// Give a grouped client the local provenance its whole cohort has after
    /// a shared policy move, in place of the one it had.
    pub(crate) fn share_local_export_sources(&mut self, shared: Option<Arc<SharedLocalSources>>) {
        [
            self.unicast_key_counts.local,
            self.unicast_key_counts.local_hosts,
        ] = shared.as_ref().map_or([[0; 2]; 2], |shared| shared.counts);
        self.local_export_sources.share(shared);
    }

    fn set_self_next_hop(&mut self, handle: u32, is_self: bool) {
        let slot = handle as usize;
        if is_self && self.self_next_hop.len() <= slot {
            #[cfg(test)]
            crate::manager::grouped_move_work::count(
                "next-hop flag initialization",
                self.routes.slot_count() - self.self_next_hop.len(),
            );
            self.self_next_hop.resize(self.routes.slot_count(), false);
        }
        if let Some(flag) = self.self_next_hop.get_mut(slot)
            && *flag != is_self
        {
            *flag = is_self;
            if is_self {
                self.self_next_hop_count += 1;
            } else {
                self.self_next_hop_count -= 1;
            }
        }
    }

    fn set_received_source_path_id(&mut self, handle: u32, source: u32) {
        let slot = handle as usize;
        if source != 0 && self.received_source_path_ids.len() <= slot {
            // Grow only through the segment holding this slot, not to the
            // slab's high-water mark, so a late non-zero ID does not
            // initialize every slot in the table.
            let segment_end = (slot / SEGMENT + 1) * SEGMENT;
            self.received_source_path_ids
                .resize(segment_end.min(self.routes.slot_count()), 0);
        }
        if let Some(entry) = self.received_source_path_ids.get_mut(slot) {
            *entry = source;
        }
    }

    pub(crate) fn received_export_source(&self, prefix: &Prefix, path_id: u32) -> u32 {
        if self.received_source_path_ids.is_empty() {
            return 0;
        }
        self.handle(prefix, path_id)
            .and_then(|handle| self.received_source_path_ids.get(handle as usize).copied())
            .unwrap_or(0)
    }

    /// Routes carrying an explicit next-hop action, `Self_` included.
    pub(crate) fn next_hop_override_count(&self) -> usize {
        self.self_next_hop_count + self.next_hop_overrides.len()
    }

    pub(crate) fn has_next_hop_overrides(&self) -> bool {
        self.self_next_hop_count != 0 || !self.next_hop_overrides.is_empty()
    }

    pub(crate) fn next_hop_override(
        &self,
        prefix: &Prefix,
        path_id: u32,
    ) -> Option<&NextHopAction> {
        let handle = (self.self_next_hop_count != 0)
            .then(|| self.handle(prefix, path_id))
            .flatten();
        self.next_hop_override_with_handle(prefix, path_id, handle)
    }

    /// Look up the next-hop override using an already-resolved route handle,
    /// avoiding a second prefix-trie lookup when `self_next_hop_count != 0`.
    pub(crate) fn next_hop_override_with_handle(
        &self,
        prefix: &Prefix,
        path_id: u32,
        handle: Option<u32>,
    ) -> Option<&NextHopAction> {
        static SELF_ACTION: NextHopAction = NextHopAction::Self_;
        if self.self_next_hop_count != 0
            && handle.is_some_and(|handle| self.self_next_hop.get(handle as usize) == Some(&true))
        {
            return Some(&SELF_ACTION);
        }
        self.next_hop_overrides.get(&(*prefix, path_id))
    }

    /// Withdraw a route by prefix and path ID. Returns `true` if it existed.
    pub fn withdraw(&mut self, prefix: &Prefix, path_id: u32) -> bool {
        self.withdraw_with(prefix, path_id, &mut || {})
    }

    /// Withdraw a route by prefix and path ID, returning the removed route's
    /// source peer if it existed.
    pub(crate) fn withdraw_returning_peer(
        &mut self,
        prefix: &Prefix,
        path_id: u32,
    ) -> Option<PeerId> {
        self.withdraw_with_peer(prefix, path_id, &mut || {})
    }

    /// Remove one physical slot of an abandoned, unpublished single-best table.
    /// Removing each trie key prunes its path before the empty trie is dropped.
    pub(crate) fn retire_first_group_slot(&mut self) -> Option<(PeerId, Prefix)> {
        let route = self.routes.pop_retiring_slot()?;
        let (prefix, path_id) = (route.prefix, route.path_id);
        let cell = self.prefix_path_ids.remove(&prefix).expect("indexed route");
        let handle = cell.route().expect("a first-group table is single-best");
        self.set_local_export_source((prefix, path_id), None);
        self.next_hop_overrides.remove(&(prefix, path_id));
        self.set_self_next_hop(handle, false);
        self.set_received_source_path_id(handle, 0);
        track(
            &mut self.second_family.unicast,
            matches!(prefix, Prefix::V6(_)),
            false,
            true,
        );
        self.track_unicast_key(&prefix, false);
        Some((route.peer, prefix))
    }

    pub(crate) fn first_group_retirement_finished(&self) -> bool {
        self.routes.retirement_finished()
    }

    /// Withdraw a route with checkpoints around index walks and retired values.
    pub(crate) fn withdraw_with(
        &mut self,
        prefix: &Prefix,
        path_id: u32,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        self.withdraw_with_peer(prefix, path_id, checkpoint)
            .is_some()
    }

    fn withdraw_with_peer(
        &mut self,
        prefix: &Prefix,
        path_id: u32,
        checkpoint: &mut impl FnMut(),
    ) -> Option<PeerId> {
        let cell = self.prefix_path_ids.get_mut(prefix)?;
        checkpoint();
        // A cell still holding the creation value decodes as a list here;
        // only a panic inside an insert can leave one.
        let (handle, remove_prefix) = match cell.route() {
            Ok(handle) => {
                checkpoint();
                if self.routes.get(handle).expect(LIVE_ROUTE).path_id != path_id {
                    return None;
                }
                checkpoint();
                (handle, true)
            }
            Err(slot) => {
                let ids = self.path_lists.get_mut(slot).expect(LIVE_LIST);
                let Ok(pos) = ids.binary_search_by(|(id, _)| {
                    checkpoint();
                    id.cmp(&path_id)
                }) else {
                    return None;
                };
                let handle = ids[pos].1;
                for index in pos..ids.len() - 1 {
                    checkpoint();
                    ids[index] = ids[index + 1];
                }
                checkpoint();
                let _ = ids.pop();
                checkpoint();
                if let [(_, last)] = ids[..] {
                    // One path left: the cell names its route again.
                    *cell = PathCell::one(last);
                    checkpoint();
                    drop(self.path_lists.remove(slot));
                    checkpoint();
                }
                (handle, false)
            }
        };
        if remove_prefix {
            checkpoint();
            let retired = self.prefix_path_ids.remove(prefix);
            debug_assert!(retired.is_some(), "withdrawn prefix must still be present");
            checkpoint();
        }
        checkpoint();
        self.next_hop_overrides.remove(&(*prefix, path_id));
        self.set_local_export_source((*prefix, path_id), None);
        self.set_self_next_hop(handle, false);
        self.set_received_source_path_id(handle, 0);
        if let Some(scan) = &mut self.handoff {
            scan.record(*prefix, None);
        }
        let retired = self.routes.remove(handle);
        let removed_peer = retired.as_ref().map(|route| route.peer);
        let removed = removed_peer.is_some();
        track(
            &mut self.second_family.unicast,
            matches!(prefix, Prefix::V6(_)),
            false,
            removed,
        );
        if removed {
            self.track_unicast_key(prefix, false);
        }
        drop(retired);
        checkpoint();
        removed_peer
    }

    fn lookup_cell(&self, prefix: &Prefix) -> Option<&PathCell> {
        #[cfg(test)]
        crate::manager::record_work("adj_rib_out_prefix_lookup", 1);
        self.prefix_path_ids.get(prefix)
    }

    /// Resolve a `(prefix, path_id)` route and its arena handle in a single
    /// prefix-trie lookup (used for rare non-zero Add-Path residue paths).
    pub(crate) fn lookup_route_and_handle(
        &self,
        prefix: &Prefix,
        path_id: u32,
    ) -> (Option<&Route>, Option<u32>) {
        let handle = self.handle(prefix, path_id);
        let route = handle.and_then(|h| self.routes.get(h));
        (route, handle)
    }

    /// Resolve a prefix's single-best (`path_id = 0`) route and all advertised
    /// path IDs in a single prefix-trie lookup.
    pub(crate) fn lookup_prefix(&self, prefix: &Prefix) -> PrefixLookup<'_> {
        let mut path_ids = SmallVec::new();
        let Some(cell) = self.lookup_cell(prefix) else {
            return PrefixLookup {
                handle: None,
                route: None,
                path_ids,
            };
        };
        match cell.route() {
            Ok(handle) => {
                let Some(route) = self.routes.get(handle) else {
                    return PrefixLookup {
                        handle: None,
                        route: None,
                        path_ids,
                    };
                };
                path_ids.push(route.path_id);
                if route.path_id == 0 {
                    PrefixLookup {
                        handle: Some(handle),
                        route: Some(route),
                        path_ids,
                    }
                } else {
                    PrefixLookup {
                        handle: None,
                        route: None,
                        path_ids,
                    }
                }
            }
            Err(slot) => {
                let mut zero_handle = None;
                let mut zero_route = None;
                for &(id, handle) in self.path_lists.get(slot).into_iter().flatten() {
                    path_ids.push(id);
                    if id == 0 {
                        zero_handle = Some(handle);
                        zero_route = self.routes.get(handle);
                    }
                }
                PrefixLookup {
                    handle: zero_handle,
                    route: zero_route,
                    path_ids,
                }
            }
        }
    }

    /// Look up a route by prefix and path ID.
    #[must_use]
    pub fn get(&self, prefix: &Prefix, path_id: u32) -> Option<&Route> {
        self.routes.get(self.handle(prefix, path_id)?)
    }

    /// The current table-local slab slot. A withdrawal makes the slot reusable.
    pub(crate) fn handle(&self, prefix: &Prefix, path_id: u32) -> Option<u32> {
        match self.lookup_cell(prefix)?.route() {
            Ok(handle) => (self.routes.get(handle)?.path_id == path_id).then_some(handle),
            Err(slot) => {
                let ids = self.path_lists.get(slot)?;
                let position = ids.binary_search_by_key(&path_id, |(id, _)| *id).ok()?;
                Some(ids[position].1)
            }
        }
    }

    /// The route handles a prefix's cell names, in path-ID order.
    fn handles(&self, cell: PathCell) -> impl Iterator<Item = u32> + use<'_> {
        let (one, ids) = match cell.route() {
            Ok(handle) => (Some(handle), None),
            Err(slot) => (None, self.path_lists.get(slot)),
        };
        let listed = ids.into_iter().flatten().map(|&(_, handle)| handle);
        one.into_iter().chain(listed)
    }

    /// Iterate over all advertised routes.
    pub fn iter(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter()
    }

    /// Slab handles and routes in (prefix, path ID) order for the sorted recovery universe.
    pub(crate) fn iter_unicast_in_key_order(&self) -> impl Iterator<Item = (u32, &Route)> {
        self.prefix_path_ids
            .iter_from(None)
            .flat_map(|(_, cell)| self.handles(*cell))
            .filter_map(|handle| self.routes.get(handle).map(|route| (handle, route)))
    }

    /// Unicast slab slots (occupied + vacant). Handles are stable while a
    /// route stays staged, so a walk over `0..unicast_slot_count()` that
    /// resumes across mutations visits every untouched route exactly once,
    /// in [`Self::iter`] order.
    pub(crate) fn unicast_slot_count(&self) -> usize {
        self.routes.slot_count()
    }

    /// The unicast route in one slab slot, `None` for a vacant slot.
    pub(crate) fn unicast_slot(&self, slot: usize) -> Option<&Route> {
        #[cfg(test)]
        crate::test_support::VISITED_SLAB_SLOTS.with(|n| n.set(n.get() + 1));
        self.routes.get(u32::try_from(slot).ok()?)
    }

    /// Iterate unicast routes in route-query identity order, beginning at
    /// the cursor prefix and excluding identities at or before `after`.
    ///
    /// The existing prefix trie is the persistent ordered index. Sorting a
    /// cloned per-prefix `SmallVec` is needed here because an Adj-RIB-Out can
    /// carry Add-Path rows sourced by different peers; identity order is
    /// `(prefix, source peer, path_id)`, not insertion order.
    pub fn iter_ordered_from(&self, after: Option<RouteQueryKey>) -> impl Iterator<Item = &Route> {
        self.iter_ordered_family_from(after, None)
    }

    pub(crate) fn iter_ordered_family_from(
        &self,
        after: Option<RouteQueryKey>,
        family: Option<Afi>,
    ) -> impl Iterator<Item = &Route> {
        let routes = &self.routes;
        self.prefix_path_ids
            .iter_from(crate::update::route_query_start_prefix(after, family))
            .flat_map(move |(_, cell)| {
                let mut ordered: SmallVec<[u32; 2]> = self.handles(*cell).collect();
                ordered.sort_unstable_by_key(|handle| routes.get(*handle).map(route_query_key));
                ordered
                    .into_iter()
                    .filter_map(move |handle| routes.get(handle))
            })
            .filter(move |route| after.is_none_or(|cursor| route_query_key(route) > cursor))
    }

    /// Restrict a query's input before evaluating its residual row predicate.
    pub(crate) fn iter_query_prefix(&self, prefix: Option<Prefix>) -> impl Iterator<Item = &Route> {
        self.iter()
            .take(if prefix.is_none() { usize::MAX } else { 0 })
            .chain(
                prefix
                    .into_iter()
                    .flat_map(|prefix| self.iter_prefix(&prefix)),
            )
    }

    /// Iterate over all routes for a given prefix (all path IDs).
    pub fn iter_prefix(&self, prefix: &Prefix) -> impl Iterator<Item = &Route> + use<'_> {
        let routes = &self.routes;
        self.prefix_path_ids
            .get(prefix)
            .into_iter()
            .flat_map(move |cell| self.handles(*cell))
            .filter_map(move |handle| routes.get(handle))
    }

    /// Iterate over all routes for `prefix` alongside any recorded inbound
    /// Add-Path source path ID (`0` when inbound ID is 0 or not recorded).
    pub(crate) fn iter_prefix_with_received_source(
        &self,
        prefix: &Prefix,
    ) -> impl Iterator<Item = (&Route, u32)> + use<'_> {
        let routes = &self.routes;
        let sources = &self.received_source_path_ids;
        self.prefix_path_ids
            .get(prefix)
            .into_iter()
            .flat_map(move |cell| self.handles(*cell))
            .filter_map(move |handle| {
                let route = routes.get(handle)?;
                let source = sources.get(handle as usize).copied().unwrap_or(0);
                Some((route, source))
            })
    }

    /// Return the number of DISTINCT unicast prefixes advertised in one
    /// address family, independent of how many Add-Path identities carry
    /// each prefix. [`Self::len`] counts route identities instead.
    pub(crate) fn unicast_prefix_count(&self, afi: Afi) -> usize {
        self.prefix_path_ids.family_len(afi)
    }

    /// The distinct unicast prefixes advertised in one address family.
    pub(crate) fn unicast_prefixes(&self, afi: Afi) -> impl Iterator<Item = Prefix> {
        self.prefix_path_ids
            .iter_from(crate::update::route_query_start_prefix(None, Some(afi)))
            .map(|(prefix, _)| prefix)
            .take_while(move |prefix| afi_slot(afi) == Some(unicast_slot(prefix)))
    }

    /// The distinct unicast prefixes strictly after `after`, in
    /// [`Prefix`] order. The cursor's own prefix may be gone.
    pub(crate) fn unicast_prefixes_after(
        &self,
        after: Option<Prefix>,
    ) -> impl Iterator<Item = Prefix> {
        self.prefix_path_ids
            .iter_after(after)
            .map(|(prefix, _)| prefix)
    }

    /// Return the number of admitted unicast host keys (`/32` or `/128`) in
    /// one address family, independent of prefix count and path rank. O(1).
    pub(crate) fn unicast_host_key_count(&self, afi: Afi) -> usize {
        afi_slot(afi).map_or(0, |slot| self.unicast_key_counts.hosts[slot])
    }

    /// Return the number of local admission provenance keys in one address
    /// family, whatever their length. O(1): no provenance scan.
    pub(crate) fn local_unicast_key_count(&self, afi: Afi) -> usize {
        afi_slot(afi).map_or(0, |slot| self.unicast_key_counts.local[slot])
    }

    /// Return the number of local admission provenance keys that are host
    /// prefixes in one address family. O(1): no provenance scan.
    pub(crate) fn local_unicast_host_key_count(&self, afi: Afi) -> usize {
        afi_slot(afi).map_or(0, |slot| self.unicast_key_counts.local_hosts[slot])
    }

    /// Unicast v4/v6 and VPN v4/v6 path counts, then unicast v4/v6 prefix and
    /// host-key counts: the manager's admitted receipt for a writer whose
    /// whole wire is this table. O(1).
    pub(crate) fn admitted_counts(&self) -> [usize; 8] {
        let lens = self.family_lens();
        [
            lens.unicast[0],
            lens.unicast[1],
            lens.vpn[0],
            lens.vpn[1],
            self.unicast_prefix_count(Afi::Ipv4),
            self.unicast_prefix_count(Afi::Ipv6),
            self.unicast_host_key_count(Afi::Ipv4),
            self.unicast_host_key_count(Afi::Ipv6),
        ]
    }

    /// Return all path IDs currently advertised for a given prefix.
    #[must_use]
    pub fn path_ids_for_prefix(&self, prefix: &Prefix) -> SmallVec<[u32; 1]> {
        let mut path_ids = SmallVec::new();
        match self.lookup_cell(prefix).map(|cell| cell.route()) {
            Some(Ok(handle)) => path_ids.extend(self.routes.get(handle).map(|route| route.path_id)),
            Some(Err(slot)) => {
                let ids = self.path_lists.get(slot).into_iter().flatten();
                path_ids.extend(ids.map(|&(id, _)| id));
            }
            None => {}
        }
        path_ids
    }

    /// Remove only the unicast routes and their secondary prefix index,
    /// leaving every other family untouched. This keeps the backing
    /// allocations for callers that expect the unicast table to refill.
    /// Use [`Self::release_unicast`] when ownership moves to an update group.
    pub fn clear_unicast(&mut self) {
        self.handoff = None;
        self.second_family.unicast = 0;
        self.unicast_key_counts = UnicastKeyCounts::default();
        self.routes.clear();
        self.next_hop_overrides.clear();
        self.local_export_sources.clear();
        self.self_next_hop.clear();
        self.self_next_hop_count = 0;
        self.received_source_path_ids.clear();
        self.prefix_path_ids.clear();
        self.path_lists.clear();
    }

    /// Remove only the unicast routes and their secondary prefix index,
    /// releasing their backing allocations while leaving every other family
    /// untouched.
    ///
    /// Unlike [`Self::clear_unicast`], this is used when a peer moves onto the
    /// update-group path and its unicast state becomes group-owned. Returning
    /// to the private path grows the empty table again, so repeated membership
    /// flaps deliberately trade reallocation for lower grouped steady-state
    /// memory.
    pub fn release_unicast(&mut self) {
        self.handoff = None;
        self.second_family.unicast = 0;
        self.unicast_key_counts = UnicastKeyCounts::default();
        self.routes = RouteSlab::default();
        self.next_hop_overrides = RouteRows::default();
        self.local_export_sources = LocalSources::default();
        self.self_next_hop = Vec::new();
        self.self_next_hop_count = 0;
        self.received_source_path_ids = Vec::new();
        self.prefix_path_ids = FamilyPrefixMap::default();
        self.path_lists = RouteSlab::default();
    }

    /// Retire and release unicast bodies for group transfer. Local admission
    /// provenance stays with this receiver across the ownership change.
    pub(crate) fn release_unicast_with(&mut self, checkpoint: &mut impl FnMut()) {
        self.handoff = None;
        self.second_family.unicast = 0;
        // Local admission provenance stays with this receiver, so only the
        // admitted-body counts reset here.
        self.unicast_key_counts.hosts = [0; 2];
        self.routes.release_with(checkpoint);
        self.next_hop_overrides.release_with(checkpoint);
        self.self_next_hop = Vec::new();
        self.self_next_hop_count = 0;
        self.received_source_path_ids = Vec::new();
        self.prefix_path_ids.release_with(checkpoint);
        self.path_lists.release_with(checkpoint);
    }

    /// Reserve the unicast route slab for a known outbound batch.
    pub(crate) fn reserve_unicast_with(
        &mut self,
        additional: usize,
        checkpoint: &mut impl FnMut(),
    ) {
        self.routes.reserve_with(additional, checkpoint);
    }

    /// Release unused unicast route-slab tail capacity while preserving
    /// logical slot indices, route handles, occupancy, the free list, the
    /// prefix index, and every non-unicast family.
    pub fn shrink_unicast_to_fit(&mut self) {
        self.routes.shrink_to_fit();
    }

    /// Remove only the VPN routes and their secondary key index, leaving
    /// every other family untouched. This keeps the backing allocations for
    /// callers that expect the VPN table to refill. Use [`Self::release_vpn`]
    /// when ownership moves to an update group.
    pub fn clear_vpn(&mut self) {
        self.second_family.vpn = 0;
        self.vpn_keys_changed(None);
        self.vpn_routes.clear();
        self.vpn_bodies.clear();
        self.vpn_key_path_ids.clear();
    }

    /// Remove only the VPN routes and their secondary key index, releasing
    /// their backing allocations while leaving every other family untouched.
    pub fn release_vpn(&mut self) {
        self.second_family.vpn = 0;
        self.vpn_keys_released();
        self.vpn_routes = RouteIndex::default();
        self.vpn_bodies = RouteSlab::default();
        self.vpn_key_path_ids = ShardedMap::default();
    }

    /// Retire and release VPN state while leaving every other family intact.
    pub(crate) fn release_vpn_with(&mut self, checkpoint: &mut impl FnMut()) {
        self.second_family.vpn = 0;
        self.vpn_keys_released();
        release_sharded_map(&mut self.vpn_routes, checkpoint);
        self.vpn_bodies.release_with(checkpoint);
        release_sharded_map(&mut self.vpn_key_path_ids, checkpoint);
    }

    /// Release actual private EVPN state after complete group admission.
    pub(crate) fn release_evpn_with(&mut self, checkpoint: &mut impl FnMut()) {
        release_sharded_map(&mut self.evpn_index, checkpoint);
        self.evpn_bodies.release_with(checkpoint);
    }

    /// Reserve both VPN advertised-route indexes for a known outbound batch.
    /// Each index counts its own missing keys, which hash to different shards.
    pub(crate) fn reserve_vpn_with<'a>(
        &mut self,
        routes: impl IntoIterator<Item = &'a VpnRibRoute> + Clone,
        checkpoint: &mut impl FnMut(),
    ) {
        let keys = routes.clone().into_iter().map(VpnRibRoute::key);
        self.vpn_routes
            .reserve_routes_with(&mut self.vpn_bodies, keys, checkpoint);
        let nlri_keys = routes.into_iter().map(|route| route.nlri.key());
        self.vpn_key_path_ids.reserve_with(nlri_keys, checkpoint);
    }

    /// Reserve both VPN indexes for `rows` more routes under `keys` more
    /// RD/prefix keys, none of them known yet.
    pub(crate) fn reserve_vpn_count_with(
        &mut self,
        rows: usize,
        keys: usize,
        checkpoint: &mut impl FnMut(),
    ) {
        self.vpn_routes.reserve_count_with(rows, checkpoint);
        self.vpn_bodies.reserve_with(rows, checkpoint);
        self.vpn_key_path_ids.reserve_count_with(keys, checkpoint);
    }

    /// Distinct RD/prefix keys advertised to this peer.
    pub(crate) fn vpn_key_len(&self) -> usize {
        self.vpn_key_path_ids.len()
    }

    #[cfg(test)]
    pub(crate) fn vpn_shard_count(&self) -> usize {
        self.vpn_routes.shards().len()
    }

    #[cfg(test)]
    pub(crate) fn bench_vpn_capacities(&self) -> (usize, usize) {
        (
            self.vpn_routes.allocated_capacity(),
            self.vpn_key_path_ids.allocated_capacity(),
        )
    }

    /// Remove every advertised route — unicast, `FlowSpec`, EVPN, BGP-LS,
    /// VPN, labeled-unicast, and RTC — and the secondary prefix index.
    pub fn clear(&mut self) {
        self.handoff = None;
        self.second_family = SecondFamilyCounts::default();
        self.unicast_key_counts = UnicastKeyCounts::default();
        self.routes.clear();
        self.next_hop_overrides.clear();
        self.local_export_sources.clear();
        self.self_next_hop.clear();
        self.self_next_hop_count = 0;
        self.received_source_path_ids.clear();
        self.prefix_path_ids.clear();
        self.path_lists.clear();
        self.flowspec_routes.clear();
        self.evpn_index.clear();
        self.evpn_bodies.clear();
        self.bgpls_routes.clear();
        self.vpn_keys_changed(None);
        self.vpn_routes.clear();
        self.vpn_bodies.clear();
        self.vpn_key_path_ids.clear();
        self.labeled_index.clear();
        self.labeled_bodies.clear();
        self.labeled_key_path_ids.clear();
        self.rtc_routes.clear();
    }

    /// Retire every advertised family before dropping the table. Release
    /// slab segments here so the final drop cannot free them all at once.
    pub(crate) fn retire_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        self.handoff = None;
        self.second_family = SecondFamilyCounts::default();
        self.unicast_key_counts = UnicastKeyCounts::default();
        self.routes.release_with(checkpoint);
        self.next_hop_overrides.retire_with(checkpoint);
        self.local_export_sources.retire_with(checkpoint);
        self.self_next_hop.clear();
        self.self_next_hop_count = 0;
        self.received_source_path_ids.clear();
        self.prefix_path_ids.retire_with(checkpoint);
        self.path_lists.release_with(checkpoint);
        retire_hash_map(&mut self.flowspec_routes, checkpoint);
        // Index entry, then slab slot: an EVPN row reports `Progress` from
        // both, as a unicast row does from its slab and its prefix index.
        // The instrumented build's count of productive callbacks is a
        // lower bound on retired rows (at least one per row) that no
        // consumer compares for equality; it is not a row count.
        retire_sharded_map(&mut self.evpn_index, checkpoint);
        self.evpn_bodies.release_with(checkpoint);
        retire_hash_map(&mut self.bgpls_routes, checkpoint);
        self.vpn_keys_released();
        retire_sharded_map(&mut self.vpn_routes, checkpoint);
        self.vpn_bodies.release_with(checkpoint);
        retire_sharded_map(&mut self.vpn_key_path_ids, checkpoint);
        retire_sharded_map_values(&mut self.labeled_index, checkpoint, |(_key, handle), _| {
            let live = self.labeled_bodies.discard(handle);
            debug_assert!(live, "labeled index names a live slot");
        });
        self.labeled_bodies.retire_directory(checkpoint);
        retire_sharded_map(&mut self.labeled_key_path_ids, checkpoint);
        retire_hash_map(&mut self.rtc_routes, checkpoint);
    }

    /// Return the number of advertised routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Advertised routes per family pair (see [`FamilyLens`]), O(1) from
    /// maintained counts. Private-table truth only; update-group members
    /// publish their synthesized per-family counts instead.
    #[must_use]
    pub fn family_lens(&self) -> FamilyLens {
        let second = self.second_family;
        FamilyLens {
            unicast: split(self.routes.len(), second.unicast),
            flowspec: split(
                self.flowspec_routes.len() - second.flowspec_vpn[0] - second.flowspec_vpn[1],
                second.flowspec,
            ),
            flowspec_vpn: second.flowspec_vpn,
            vpn: split(self.vpn_len(), second.vpn),
            labeled: split(self.labeled_bodies.len(), second.labeled),
            bgpls: split(self.bgpls_routes.len(), second.bgpls),
        }
    }

    /// Return the backing capacity of the unicast route map.
    ///
    /// Exposed only to benchmark / memory-profile harnesses so they can
    /// distinguish route-count growth from hash-table capacity cliffs.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn bench_route_capacity(&self) -> usize {
        self.routes.capacity()
    }

    /// Return live unicast routes, raw slab slots (including holes), and
    /// slab capacity for replacement-shape instrumentation.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub(crate) fn bench_unicast_storage_shape(&self) -> (usize, usize, usize) {
        (
            self.routes.len(),
            self.routes.slot_count(),
            self.routes.capacity(),
        )
    }

    /// Backing capacities of the three growable unicast stores: route slab
    /// slots, prefix-trie bytes and `Self_` flag slots. Capacity-change
    /// witnesses diff two readings around one write.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub(crate) fn bench_unicast_capacities(&self) -> [usize; 3] {
        [
            self.routes.capacity(),
            self.prefix_path_ids.mem_size(),
            self.self_next_hop.capacity(),
        ]
    }

    /// Return the number of exact prefixes in the secondary unicast index.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn bench_prefix_index_len(&self) -> usize {
        self.prefix_path_ids.len()
    }

    /// Return the prefix trie's structural memory, excluding stored values'
    /// own heap allocations.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn bench_prefix_index_mem_size(&self) -> usize {
        self.prefix_path_ids.mem_size()
    }

    /// Return `true` if no routes are advertised.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Return `true` if no route of any family is advertised.
    #[must_use]
    pub fn is_empty_all_families(&self) -> bool {
        self.is_empty()
            && self.flowspec_routes.is_empty()
            && self.evpn_bodies.is_empty()
            && self.bgpls_routes.is_empty()
            && self.vpn_len() == 0
            && self.labeled_len() == 0
            && self.rtc_len() == 0
    }

    // --- FlowSpec methods ---

    /// Reserve the `FlowSpec` advertised-route map for a known outbound batch.
    pub(crate) fn reserve_flowspec_with(
        &mut self,
        additional: usize,
        checkpoint: &mut impl FnMut(),
    ) {
        reserve_hash_map(&mut self.flowspec_routes, additional, checkpoint);
    }

    /// Insert or replace an advertised `FlowSpec` route.
    pub fn insert_flowspec(&mut self, route: FlowSpecRoute) {
        self.replace_flowspec(route);
    }

    /// The displaced rule may still be at a GR helper if the writer drops.
    pub(crate) fn replace_flowspec(&mut self, route: FlowSpecRoute) -> Option<FlowSpecRoute> {
        let (v6, vpn) = (route.afi == Afi::Ipv6, route.rd.is_some());
        let old = self.flowspec_routes.insert(route.selection_key(), route);
        let added = old.is_none();
        track(&mut self.second_family.flowspec, v6 && !vpn, added, false);
        track(
            &mut self.second_family.flowspec_vpn[usize::from(v6)],
            vpn,
            added,
            false,
        );
        old
    }

    /// Remove a `FlowSpec` route by rule. Returns `true` if it existed.
    pub fn remove_flowspec(&mut self, key: &FlowSpecKey) -> bool {
        self.take_flowspec_key(key).is_some()
    }

    /// Move the advertised key into a withdrawal without cloning its components.
    pub(crate) fn take_flowspec_key(&mut self, key: &FlowSpecKey) -> Option<FlowSpecKey> {
        let (removed, _) = self.flowspec_routes.remove_entry(key)?;
        track(
            &mut self.second_family.flowspec,
            removed.afi == Afi::Ipv6 && removed.rd.is_none(),
            false,
            true,
        );
        track(
            &mut self.second_family.flowspec_vpn[usize::from(removed.afi == Afi::Ipv6)],
            removed.rd.is_some(),
            false,
            true,
        );
        Some(removed)
    }

    #[cfg(test)]
    pub(crate) fn advertised_flowspec_keys(&self) -> impl Iterator<Item = &FlowSpecKey> {
        self.flowspec_routes.keys()
    }

    /// Look up a `FlowSpec` route by rule.
    #[must_use]
    pub fn get_flowspec(&self, key: &FlowSpecKey) -> Option<&FlowSpecRoute> {
        self.flowspec_routes.get(key)
    }

    /// Iterate over all advertised `FlowSpec` routes.
    pub fn iter_flowspec(&self) -> impl Iterator<Item = &FlowSpecRoute> {
        self.flowspec_routes.values()
    }

    /// Return the number of advertised `FlowSpec` routes.
    #[must_use]
    pub fn flowspec_len(&self) -> usize {
        self.flowspec_routes.len()
    }

    // --- EVPN methods (RFC 7432) ---

    /// Reserve the EVPN index and route slots for a known outbound batch.
    pub(crate) fn reserve_evpn_with(&mut self, additional: usize, checkpoint: &mut impl FnMut()) {
        self.evpn_index.reserve_count_with(additional, checkpoint);
        // Keep the first segment on the same powers of two as single
        // inserts. Later segments are always allocated whole.
        let bodies = &mut self.evpn_bodies;
        let rows = bodies.len() + additional;
        if rows > bodies.slot_count() {
            let slots = if rows < SEGMENT {
                rows.next_power_of_two().max(4)
            } else {
                rows
            };
            bodies.reserve_with(slots - bodies.len(), checkpoint);
        }
    }

    /// Insert or replace an advertised EVPN route.
    ///
    /// # Panics
    ///
    /// Panics if a new route needs a slot beyond the slab's `u32` handle space.
    pub fn insert_evpn(&mut self, route: EvpnRibRoute) {
        self.evpn_index
            .insert_route(&mut self.evpn_bodies, &route.key(), route, |_| ());
    }

    /// Remove an EVPN route by key. Returns `true` if it existed.
    pub fn remove_evpn(&mut self, key: &EvpnRouteKey) -> bool {
        let Some(handle) = self.evpn_index.remove_slot(&self.evpn_bodies, key) else {
            return false;
        };
        let live = self.evpn_bodies.discard(handle);
        debug_assert!(live, "EVPN index names a live slot");
        true
    }

    /// Look up an EVPN route by key.
    #[must_use]
    pub fn get_evpn(&self, key: &EvpnRouteKey) -> Option<&EvpnRibRoute> {
        self.evpn_index
            .lookup(&self.evpn_bodies, key)
            .map(|(_, route)| route)
    }

    /// Iterate over all advertised EVPN routes, in the index's unspecified
    /// hash order: a walk visits live rows only, never slab vacancies.
    pub fn iter_evpn(&self) -> impl Iterator<Item = &EvpnRibRoute> {
        let bodies = &self.evpn_bodies;
        self.evpn_index
            .values()
            .map(|&handle| indexed_body(bodies, handle))
    }

    /// Return the number of advertised EVPN routes.
    #[must_use]
    pub fn evpn_len(&self) -> usize {
        self.evpn_bodies.len()
    }

    /// Allocated capacity of the EVPN index and of the slab's first segment,
    /// the one whose growth copies routes.
    #[cfg(test)]
    pub(crate) fn evpn_capacities(&self) -> (usize, usize) {
        let segments = self.evpn_bodies.segment_capacities();
        (
            self.evpn_index.allocated_capacity(),
            segments.first().copied().unwrap_or(0),
        )
    }

    /// What one EVPN insert can move: each index table's capacity, the
    /// bytes of an index entry, and each slab segment's capacity.
    #[cfg(test)]
    fn evpn_growth_probe(&self) -> EvpnGrowthProbe {
        let tables = self.evpn_index.shards().iter();
        (
            tables.map(crate::fast_hash::Shard::capacity).collect(),
            RouteIndex::ENTRY_BYTES,
            self.evpn_bodies.segment_capacities(),
        )
    }

    // --- BGP-LS methods (ADR-0077 outbound reflection substrate) ---

    /// Reserve the BGP-LS advertised-route map for a known outbound batch.
    pub(crate) fn reserve_bgpls_with(&mut self, additional: usize, checkpoint: &mut impl FnMut()) {
        reserve_hash_map(&mut self.bgpls_routes, additional, checkpoint);
    }

    /// Insert or replace an advertised BGP-LS route.
    pub fn insert_bgpls(&mut self, route: BgpLsRibRoute) {
        let key = route.key();
        let vpn = key.family == BgpLsFamily::LinkStateVpn;
        let added = self.bgpls_routes.insert(key, route).is_none();
        track(&mut self.second_family.bgpls, vpn, added, false);
    }

    /// Remove an advertised BGP-LS route by opaque key. Returns `true` if it existed.
    pub fn remove_bgpls(&mut self, key: &BgpLsRouteKey) -> bool {
        let removed = self.bgpls_routes.remove(key).is_some();
        let vpn = key.family == BgpLsFamily::LinkStateVpn;
        track(&mut self.second_family.bgpls, vpn, false, removed);
        removed
    }

    /// Look up an advertised BGP-LS route by opaque key.
    #[must_use]
    pub fn get_bgpls(&self, key: &BgpLsRouteKey) -> Option<&BgpLsRibRoute> {
        self.bgpls_routes.get(key)
    }

    /// Iterate over all advertised BGP-LS routes.
    pub fn iter_bgpls(&self) -> impl Iterator<Item = &BgpLsRibRoute> {
        self.bgpls_routes.values()
    }

    /// Return the number of advertised BGP-LS routes.
    #[must_use]
    pub fn bgpls_len(&self) -> usize {
        self.bgpls_routes.len()
    }

    // --- VPNv4/VPNv6 methods (ADR-0077 outbound reflection substrate) ---

    /// Insert or replace an advertised VPN route.
    ///
    /// # Panics
    ///
    /// Panics if a new route needs a slot beyond the slab's `u32` handle space.
    pub fn insert_vpn(&mut self, route: VpnRibRoute) {
        self.insert_vpn_with(route, |_| ());
    }

    /// Capture the previous group projection in the insertion probe.
    pub(crate) fn insert_vpn_with<T>(
        &mut self,
        route: VpnRibRoute,
        previous: impl FnOnce(&VpnRibRoute) -> T,
    ) -> Option<T> {
        let key = route.key();
        let old = self
            .vpn_routes
            .insert_route(&mut self.vpn_bodies, &key, route, previous);
        if old.is_none() {
            let v6 = key.afi_safi().0 == Afi::Ipv6;
            track(&mut self.second_family.vpn, v6, true, false);
            self.vpn_keys_changed(Some((key.clone(), true)));
            self.vpn_key_path_ids
                .get_or_default(key.nlri_key)
                .push(key.path_id);
        }
        old
    }

    /// Remove an advertised VPN route by key. Returns `true` if it existed.
    pub fn remove_vpn(&mut self, key: &VpnRibRouteKey) -> bool {
        self.unlink_vpn(key)
            .is_some_and(|handle| self.vpn_bodies.discard(handle))
    }

    /// Move the withdrawn row into the group delta instead of cloning it.
    pub(crate) fn take_vpn(&mut self, key: &VpnRibRouteKey) -> Option<VpnRibRoute> {
        let handle = self.unlink_vpn(key)?;
        self.vpn_bodies.remove(handle)
    }

    fn unlink_vpn(&mut self, key: &VpnRibRouteKey) -> Option<u32> {
        let handle = self.vpn_routes.remove_slot(&self.vpn_bodies, key)?;
        track(
            &mut self.second_family.vpn,
            key.afi_safi().0 == Afi::Ipv6,
            false,
            true,
        );
        self.vpn_keys_changed(Some((key.clone(), false)));
        self.vpn_key_path_ids.remove_if(&key.nlri_key, |ids| {
            if ids.len() == 1 {
                debug_assert_eq!(ids[0], key.path_id);
                return true;
            }
            ids.retain(|id| *id != key.path_id);
            false
        });
        Some(handle)
    }

    /// Return all Add-Path path IDs currently advertised for a VPN RD+prefix
    /// identity (the SAFI 128 analog of [`Self::path_ids_for_prefix`]).
    #[must_use]
    pub fn vpn_path_ids_for_key(&self, key: &rustbgpd_wire::VpnRouteKey) -> &[u32] {
        self.vpn_key_path_ids
            .get(key)
            .map_or(&[], SmallVec::as_slice)
    }

    /// Look up an advertised VPN route by key.
    #[must_use]
    pub fn get_vpn(&self, key: &VpnRibRouteKey) -> Option<&VpnRibRoute> {
        self.vpn_routes
            .lookup(&self.vpn_bodies, key)
            .map(|(_, route)| route)
    }

    /// Iterate over all advertised VPN routes.
    pub fn iter_vpn(&self) -> impl Iterator<Item = &VpnRibRoute> {
        self.vpn_routes.rows(&self.vpn_bodies)
    }

    /// The current VPN key-set version; equal versions hold equal key sets.
    pub(crate) fn vpn_key_version(&self) -> VpnKeyVersion {
        self.vpn_keys
    }

    /// Return the number of advertised VPN routes.
    #[must_use]
    pub fn vpn_len(&self) -> usize {
        self.vpn_bodies.len()
    }

    // --- Labeled-unicast methods (ADR-0077 outbound reflection substrate) ---

    /// Reserve both labeled-unicast advertised-route indexes for a known batch.
    pub(crate) fn reserve_labeled_with(
        &mut self,
        additional: usize,
        checkpoint: &mut impl FnMut(),
    ) {
        self.reserve_labeled_count_with(additional, additional, checkpoint);
    }

    /// Reserve the labeled-unicast indexes and route slab for `rows` more
    /// routes under `keys` more prefixes.
    pub(crate) fn reserve_labeled_count_with(
        &mut self,
        rows: usize,
        keys: usize,
        checkpoint: &mut impl FnMut(),
    ) {
        self.labeled_index.reserve_count_with(rows, checkpoint);
        self.labeled_bodies.reserve_with(rows, checkpoint);
        self.labeled_key_path_ids
            .reserve_count_with(keys, checkpoint);
    }

    /// Distinct prefixes advertised to this peer as labeled unicast.
    pub(crate) fn labeled_key_len(&self) -> usize {
        self.labeled_key_path_ids.len()
    }

    /// Allocated capacity of the labeled route index and the prefix index.
    #[cfg(test)]
    pub(crate) fn labeled_capacities(&self) -> (usize, usize) {
        (
            self.labeled_index.allocated_capacity(),
            self.labeled_key_path_ids.allocated_capacity(),
        )
    }

    /// What one labeled insert can move: route index capacities & entry size,
    /// prefix-path-ID index capacities & entry size, and slab segment capacities.
    #[cfg(test)]
    fn labeled_growth_probe(&self) -> LabeledGrowthProbe {
        (
            self.labeled_index
                .shards()
                .iter()
                .map(crate::fast_hash::Shard::capacity)
                .collect(),
            std::mem::size_of::<(LabeledRibRouteKey, u32)>(),
            self.labeled_key_path_ids
                .shards()
                .iter()
                .map(crate::fast_hash::Shard::capacity)
                .collect(),
            std::mem::size_of::<(Prefix, SmallVec<[u32; 1]>)>(),
            self.labeled_bodies.chunk_capacities(),
        )
    }

    /// Insert or replace an advertised labeled route.
    pub fn insert_labeled(&mut self, route: LabeledRibRoute) {
        let bodies = &mut self.labeled_bodies;
        let key = route.key();
        let mut route = Some(route);
        let mut added = false;
        let handle = *self.labeled_index.get_or_insert_with(key, || {
            added = true;
            bodies.insert_new(&mut route)
        });
        if let Some(route) = route {
            bodies.set(handle, route);
        }
        if added {
            let v6 = matches!(key.prefix, Prefix::V6(_));
            track(&mut self.second_family.labeled, v6, true, false);
            let ids = self.labeled_key_path_ids.get_or_default(key.prefix);
            if !ids.contains(&key.path_id) {
                ids.push(key.path_id);
            }
        }
    }

    /// Remove an advertised labeled route by key. Returns `true` if it
    /// existed.
    pub fn remove_labeled(&mut self, key: &LabeledRibRouteKey) -> bool {
        let Some(handle) = self.labeled_index.remove(key) else {
            return false;
        };
        let live = self.labeled_bodies.discard(handle);
        debug_assert!(live, "labeled index names a live slot");
        let v6 = matches!(key.prefix, Prefix::V6(_));
        track(&mut self.second_family.labeled, v6, false, true);
        if let Some(ids) = self.labeled_key_path_ids.get_mut(&key.prefix) {
            ids.retain(|id| *id != key.path_id);
            if ids.is_empty() {
                self.labeled_key_path_ids.remove(&key.prefix);
            }
        }
        true
    }

    /// Return all Add-Path path IDs currently advertised for a labeled
    /// prefix identity (the SAFI 4 analog of [`Self::path_ids_for_prefix`]).
    #[must_use]
    pub fn labeled_path_ids_for_key(&self, prefix: &Prefix) -> &[u32] {
        self.labeled_key_path_ids
            .get(prefix)
            .map_or(&[], SmallVec::as_slice)
    }

    /// Look up an advertised labeled route by key.
    #[must_use]
    pub fn get_labeled(&self, key: &LabeledRibRouteKey) -> Option<&LabeledRibRoute> {
        let route = self.labeled_bodies.get(*self.labeled_index.get(key)?);
        debug_assert!(
            route.is_some_and(|route| route.key() == *key),
            "labeled index names the live slot of its own route"
        );
        route
    }

    /// Iterate over all advertised labeled routes, in the index's unspecified
    /// hash order: a walk visits live rows only, never slab vacancies.
    pub fn iter_labeled(&self) -> impl Iterator<Item = &LabeledRibRoute> {
        let bodies = &self.labeled_bodies;
        self.labeled_index
            .values()
            .map(|&handle| labeled_body(bodies, handle))
    }

    /// Return the number of advertised labeled routes.
    #[must_use]
    pub fn labeled_len(&self) -> usize {
        self.labeled_bodies.len()
    }

    // --- RT-Constrain methods (RFC 4684 outbound reflection substrate) ---

    /// Reserve the RT-Constrain advertised-route map for a known outbound batch.
    pub(crate) fn reserve_rtc_with(&mut self, additional: usize, checkpoint: &mut impl FnMut()) {
        reserve_hash_map(&mut self.rtc_routes, additional, checkpoint);
    }

    /// Insert or replace an advertised RTC route.
    pub fn insert_rtc(&mut self, route: RtcRibRoute) {
        self.rtc_routes.insert(route.key(), route);
    }

    /// Remove an advertised RTC route by key. Returns `true` if it existed.
    pub fn remove_rtc(&mut self, key: &RtcRibRouteKey) -> bool {
        self.rtc_routes.remove(key).is_some()
    }

    /// Look up an advertised RTC route by key.
    #[must_use]
    pub fn get_rtc(&self, key: &RtcRibRouteKey) -> Option<&RtcRibRoute> {
        self.rtc_routes.get(key)
    }

    /// Iterate over all advertised RTC routes.
    pub fn iter_rtc(&self) -> impl Iterator<Item = &RtcRibRoute> {
        self.rtc_routes.values()
    }

    /// Return the number of advertised RTC routes.
    #[must_use]
    pub fn rtc_len(&self) -> usize {
        self.rtc_routes.len()
    }

    /// Per-AFI/SAFI advertised-route counts across every family map —
    /// the source for RFC 8671 BMP stat type 17 (post-policy
    /// Adj-RIB-Out per AFI/SAFI). Families with zero advertised routes
    /// are omitted. O(1): built from [`Self::family_lens`] and the EVPN
    /// and RTC table lengths. Order is unspecified.
    #[must_use]
    pub fn maintained_family_counts(&self) -> Vec<((Afi, Safi), u64)> {
        let lens = self.family_lens();
        let pairs = [
            (
                lens.unicast,
                [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::Unicast)),
            ),
            (
                lens.flowspec,
                [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::FlowSpec)),
            ),
            (
                lens.flowspec_vpn,
                [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::FlowSpecVpn)),
            ),
            (
                lens.vpn,
                [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::MplsVpn)),
            ),
            (
                lens.labeled,
                [Afi::Ipv4, Afi::Ipv6].map(|afi| (afi, Safi::LabeledUnicast)),
            ),
            (
                lens.bgpls,
                [(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)],
            ),
        ];
        pairs
            .into_iter()
            .flat_map(|(counts, families)| families.into_iter().zip(counts))
            .chain([
                ((Afi::L2Vpn, Safi::Evpn), self.evpn_bodies.len()),
                ((Afi::Ipv4, Safi::RtConstrain), self.rtc_routes.len()),
            ])
            .filter(|(_, count)| *count != 0)
            .map(|(family, count)| (family, count as u64))
            .collect()
    }

    /// The same counts as [`Self::maintained_family_counts`], found by
    /// walking every key of the mixed-family maps — O(total advertised
    /// routes). Kept as the oracle for the maintained counters.
    #[must_use]
    pub fn family_counts(&self) -> Vec<((Afi, Safi), u64)> {
        #[cfg(test)]
        FAMILY_COUNT_WALKS.with(|walks| walks.set(walks.get() + 1));
        let mut counts: Vec<((Afi, Safi), u64)> = Vec::new();
        let mut bump = |family: (Afi, Safi)| {
            if let Some((_, count)) = counts.iter_mut().find(|(f, _)| *f == family) {
                *count += 1;
            } else {
                counts.push((family, 1));
            }
        };
        for route in self.routes.iter() {
            let afi = match route.prefix {
                Prefix::V4(_) => Afi::Ipv4,
                Prefix::V6(_) => Afi::Ipv6,
            };
            bump((afi, Safi::Unicast));
        }
        for route in self.flowspec_routes.values() {
            bump(route.family());
        }
        for route in self.iter_vpn() {
            bump(route.afi_safi());
        }
        for key in self.labeled_index.keys() {
            bump(key.afi_safi());
        }
        for key in self.bgpls_routes.keys() {
            bump(key.family.to_afi_safi());
        }
        if !self.evpn_bodies.is_empty() {
            counts.push(((Afi::L2Vpn, Safi::Evpn), self.evpn_bodies.len() as u64));
        }
        if !self.rtc_routes.is_empty() {
            counts.push(((Afi::Ipv4, Safi::RtConstrain), self.rtc_routes.len() as u64));
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    use rustbgpd_wire::{
        Ipv4Prefix, MplsLabelEntry, Origin, PathAttribute, Prefix, RouteDistinguisher, RtcNlri,
        VpnNlri, VpnPrefix,
    };

    use crate::attr_set::AttrSet;
    use crate::route::BgpLsFamily;
    use crate::test_support::make_route_with_path_id as make_route;

    #[test]
    fn local_provenance_keeps_ranked_keys_and_exact_remaining_length() {
        for paced in [false, true] {
            let mut table = AdjRibOut::new(PeerId::LOCAL);
            if paced {
                table.prepare_first_group_local_sources();
            }
            let prefix = prefix_a();
            for rank in 0..128 {
                table.set_local_export_source(
                    (prefix, rank),
                    Some(LocalExportSource {
                        path_id: 300 + rank,
                        deferral_exempt: rank % 2 == 0,
                    }),
                );
            }
            assert_eq!(table.uses_ordered_local_sources(), paced);
            let remaining = table.local_export_sources();
            assert_eq!(remaining.len(), 128);
            for (key, source) in remaining {
                assert_eq!(source.path_id, 300 + key.1);
                assert_eq!(table.local_export_source(&key.0, key.1), Some(*source));
            }
            {
                let mut remaining = table.local_export_sources();
                assert!(remaining.next().is_some());
                assert_eq!(remaining.len(), 127);
            }
            let replacement = LocalExportSource {
                path_id: 42,
                deferral_exempt: false,
            };
            table.set_local_export_source((prefix, 9), Some(replacement));
            assert_eq!(table.local_export_source(&prefix, 9), Some(replacement));
            table.set_local_export_source((prefix, 10), None);
            assert_eq!(table.local_export_source(&prefix, 10), None);
            assert_eq!(table.local_export_sources().len(), 127);
            table.retire_with(&mut || {});
            assert_eq!(table.local_export_sources().len(), 0);
            assert_eq!(table.uses_ordered_local_sources(), paced);
            table.set_local_export_source((prefix, 0), Some(replacement));
            table.clear_unicast();
            assert_eq!(table.local_export_sources().len(), 0);
            assert_eq!(table.uses_ordered_local_sources(), paced);
        }
    }

    /// The per-family gauges read these counts instead of walking a table:
    /// dropping an insert, withdraw, or clear adjustment makes this red.
    #[test]
    fn family_lens_follow_each_afi_through_insert_withdraw_and_clear() {
        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        let v4 = prefix_a();
        let v6 = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8::".parse().unwrap(),
            32,
        ));
        rib.insert(make_route(v4, 0));
        rib.insert(make_route(v6, 1));
        rib.insert(make_route(v6, 2));
        rib.insert(make_route(v6, 2));
        assert_eq!(rib.family_lens().unicast, [1, 2]);
        assert!(rib.withdraw(&v6, 2));
        assert!(!rib.withdraw(&v6, 2));
        assert_eq!(rib.family_lens().unicast, [1, 1]);
        rib.clear_unicast();
        assert_eq!(rib.family_lens().unicast, [0, 0]);
        rib.insert(make_route(v6, 1));
        rib.clear();
        assert_eq!(rib.family_lens().unicast, [0, 0]);
    }

    fn v4_host(octet: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32))
    }

    fn v6_prefix(len: u8) -> Prefix {
        Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8::1".parse().unwrap(),
            len,
        ))
    }

    /// The held-route receipt compares these counts with admitted key counts,
    /// so every insert, replacement, Add-Path sibling, withdrawal and failed
    /// withdrawal must move them exactly. A scan would hide a missed writer.
    #[test]
    fn host_key_counts_track_both_families_through_insert_replace_and_withdraw() {
        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        let (v4, v4_net) = (v4_host(9), prefix_a());
        let (v6, v6_net) = (v6_prefix(128), v6_prefix(64));

        rib.insert(make_route(v4, 0));
        rib.insert(make_route(v4, 0)); // replace, not a new key
        rib.insert(make_route(v4, 7)); // Add-Path sibling
        rib.insert(make_route(v4_net, 0));
        rib.insert(make_route(v6, 0));
        rib.insert(make_route(v6, 9));
        rib.insert(make_route(v6_net, 0));
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 2);
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv6), 2);
        assert_eq!(rib.unicast_prefix_count(Afi::Ipv4), 2);
        assert_eq!(rib.unicast_prefix_count(Afi::Ipv6), 2);
        assert_eq!(rib.unicast_host_key_count(Afi::L2Vpn), 0);

        // A labeled-unicast /32 is a different SAFI row: it must not
        // inflate the unicast host counters the receipt compares.
        rib.insert_labeled(labeled_host(1));
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 2);
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 0);

        assert!(rib.withdraw(&v4, 7));
        assert!(!rib.withdraw(&v4, 7)); // failed withdrawal leaves the count
        assert!(rib.withdraw(&v6, 0));
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 1);
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv6), 1);

        assert!(rib.withdraw(&v4, 0));
        assert!(rib.withdraw(&v6, 9));
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 0);
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv6), 0);
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 0);
    }

    /// Provenance insertion, replacement and removal feed the local counts;
    /// replacing an existing key is not a new key.
    #[test]
    fn local_provenance_counts_stay_exact_for_replacements_and_removals() {
        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        let (v4, v4_net) = (v4_host(9), prefix_a());
        let (v6, v6_net) = (v6_prefix(128), v6_prefix(64));
        let source = |path_id| LocalExportSource {
            path_id,
            deferral_exempt: false,
        };

        rib.set_local_export_source((v4, 0), Some(source(3)));
        rib.set_local_export_source((v4, 0), Some(source(4)));
        rib.set_local_export_source((v4_net, 0), Some(source(5)));
        rib.set_local_export_source((v6, 11), Some(source(6)));
        rib.set_local_export_source((v6_net, 0), Some(source(7)));
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 2);
        assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv4), 1);
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv6), 2);
        assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv6), 1);
        assert_eq!(rib.local_unicast_key_count(Afi::BgpLs), 0);
        assert_eq!(
            rib.local_export_source(&v4, 0).map(|source| source.path_id),
            Some(4)
        );

        rib.set_local_export_source((v4, 0), None);
        rib.set_local_export_source((v4, 0), None); // absent: no second debit
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 1);
        assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv4), 0);
    }

    /// Group transfer releases the bodies only: admitted host keys drop to
    /// zero while the receiver's local provenance counters stay exact.
    #[test]
    fn body_release_drops_host_keys_but_keeps_local_provenance_counts() {
        let mut rib = AdjRibOut::new(PeerId::LOCAL);
        let (v4, v6) = (v4_host(9), v6_prefix(128));
        for (prefix, path_id) in [(v4, 0), (v6, 4)] {
            let mut route = make_route(prefix, path_id);
            route.peer = PeerId::LOCAL;
            rib.insert(route);
        }
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 1);
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv6), 1);
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 1);
        assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv6), 1);

        rib.release_unicast_with(&mut || {});

        assert!(rib.is_empty());
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 0);
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv6), 0);
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 1);
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv6), 1);
        assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv4), 1);
        assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv6), 1);
    }

    /// Every wholesale reset covers the admitted and provenance counts in
    /// both families, and first-group slot retirement debits one key.
    #[test]
    fn count_resets_cover_clear_release_retire_and_first_group_retirement() {
        let populated = || {
            let mut rib = AdjRibOut::new(PeerId::LOCAL);
            let mut route = make_route(v4_host(9), 0);
            route.peer = PeerId::LOCAL;
            rib.insert(route);
            rib.set_local_export_source(
                (v6_prefix(128), 3),
                Some(LocalExportSource {
                    path_id: 3,
                    deferral_exempt: true,
                }),
            );
            assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 1);
            assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 1);
            assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv6), 1);
            rib
        };
        let assert_empty_counts = |rib: &AdjRibOut| {
            for afi in [Afi::Ipv4, Afi::Ipv6] {
                assert_eq!(rib.unicast_host_key_count(afi), 0);
                assert_eq!(rib.local_unicast_key_count(afi), 0);
                assert_eq!(rib.local_unicast_host_key_count(afi), 0);
            }
        };

        let mut rib = populated();
        rib.clear_unicast();
        assert_empty_counts(&rib);

        let mut rib = populated();
        rib.release_unicast();
        assert_empty_counts(&rib);

        let mut rib = populated();
        rib.clear();
        assert_empty_counts(&rib);

        let mut rib = populated();
        rib.retire_with(&mut || {});
        assert_empty_counts(&rib);

        // First-group retirement debits the one route it consumes. The
        // provenance-only v6 key has no route to retire, so leave it out.
        let mut rib = AdjRibOut::new(PeerId::LOCAL);
        let mut route = make_route(v4_host(9), 0);
        route.peer = PeerId::LOCAL;
        rib.insert(route);
        assert!(rib.retire_first_group_slot().is_some());
        assert_eq!(rib.unicast_host_key_count(Afi::Ipv4), 0);
        assert_eq!(rib.local_unicast_key_count(Afi::Ipv4), 0);
        assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv4), 0);
    }

    #[test]
    fn unicast_path_index_tracks_unordered_replacement_withdrawal_and_reuse() {
        let v6 = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8::".parse().unwrap(),
            32,
        ));
        for prefix in [prefix_a(), v6] {
            let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
            let mut expected = std::collections::BTreeMap::new();
            for path_id in [9, 1, 7, 3, 11, 0] {
                let route = make_route(prefix, path_id);
                expected.insert(path_id, route.next_hop);
                rib.insert_with_next_hop(route, Some(NextHopAction::Self_), &mut || {});
            }
            let handle = rib.handle(&prefix, 7).unwrap();
            let mut changed = make_route(prefix, 7);
            changed.next_hop = "192.0.2.99".parse().unwrap();
            expected.insert(7, changed.next_hop);
            rib.insert(changed);
            assert_eq!(rib.handle(&prefix, 7), Some(handle));
            assert_eq!(rib.next_hop_override(&prefix, 7), None);
            let slots = rib.unicast_slot_count();
            for path_id in [3, 9, 0] {
                assert!(rib.withdraw(&prefix, path_id));
                assert!(rib.get(&prefix, path_id).is_none());
                assert_eq!(rib.next_hop_override(&prefix, path_id), None);
                expected.remove(&path_id);
            }
            assert!(!rib.withdraw(&prefix, 3));
            assert_eq!(rib.handle(&prefix, 7), Some(handle));
            for path_id in [9, 0, 3] {
                let route = make_route(prefix, path_id);
                expected.insert(path_id, route.next_hop);
                rib.insert(route);
            }
            assert_eq!(rib.unicast_slot_count(), slots);
            assert_eq!(rib.handle(&prefix, 7), Some(handle));
            assert_eq!(rib.len(), expected.len());
            assert_eq!(rib.path_ids_for_prefix(&prefix).len(), expected.len());
            assert_eq!(
                rib.iter_prefix(&prefix)
                    .map(|route| (route.path_id, route.next_hop))
                    .collect::<std::collections::BTreeMap<_, _>>(),
                expected,
            );
            assert!(
                rib.iter_unicast_in_key_order()
                    .map(|(_, route)| route.path_id)
                    .eq(expected.keys().copied())
            );
            for (path_id, next_hop) in expected {
                assert_eq!(rib.get(&prefix, path_id).unwrap().next_hop, next_hop);
                let action = if [1, 11].contains(&path_id) {
                    Some(&NextHopAction::Self_)
                } else {
                    None
                };
                assert_eq!(rib.next_hop_override(&prefix, path_id), action);
            }
            let mut check_ids = rib.path_ids_for_prefix(&prefix).to_vec();
            check_ids.sort_unstable();
            assert_eq!(check_ids, vec![0, 1, 3, 7, 9, 11]);
        }
    }

    #[test]
    fn same_prefix_unicast_admission_work_is_linear() {
        let mut costs = Vec::new();
        for count in [64_u32, 256] {
            let mut rib = AdjRibOut::with_capacity(
                PeerId::from_addr("192.0.2.1".parse().unwrap()),
                usize::try_from(count).unwrap(),
            );
            let prefix = prefix_a();
            let mut visits = 0;
            for path_id in 0..count {
                rib.insert_with_next_hop(
                    make_route(prefix, path_id),
                    Some(NextHopAction::Self_),
                    &mut || visits += 1,
                );
            }
            assert_eq!(rib.len(), usize::try_from(count).unwrap());
            assert_eq!(
                rib.family_lens().unicast,
                [usize::try_from(count).unwrap(), 0]
            );
            assert_eq!(
                rib.path_ids_for_prefix(&prefix).as_slice(),
                (0..count).collect::<Vec<_>>()
            );
            for path_id in 0..count {
                let route = rib.get(&prefix, path_id).unwrap();
                assert_eq!(route.path_id, path_id);
                assert!(!route.is_stale && !route.status.is_llgr_stale());
                assert_eq!(
                    rib.next_hop_override(&prefix, path_id),
                    Some(&NextHopAction::Self_)
                );
            }
            costs.push(visits);
        }
        eprintln!("same-prefix admission checkpoints: {costs:?}");
        assert!(
            costs[1] <= 8 * costs[0],
            "same-prefix admission work: {costs:?}"
        );
    }

    #[test]
    fn unicast_action_residue_follows_exact_admitted_key_lifecycle() {
        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        let prefix = prefix_a();
        for path_id in [1, 2] {
            rib.insert_with_next_hop(
                make_route(prefix, path_id),
                Some(NextHopAction::Self_),
                &mut || {},
            );
        }
        assert!(rib.has_next_hop_overrides());
        rib.insert(make_route(prefix, 1));
        assert_eq!(rib.next_hop_override(&prefix, 1), None);
        assert_eq!(
            rib.next_hop_override(&prefix, 2),
            Some(&NextHopAction::Self_)
        );
        rib.withdraw(&prefix, 2);
        assert!(!rib.has_next_hop_overrides());
        for release in [false, true] {
            rib.insert_with_next_hop(
                make_route(prefix, 0),
                Some(NextHopAction::Self_),
                &mut || {},
            );
            if release {
                rib.release_unicast_with(&mut || {});
            } else {
                rib.clear_unicast();
            }
            assert!(!rib.has_next_hop_overrides());
        }
    }

    #[test]
    fn unicast_action_residue_is_dropped_by_full_clears_and_slot_reuse() {
        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        let specific = NextHopAction::Specific("192.0.2.9".parse().unwrap());
        let prefix = prefix_a();
        let resets: [fn(&mut AdjRibOut); 2] = [AdjRibOut::clear, |rib| rib.retire_with(&mut || {})];
        for reset in resets {
            rib.insert_with_next_hop(
                make_route(prefix, 1),
                Some(NextHopAction::Self_),
                &mut || {},
            );
            rib.insert_with_next_hop(make_route(prefix, 2), Some(specific.clone()), &mut || {});
            assert_eq!(
                rib.next_hop_override(&prefix, 1),
                Some(&NextHopAction::Self_)
            );
            assert_eq!(rib.next_hop_override(&prefix, 2), Some(&specific));
            reset(&mut rib);
            assert!(!rib.has_next_hop_overrides());
            // Reinserted keys reuse the same slots without the retired actions.
            rib.insert(make_route(prefix, 1));
            rib.insert(make_route(prefix, 2));
            assert_eq!(rib.next_hop_override(&prefix, 1), None);
            assert_eq!(rib.next_hop_override(&prefix, 2), None);
            assert!(!rib.has_next_hop_overrides());
            rib.clear();
        }

        // A withdrawn slot handed to another key starts without an action.
        rib.insert_with_next_hop(
            make_route(prefix, 0),
            Some(NextHopAction::Self_),
            &mut || {},
        );
        rib.withdraw(&prefix, 0);
        assert!(!rib.has_next_hop_overrides());
        rib.insert(make_route(prefix_b(), 0));
        assert_eq!(rib.next_hop_override(&prefix_b(), 0), None);
        assert!(!rib.has_next_hop_overrides());

        // Dense next-hop-self stores one flag per slot and no hashed entry.
        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        for path_id in 0..1024 {
            rib.insert_with_next_hop(
                make_route(prefix, path_id),
                Some(NextHopAction::Self_),
                &mut || {},
            );
        }
        assert_eq!(rib.next_hop_overrides.hashed_capacity(), 0);
        assert_eq!(rib.self_next_hop_count, 1024);
        assert!(rib.self_next_hop.capacity() <= 2 * rib.unicast_slot_count());
        assert_eq!(
            rib.next_hop_override(&prefix, 1023),
            Some(&NextHopAction::Self_)
        );
    }

    #[test]
    fn first_nonzero_received_path_id_provisions_at_most_one_segment() {
        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        let prefix = |n| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000_u32 + n), 32));
        // The receiver uses Add-Path, but all winners so far came from
        // ordinary sources. Keep the table live while recycling slot zero.
        for n in 0..u32::try_from(4 * SEGMENT).unwrap() {
            rib.insert_with_next_hop_and_source(make_route(prefix(n), 1), None, 0, &mut || {});
        }
        assert_eq!(rib.handle(&prefix(0), 1), Some(0));
        assert!(rib.withdraw(&prefix(0), 1));
        let before = rib.received_source_path_ids.len();
        rib.insert_with_next_hop_and_source(make_route(prefix_a(), 1), None, 7, &mut || {});
        let provisioned = rib.received_source_path_ids.len() - before;
        assert_eq!(rib.handle(&prefix_a(), 1), Some(0));
        assert_eq!(rib.received_export_source(&prefix_a(), 1), 7);
        assert_eq!(rib.received_export_source(&prefix(1), 1), 0);

        assert!(rib.withdraw(&prefix_a(), 1));
        assert_eq!(rib.received_export_source(&prefix_a(), 1), 0);
        rib.insert_with_next_hop_and_source(make_route(prefix_b(), 1), None, 0, &mut || {});
        assert_eq!(rib.handle(&prefix_b(), 1), Some(0));
        assert_eq!(rib.received_export_source(&prefix_b(), 1), 0);
        assert!(
            provisioned <= SEGMENT,
            "one received ID at slot zero initialized {provisioned} slots; limit {SEGMENT}"
        );
    }

    #[test]
    fn received_source_path_ids_clear_reuse_and_memory_bounds() {
        assert_eq!(std::mem::size_of::<Route>(), 104);
        assert_eq!(std::mem::size_of::<u32>(), 4);

        let mut rib = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        // Single-best, local, and inbound-ID-0 rows allocate nothing.
        for octet in 0..1024_u32 {
            let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + octet), 32));
            rib.insert_with_next_hop_and_source(make_route(prefix, 0), None, 77, &mut || {});
        }
        assert_eq!(rib.received_source_path_ids.capacity(), 0);
        rib.clear_unicast();

        let mut local = make_route(prefix_a(), 1);
        local.peer = PeerId::LOCAL;
        rib.insert_with_next_hop_and_source(local, None, 77, &mut || {});
        assert_eq!(rib.received_source_path_ids.capacity(), 0);
        assert_eq!(rib.received_export_source(&prefix_a(), 1), 0);
        rib.clear_unicast();

        // Non-zero received Add-Path IDs cost 4 bytes per slab slot.
        for octet in 0..1024_u32 {
            let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a01_0000 + octet), 32));
            rib.insert_with_next_hop_and_source(make_route(prefix, 1), None, octet + 1, &mut || {});
        }
        assert_eq!(rib.received_source_path_ids.len(), 1024);
        assert_eq!(
            rib.received_source_path_ids.capacity() * std::mem::size_of::<u32>(),
            4096
        );
        rib.clear();
        assert_eq!(rib.received_source_path_ids.len(), 0);

        // Slab handle reuse after withdraw must never expose the old row's ID.
        let mut reuse = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        reuse.insert_with_next_hop_and_source(make_route(prefix_a(), 1), None, 77, &mut || {});
        assert_eq!(reuse.routes.slot_count(), 1);
        assert_eq!(reuse.received_export_source(&prefix_a(), 1), 77);
        assert!(reuse.withdraw(&prefix_a(), 1));
        assert_eq!(reuse.received_source_path_ids[0], 0);
        reuse.insert_with_next_hop(make_route(prefix_b(), 2), None, &mut || {});
        assert_eq!(reuse.routes.slot_count(), 1, "handle 0 must be reused");
        assert_eq!(reuse.received_export_source(&prefix_b(), 2), 0);
        assert_eq!(
            reuse
                .iter_prefix_with_received_source(&prefix_b())
                .map(|(r, src)| (r.path_id, src))
                .collect::<Vec<_>>(),
            vec![(2, 0)]
        );

        // Overwrite (replace) updates or clears the ID in place.
        reuse.insert_with_next_hop_and_source(make_route(prefix_b(), 2), None, 88, &mut || {});
        assert_eq!(reuse.received_export_source(&prefix_b(), 2), 88);
        reuse.insert_with_next_hop_and_source(make_route(prefix_b(), 2), None, 99, &mut || {});
        assert_eq!(reuse.received_export_source(&prefix_b(), 2), 99);
        reuse.insert_with_next_hop(make_route(prefix_b(), 2), None, &mut || {});
        assert_eq!(reuse.received_export_source(&prefix_b(), 2), 0);

        // clear_unicast, release_unicast, release_unicast_with, clear, retire_with.
        let resets: [fn(&mut AdjRibOut); 5] = [
            AdjRibOut::clear_unicast,
            AdjRibOut::release_unicast,
            |r| r.release_unicast_with(&mut || {}),
            AdjRibOut::clear,
            |r| r.retire_with(&mut || {}),
        ];
        for reset in resets {
            reuse.insert_with_next_hop_and_source(make_route(prefix_a(), 1), None, 55, &mut || {});
            assert_eq!(reuse.received_export_source(&prefix_a(), 1), 55);
            reset(&mut reuse);
            assert_eq!(reuse.received_source_path_ids.len(), 0);
            reuse.insert_with_next_hop(make_route(prefix_a(), 1), None, &mut || {});
            assert_eq!(reuse.received_export_source(&prefix_a(), 1), 0);
            reuse.clear();
        }

        // Detached retirement drains received_source_path_ids cleanly.
        let mut retiring = AdjRibOut::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        retiring.insert_with_next_hop_and_source(make_route(prefix_a(), 1), None, 42, &mut || {});
        let mut state = retirement::RetiringAdjRibOut::new(retiring);
        let mut budget = 1024;
        assert!(state.retire_page(&mut budget, &mut || {}));
    }

    #[test]
    fn late_next_hop_self_initializes_one_staged_slot_at_a_time() {
        use rustbgpd_policy::{NamedPolicy, PolicyChain, rpol::RpolFile, sets::SetStore};

        let compiled = RpolFile::parse("policy p { term t { set next-hop self; accept } }")
            .unwrap()
            .compile_policy("p", &[], &mut SetStore::new())
            .unwrap();
        let chain =
            PolicyChain::from_named(vec![NamedPolicy::from_rpol("p".into(), compiled.into())]);
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST));
        for sets_self in [false, true] {
            let mut rib = AdjRibOut::new(peer);
            let empty = PolicyChain::new(Vec::new());
            rib.prepare_first_group_next_hops(if sets_self { &chain } else { &empty });
            let rows = 2 * REGISTRATION_PAGE_SIZE + 1;
            for i in 0..rows {
                let prefix = Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from(u32::try_from(i).unwrap()),
                    32,
                ));
                let action = (sets_self && i + 1 == rows).then_some(NextHopAction::Self_);
                let before = rib.self_next_hop.len();
                rib.prepare_first_group_insert();
                rib.insert_with_next_hop(make_route(prefix, 0), action.clone(), &mut || {});
                assert!(rib.self_next_hop.len() <= before + 1);
                assert_eq!(rib.next_hop_override(&prefix, 0), action.as_ref());
            }
            assert_eq!(rib.self_next_hop.is_empty(), !sets_self);
            assert_eq!(rib.next_hop_override_count(), usize::from(sets_self));
        }
    }

    /// An export policy that sets a specific next hop stores one override
    /// per advertised route, so this map reaches full-table size.
    #[test]
    fn next_hop_override_map_grows_one_shard_per_insert() {
        let action = NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
        crate::fast_hash::assert_growth_bounded(
            "Adj-RIB-Out next-hop overrides",
            &mut AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            |rib, i| {
                let prefix =
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + (i << 8)), 24));
                rib.insert_with_next_hop(make_route(prefix, 0), Some(action.clone()), &mut || {});
            },
            |rib| rib.next_hop_overrides.hashed_capacity(),
        );
    }

    /// A distinct advertised EVPN MAC/IP route per `i`.
    fn evpn_mac_ip(i: u32) -> EvpnRibRoute {
        let b = i.to_be_bytes();
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        EvpnRibRoute {
            route: rustbgpd_wire::EvpnRoute::MacIp(rustbgpd_wire::EvpnMacIp {
                rd: RouteDistinguisher([0, 1, 10, 0, 0, 1, 0, 1]),
                esi: rustbgpd_wire::EthernetSegmentIdentifier([0; 10]),
                ethernet_tag: rustbgpd_wire::EthernetTagId(0),
                mac: rustbgpd_wire::MacAddress([2, 0, b[0], b[1], b[2], b[3]]),
                ip: Some(IpAddr::V4(Ipv4Addr::from(i))),
                label1: rustbgpd_wire::MplsLabel::new(10_100),
                label2: None,
            }),
            next_hop: peer.addr(),
            link_local_next_hop: None,
            peer,
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: crate::route::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    /// A distinct advertised labeled IPv4 /32 per `i`.
    fn labeled_host(i: u32) -> LabeledRibRoute {
        let mut route = make_labeled_route([0; 4], 32, 0, 2);
        route.nlri.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(i), 32));
        route
    }

    /// A distinct advertised labeled IPv6 /128 per `i`.
    fn labeled_v6_host(i: u32) -> LabeledRibRoute {
        let mut route = make_labeled_route([0; 4], 32, 0, 2);
        let addr = std::net::Ipv6Addr::from(
            0x2001_0db8_0000_0000_0000_0000_0000_0000_u128 | u128::from(i),
        );
        route.nlri.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, 128));
        route.next_hop = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        route
    }

    fn labeled_moved_bytes(
        before: &LabeledGrowthProbe,
        after: &LabeledGrowthProbe,
        rows: usize,
    ) -> usize {
        let regrown = |old: &[usize], new: &[usize]| -> usize {
            old.iter()
                .zip(new)
                .filter(|(old, new)| old != new)
                .map(|(old, _)| *old)
                .sum()
        };
        let route_rows = if before.0.len() == after.0.len() {
            regrown(&before.0, &after.0)
        } else {
            rows
        };
        let path_rows = if before.2.len() == after.2.len() {
            regrown(&before.2, &after.2)
        } else {
            rows
        };
        route_rows * before.1
            + path_rows * before.3
            + regrown(&before.4, &after.4) * size_of::<Option<LabeledRibRoute>>()
    }

    #[test]
    fn labeled_growth_moves_at_most_two_mebibytes_per_insert() {
        const BOUNDED_ROWS: u32 = 250_000;
        for (label, make_route) in [
            ("ipv4", labeled_host as fn(u32) -> LabeledRibRoute),
            ("ipv6", labeled_v6_host as fn(u32) -> LabeledRibRoute),
        ] {
            let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            let mut before = rib.labeled_growth_probe();
            let mut worst = (0_usize, 0_usize);
            let mut late_body_move = false;
            for i in 0..BOUNDED_ROWS {
                rib.insert_labeled(make_route(i));
                let rows = i as usize;
                let after = rib.labeled_growth_probe();
                let bytes = labeled_moved_bytes(&before, &after, rows);
                if bytes > worst.1 {
                    worst = (rows, bytes);
                }
                late_body_move |= rows >= LABELED_CHUNK_SLOTS
                    && before.4.iter().zip(&after.4).any(|(old, new)| old != new);
                before = after;
            }
            assert!(
                worst.1 <= 2 << 20,
                "{label}: the insert after {} rows moved {} bytes of stored labeled entries",
                worst.0,
                worst.1
            );
            assert!(
                !late_body_move,
                "{label}: a labeled route body moved after slot {LABELED_CHUNK_SLOTS}"
            );
            assert!(
                rib.labeled_bodies.chunk_capacities().len() >= 60,
                "{label}: expected bounded independent labeled chunks"
            );
        }
    }

    #[test]
    fn labeled_chunks_stay_small_then_fix_at_chunk_size() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for i in 0..5_u32 {
            rib.insert_labeled(labeled_host(i));
        }
        assert!(rib.labeled_bodies.capacity() <= 8);
        let first_chunk = u32::try_from(LABELED_CHUNK_SLOTS).unwrap();
        for i in 5..first_chunk {
            rib.insert_labeled(labeled_host(i));
        }
        assert_eq!(
            rib.labeled_bodies.chunk_capacities(),
            vec![LABELED_CHUNK_SLOTS]
        );
        rib.insert_labeled(labeled_host(first_chunk));
        assert_eq!(
            rib.labeled_bodies.chunk_capacities(),
            vec![LABELED_CHUNK_SLOTS, LABELED_CHUNK_SLOTS]
        );

        // Reusing the one warm empty chunk clears its marker: when the other
        // chunk later empties it must be kept warm instead of dropped.
        let warm = labeled_host(first_chunk);
        let warm_key = warm.key();
        assert!(rib.remove_labeled(&warm_key));
        rib.insert_labeled(labeled_host(first_chunk));
        for i in 0..first_chunk {
            assert!(rib.remove_labeled(&labeled_host(i).key()));
        }
        assert_eq!(
            rib.labeled_bodies.live_chunk_count(),
            2,
            "the emptied chunk must stay warm while the other chunk is live"
        );
    }

    #[test]
    fn labeled_reserve_sizes_the_slab_for_the_batch() {
        const BATCH: u32 = 100_000;
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        rib.reserve_labeled_count_with(BATCH as usize, BATCH as usize, &mut || {});
        let reserved = rib.labeled_bodies.chunk_capacities();
        assert!(reserved.iter().sum::<usize>() >= BATCH as usize);
        (0..BATCH).for_each(|i| rib.insert_labeled(labeled_host(i)));
        assert_eq!(rib.labeled_bodies.chunk_capacities(), reserved);
    }

    #[test]
    fn labeled_retire_with_avoids_linear_vacancy_callbacks_empty_and_sparse() {
        use super::retirement::RetiringAdjRibOut;
        const ROWS: u32 = 150_000;

        for (label, keep_live) in [
            ("empty_after_full_withdraw", 0_u32),
            ("one_live_tail", 1_u32),
        ] {
            // Synchronous retire_with (replaced installed receiver path).
            let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            for i in 0..ROWS {
                rib.insert_labeled(labeled_host(i));
            }
            for i in keep_live..ROWS {
                assert!(rib.remove_labeled(&labeled_host(i).key()));
            }
            assert_eq!(rib.labeled_len(), keep_live as usize);

            let mut progress = 0_usize;
            let mut boundary = 0_usize;
            let mut ckpt = ClassifiedCheckpoint(|kind: RetirementProgress| match kind {
                RetirementProgress::Progress => progress += 1,
                RetirementProgress::Boundary => boundary += 1,
            });
            rib.retire_with(&mut ckpt);
            assert_eq!(rib.labeled_len(), 0);
            if keep_live > 0 {
                assert!(
                    progress >= keep_live as usize,
                    "{label}: live rows must still emit Progress checkpoints"
                );
            } else {
                assert_eq!(progress, 0, "{label}: empty table must emit no Progress");
            }
            assert!(
                boundary <= 1_024,
                "{label}: synchronous retire_with emitted {boundary} Boundary callbacks \
                 (progress={progress}) for {keep_live} live rows after {ROWS} historical slots"
            );

            // Paged RetiringAdjRibOut path must never spin through 150k slab
            // vacancies (zero slab-hole Boundary callbacks) while still paging
            // any remaining live index shard cleanly.
            let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            for i in 0..ROWS {
                rib.insert_labeled(labeled_host(i));
            }
            for i in keep_live..ROWS {
                assert!(rib.remove_labeled(&labeled_host(i).key()));
            }
            let mut retiring = RetiringAdjRibOut::new(rib);
            let mut paged_progress = 0_usize;
            let mut paged_boundary = 0_usize;
            let mut total_units = 0_usize;
            let mut paged_ckpt = ClassifiedCheckpoint(|kind: RetirementProgress| match kind {
                RetirementProgress::Progress => paged_progress += 1,
                RetirementProgress::Boundary => paged_boundary += 1,
            });
            loop {
                let mut budget = 256_usize;
                let finished = retiring.retire_page(&mut budget, &mut paged_ckpt);
                total_units += 256 - budget;
                if finished {
                    break;
                }
                assert!(
                    total_units <= 65_536,
                    "{label}: paged retirement exceeded 65,536 units \
                     (progress={paged_progress}, boundary={paged_boundary}, remaining_rows={})",
                    retiring.remaining_rows()
                );
            }
            assert_eq!(retiring.remaining_rows(), 0);
            if keep_live == 0 {
                assert!(
                    total_units <= 256,
                    "{label}: empty paged retirement spent {total_units} units"
                );
                assert_eq!(paged_progress, 0);
            } else {
                assert!(paged_progress >= keep_live as usize);
            }
            assert!(
                paged_boundary <= 256,
                "{label}: paged retirement emitted {paged_boundary} Boundary callbacks \
                 (progress={paged_progress}, units={total_units})"
            );
        }
    }

    #[test]
    fn labeled_withdraw_and_reuse_bound_free_handle_growth() {
        const ROWS: u32 = 150_000;
        const MAX_SINGLE_FREE_VEC_LEN: usize = LABELED_CHUNK_SLOTS;
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for i in 0..ROWS {
            rib.insert_labeled(labeled_host(i));
        }

        let mut worst_free_vec = 0_usize;
        let mut worst_at_withdrawal = 0_u32;
        for i in 0..ROWS {
            assert!(rib.remove_labeled(&labeled_host(i).key()));
            let max_vec = rib.labeled_bodies.max_chunk_free_len();
            if max_vec > worst_free_vec {
                worst_free_vec = max_vec;
                worst_at_withdrawal = i + 1;
            }
        }
        assert!(
            worst_free_vec < MAX_SINGLE_FREE_VEC_LEN,
            "single free-handle vector grew to {worst_free_vec} handles at withdrawal \
             {worst_at_withdrawal} (next_pow2={} bytes, limit<{MAX_SINGLE_FREE_VEC_LEN} handles)",
            worst_free_vec.next_power_of_two() * size_of::<u32>()
        );
        assert_eq!(rib.labeled_len(), 0);
        // Full withdrawal drops every emptied chunk except at most one warm
        // slack chunk (cleared to 0 slots, 0 free-list entries).
        assert_eq!(rib.labeled_bodies.slot_count(), 0);
        assert!(rib.labeled_bodies.live_chunk_count() <= 1);

        // Reuse: refill 150k routes, withdraw every other route across chunks,
        // and refill again to prove slot reuse without unbounded chunk growth.
        for i in 0..ROWS {
            rib.insert_labeled(labeled_host(i));
        }
        assert_eq!(rib.labeled_len(), ROWS as usize);
        assert!(rib.labeled_bodies.slot_count() <= ROWS as usize + MAX_SINGLE_FREE_VEC_LEN);
        for i in (0..ROWS).step_by(2) {
            assert!(rib.remove_labeled(&labeled_host(i).key()));
            assert!(rib.labeled_bodies.max_chunk_free_len() < MAX_SINGLE_FREE_VEC_LEN);
        }
        let chunks_after_half = rib.labeled_bodies.live_chunk_count();
        for i in (0..ROWS).step_by(2) {
            rib.insert_labeled(labeled_host(i));
        }
        assert_eq!(rib.labeled_len(), ROWS as usize);
        assert_eq!(
            rib.labeled_bodies.live_chunk_count(),
            chunks_after_half,
            "interleaved withdraw/re-insert must reuse freed slots inside existing chunks"
        );
        assert_eq!(
            rib.get_labeled(&labeled_host(ROWS - 1).key())
                .map(LabeledRibRoute::key),
            Some(labeled_host(ROWS - 1).key())
        );
    }

    #[test]
    fn labeled_open_chunks_stay_bounded_on_reserve_insert_withdraw_churn() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let first_full = u32::try_from(LABELED_CHUNK_SLOTS).unwrap();
        for i in 0..first_full {
            rib.insert_labeled(labeled_host(i));
        }
        assert_eq!(rib.labeled_bodies.open_chunk_count(), 0);
        let boundary_route = labeled_host(first_full);
        let boundary_key = boundary_route.key();

        let mut reserve_alloc_checkpoints = 0_usize;
        for cycle in 0..10_000_u32 {
            rib.reserve_labeled_count_with(1, 1, &mut || {
                if cycle > 0 {
                    reserve_alloc_checkpoints += 1;
                }
            });
            rib.insert_labeled(labeled_host(first_full));
            assert!(rib.remove_labeled(&boundary_key));
            assert_eq!(rib.labeled_bodies.directory_len(), 2);
            assert_eq!(rib.labeled_bodies.open_chunk_count(), 1);
            assert_eq!(rib.labeled_bodies.live_chunk_count(), 2);
        }
        assert_eq!(
            reserve_alloc_checkpoints, 0,
            "single warm slack chunk must absorb boundary churn without repeated 544 KiB alloc/free"
        );
    }

    #[test]
    fn labeled_final_discard_and_one_unit_paged_retire_stay_bounded() {
        use super::retirement::RetiringAdjRibOut;
        const RESERVED: usize = 150_000;
        let expected_chunks = RESERVED.div_ceil(LABELED_CHUNK_SLOTS);

        // Reserve 150k, insert 1 route, withdraw it: final discard must NOT
        // drop the other 36 pre-allocated chunks in one withdrawal.
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        rib.reserve_labeled_count_with(RESERVED, RESERVED, &mut || {});
        assert_eq!(rib.labeled_bodies.live_chunk_count(), expected_chunks);
        let one = labeled_host(0);
        let one_key = one.key();
        rib.insert_labeled(one);
        assert!(rib.remove_labeled(&one_key));
        assert_eq!(
            rib.labeled_bodies.live_chunk_count(),
            expected_chunks,
            "withdrawing the only live route must not drop unrelated pre-allocated chunks"
        );

        // Synchronous retire_with must bracket every directory slot with Boundary.
        let mut progress = 0_usize;
        let mut boundary = 0_usize;
        let mut ckpt = ClassifiedCheckpoint(|kind: RetirementProgress| match kind {
            RetirementProgress::Progress => progress += 1,
            RetirementProgress::Boundary => boundary += 1,
        });
        rib.retire_with(&mut ckpt);
        assert_eq!(progress, 0);
        assert!(
            boundary >= 2 * expected_chunks,
            "synchronous retire_with must checkpoint every directory shell ({boundary} < {})",
            2 * expected_chunks
        );

        // Paged retirement with 1-unit pages: pops one directory slot per unit
        // even across vacant (None) directory entries, never scanning them in bulk.
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for i in 0..u32::try_from(RESERVED).unwrap() {
            rib.insert_labeled(labeled_host(i));
        }
        for i in 1..u32::try_from(RESERVED).unwrap() {
            assert!(rib.remove_labeled(&labeled_host(i).key()));
        }
        let dir_slots = rib.labeled_bodies.directory_len();
        assert_eq!(dir_slots, expected_chunks);
        let mut retiring = RetiringAdjRibOut::new(rib);
        let mut pages = 0_usize;
        let mut p_progress = 0_usize;
        let mut p_boundary = 0_usize;
        let mut dir_pop_pages = 0_usize;
        let mut dir_pop_boundaries = 0_usize;
        loop {
            let dir_before = retiring.labeled_directory_len();
            let progress_before = p_progress;
            let boundary_before = p_boundary;
            let mut budget = 1_usize;
            let mut p_ckpt = ClassifiedCheckpoint(|kind: RetirementProgress| match kind {
                RetirementProgress::Progress => p_progress += 1,
                RetirementProgress::Boundary => p_boundary += 1,
            });
            let done = retiring.retire_page(&mut budget, &mut p_ckpt);
            let dir_after = retiring.labeled_directory_len();
            let dir_delta = dir_before - dir_after;
            let progress_delta = p_progress - progress_before;
            let boundary_delta = p_boundary - boundary_before;
            assert!(
                dir_delta <= 1,
                "1-unit page popped {dir_delta} directory slots at once"
            );
            assert!(
                progress_delta + boundary_delta <= 1,
                "1-unit page emitted {progress_delta} Progress + {boundary_delta} Boundary callbacks"
            );
            if dir_delta == 1 {
                dir_pop_pages += 1;
                dir_pop_boundaries += boundary_delta;
            }
            pages += 1;
            if done {
                break;
            }
            assert!(
                pages <= 65_536,
                "one-unit paged retirement did not converge"
            );
        }
        assert_eq!(retiring.remaining_rows(), 0);
        assert_eq!(retiring.labeled_directory_len(), 0);
        assert!(p_progress >= 1);
        assert_eq!(
            dir_pop_pages, dir_slots,
            "every directory slot (allocated or None) must pop on its own 1-unit page"
        );
        assert_eq!(
            dir_pop_boundaries, dir_slots,
            "every popped directory slot must emit its own Boundary callback"
        );
    }

    #[test]
    fn labeled_non_power_of_two_initial_reserve_stays_within_chunk_bound() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let near_full = LABELED_CHUNK_SLOTS - 1;
        rib.reserve_labeled_count_with(near_full, near_full, &mut || {});
        assert_eq!(
            rib.labeled_bodies.chunk_capacities(),
            vec![LABELED_CHUNK_SLOTS],
            "initial reserve of {near_full} must round to capped power-of-two {LABELED_CHUNK_SLOTS}"
        );
        let before = rib.labeled_bodies.chunk_capacities();
        for i in 0..u32::try_from(LABELED_CHUNK_SLOTS).unwrap() {
            rib.insert_labeled(labeled_host(i));
        }
        assert_eq!(
            rib.labeled_bodies.chunk_capacities(),
            before,
            "inserting slot {LABELED_CHUNK_SLOTS} after reserving {near_full} must not double to 8190"
        );
    }

    #[test]
    fn labeled_handle_encoding_checks_chunk_index_bounds() {
        let max_handle =
            LabeledBodySlab::encode_handle(MAX_LABELED_CHUNK_INDEX, LABELED_CHUNK_MASK);
        assert_eq!(
            LabeledBodySlab::decode_handle(max_handle),
            (MAX_LABELED_CHUNK_INDEX, LABELED_CHUNK_MASK)
        );
    }

    #[test]
    #[should_panic(expected = "exceeds u32 handle space")]
    fn labeled_handle_encoding_rejects_overflow_chunk_index() {
        let _ = LabeledBodySlab::encode_handle(MAX_LABELED_CHUNK_INDEX + 1, 0);
    }

    #[test]
    fn labeled_metadata_stacks_never_reallocate_on_withdrawal() {
        const ROWS: u32 = 150_000;
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for i in 0..ROWS {
            rib.insert_labeled(labeled_host(i));
        }
        let dir_len = rib.labeled_bodies.directory_len();
        let caps_before = rib.labeled_bodies.metadata_stack_capacities();
        assert!(caps_before.0 >= dir_len && caps_before.1 >= dir_len);

        // Withdraw one route from every full chunk (pushing all chunks onto
        // allocated_open), then withdraw every remaining route (pushing all
        // released chunks onto vacant_dirs): neither stack may reallocate.
        let step = u32::try_from(LABELED_CHUNK_SLOTS).unwrap();
        for i in (0..ROWS).step_by(LABELED_CHUNK_SLOTS) {
            assert!(rib.remove_labeled(&labeled_host(i).key()));
            assert_eq!(rib.labeled_bodies.metadata_stack_capacities(), caps_before);
        }
        for i in 0..ROWS {
            if i % step == 0 {
                continue;
            }
            assert!(rib.remove_labeled(&labeled_host(i).key()));
            assert_eq!(rib.labeled_bodies.metadata_stack_capacities(), caps_before);
        }
        assert_eq!(rib.labeled_len(), 0);
    }

    fn make_labeled_v4_or_v6(v6: bool, idx: u32, path_id: u32, version: u32) -> LabeledRibRoute {
        let mut route = if v6 {
            labeled_v6_host(idx)
        } else {
            labeled_host(idx)
        };
        route.path_id = path_id;
        route.peer_router_id = Ipv4Addr::from(version);
        route
    }

    fn assert_labeled_matches_model(
        rib: &AdjRibOut,
        model: &std::collections::BTreeMap<(bool, u32, u32), u32>,
    ) {
        assert_eq!(rib.labeled_len(), model.len());
        assert_eq!(rib.labeled_index.len(), model.len());
        assert_eq!(
            rib.labeled_bodies.iter().count(),
            model.len(),
            "orphan slot"
        );
        let v4_expected = model.keys().filter(|(v6, _, _)| !v6).count();
        let v6_expected = model.keys().filter(|(v6, _, _)| *v6).count();
        assert_eq!(rib.family_lens().labeled, [v4_expected, v6_expected]);
        let counts: std::collections::HashMap<_, _> = rib.family_counts().into_iter().collect();
        let maintained: std::collections::HashMap<_, _> =
            rib.maintained_family_counts().into_iter().collect();
        assert_eq!(maintained, counts);
        let walked: std::collections::HashSet<_> =
            rib.iter_labeled().map(LabeledRibRoute::key).collect();
        assert_eq!(walked.len(), model.len());
        for (&(v6, idx, path_id), &version) in model {
            let key = make_labeled_v4_or_v6(v6, idx, path_id, 0).key();
            assert!(walked.contains(&key));
            assert_eq!(
                u32::from(rib.get_labeled(&key).unwrap().peer_router_id),
                version
            );
            assert!(rib.labeled_path_ids_for_key(&key.prefix).contains(&path_id));
        }
    }

    #[test]
    fn labeled_index_and_slab_agree_through_churn_v4_and_v6() {
        use super::retirement::RetiringAdjRibOut;
        const KEYS: u32 = 12_000;
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut model: std::collections::BTreeMap<(bool, u32, u32), u32> =
            std::collections::BTreeMap::new();
        let mut pinned: std::collections::BTreeMap<(bool, u32, u32), *const LabeledRibRoute> =
            std::collections::BTreeMap::new();

        // Negative checks on absent keys before any insert.
        let absent_v4 = make_labeled_v4_or_v6(false, 999_999, 0, 0).key();
        let absent_v6 = make_labeled_v4_or_v6(true, 999_999, 1, 0).key();
        assert!(!rib.remove_labeled(&absent_v4));
        assert!(!rib.remove_labeled(&absent_v6));
        assert!(rib.get_labeled(&absent_v4).is_none());
        assert!(rib.get_labeled(&absent_v6).is_none());

        let mut high = 0_usize;
        let mut state = 0x517c_c1b7_2722_0a95_u64;
        for step in 0..80_000_u32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let v6 = (state & 1) != 0;
            let idx = u32::try_from((state >> 1) % u64::from(KEYS)).unwrap();
            let path_id = u32::try_from((state >> 20) % 2).unwrap();
            let key_tuple = (v6, idx, path_id);
            let key = make_labeled_v4_or_v6(v6, idx, path_id, 0).key();
            if (state >> 24).is_multiple_of(4) {
                assert_eq!(rib.remove_labeled(&key), model.remove(&key_tuple).is_some());
                assert!(rib.get_labeled(&key).is_none());
                assert!(!rib.remove_labeled(&key));
                pinned.remove(&key_tuple);
            } else {
                let replaced = model.insert(key_tuple, step).is_some();
                let slots_before = rib.labeled_bodies.slot_count();
                rib.insert_labeled(make_labeled_v4_or_v6(v6, idx, path_id, step));
                high = high.max(model.len());
                let stored = rib.get_labeled(&key).unwrap();
                assert_eq!(u32::from(stored.peer_router_id), step);
                if replaced {
                    assert_eq!(
                        rib.labeled_bodies.slot_count(),
                        slots_before,
                        "replace took slot"
                    );
                    if let Some(&addr) = pinned.get(&key_tuple) {
                        assert!(std::ptr::eq(addr, stored), "replace moved stored route");
                    }
                }
                if rib.labeled_bodies.capacity() >= LABELED_CHUNK_SLOTS {
                    pinned.insert(key_tuple, std::ptr::from_ref(stored));
                } else {
                    pinned.clear();
                }
            }
            assert!(rib.labeled_bodies.slot_count() <= high);
            if step == 39_999 || step == 59_999 {
                assert_labeled_matches_model(&rib, &model);
                if step == 39_999 {
                    rib.clear();
                } else {
                    rib.retire_with(&mut || {});
                }
                model.clear();
                pinned.clear();
                high = 0;
                assert_labeled_matches_model(&rib, &model);
                assert!(rib.is_empty_all_families());
            }
        }
        assert_labeled_matches_model(&rib, &model);
        assert!(rib.labeled_len() > 0);

        // Verify paged RetiringAdjRibOut drains both labeled slab and indexes completely.
        let mut retiring = RetiringAdjRibOut::new(rib);
        assert_eq!(retiring.remaining_rows(), model.len());
        let mut pages = 0_usize;
        loop {
            let mut budget = 256_usize;
            pages += 1;
            if retiring.retire_page(&mut budget, &mut || {}) {
                break;
            }
            assert!(pages < 10_000, "paged labeled retirement did not terminate");
        }
        assert_eq!(retiring.remaining_rows(), 0);
    }

    /// Inserts past a plain map's doubling so sharded growth is exercised.
    const PAST_SHARD_DOUBLING: usize = 2 * crate::fast_hash::SHARD_SPLIT_AT + 1024;

    /// Work-count proxy for growth between two probes. Charge the whole
    /// old capacity of a resized index table or slab segment, including
    /// unused slots and in-place growth. Charge an index split by live rows.
    fn evpn_moved_bytes(before: &EvpnGrowthProbe, after: &EvpnGrowthProbe, rows: usize) -> usize {
        let regrown = |old: &[usize], new: &[usize]| -> usize {
            let changed = old.iter().zip(new).filter(|(old, new)| old != new);
            changed.map(|(old, _)| *old).sum()
        };
        let index_rows = if before.0.len() == after.0.len() {
            regrown(&before.0, &after.0)
        } else {
            rows
        };
        index_rows * before.1 + regrown(&before.2, &after.2) * size_of::<Option<EvpnRibRoute>>()
    }

    /// Bytes each insert moved while one receiver's EVPN table fills to
    /// `count` rows, as `(rows before the insert, bytes)` for every insert
    /// that moved any, and whether a slab segment changed capacity once the
    /// first segment was full.
    fn evpn_growth_moves(count: u32) -> (Vec<(usize, usize)>, bool) {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut before = rib.evpn_growth_probe();
        let (mut moves, mut late_body_move) = (Vec::new(), false);
        for i in 0..count {
            rib.insert_evpn(evpn_mac_ip(i));
            let rows = i as usize;
            let after = rib.evpn_growth_probe();
            let bytes = evpn_moved_bytes(&before, &after, rows);
            if bytes != 0 {
                moves.push((rows, bytes));
            }
            let mut segments = before.2.iter().zip(&after.2);
            late_body_move |= rows >= SEGMENT && segments.any(|(old, new)| old != new);
            before = after;
        }
        (moves, late_body_move)
    }

    /// Keep the same load as the full-key index, with half the growth budget.
    const EVPN_BOUNDED_ROWS: u32 = 900_000;

    /// All private receivers of a family hold about the same rows, so they
    /// grow inside the same inbound message: what one insert moves is paid
    /// once per receiver in one RIB turn. One receiver's EVPN table filling
    /// to `EVPN_BOUNDED_ROWS` rows never moves more than 1 MiB of stored
    /// entries in one insert, and no slab segment reallocates once the
    /// first is full.
    /// Red proof: routes stored inline in the hash table move 5.96 MB at
    /// 28,672 rows, 11.9 MB at 57,344 and 23.9 MB at 114,688.
    #[test]
    fn evpn_growth_moves_at_most_one_mebibyte_per_insert() {
        let (moves, late_body_move) = evpn_growth_moves(EVPN_BOUNDED_ROWS);
        for (rows, bytes) in moves.iter().filter(|(_, bytes)| *bytes >= 1 << 20) {
            println!("EVPN_GROWTH rows={rows} moved_bytes={bytes}");
        }
        let worst = moves.iter().max_by_key(|(_, bytes)| *bytes).unwrap();
        assert!(
            worst.1 <= 1 << 20,
            "the insert after {} rows moved {} bytes of stored EVPN entries",
            worst.0,
            worst.1
        );
        assert!(!late_body_move, "a route moved after slot {SEGMENT}");
    }

    #[test]
    fn evpn_colliding_keys_survive_replacement_split_and_slot_reuse() {
        use crate::fast_hash::evpn::Fingerprint;
        use std::hash::BuildHasher;

        // Find a real collision rather than tying the fixture to one Fx version.
        let mut seen = HashMap::default();
        let (a, b) = (0..500_000)
            .find_map(|i| {
                let word = Fingerprint::of(&evpn_mac_ip(i).key());
                let digest = FastState::default().hash_one(word);
                seen.insert(digest, i).map(|prior| (prior, i))
            })
            .expect("fixture includes two keys with the same fingerprint");
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let first = evpn_mac_ip(a);
        let second = evpn_mac_ip(b);
        let (ka, kb) = (first.key(), second.key());
        assert_ne!(ka, kb);
        assert_eq!(Fingerprint::of(&ka), Fingerprint::of(&kb));
        rib.insert_evpn(first);
        assert!(!rib.remove_evpn(&kb));
        rib.insert_evpn(second.clone());
        rib.reserve_evpn_with(crate::fast_hash::SHARD_SPLIT_AT, &mut || {});
        let mut changed = second;
        changed.peer_router_id = Ipv4Addr::LOCALHOST;
        rib.insert_evpn(changed);
        assert_eq!(rib.evpn_len(), 2);
        assert_eq!(
            rib.get_evpn(&kb).unwrap().peer_router_id,
            Ipv4Addr::LOCALHOST
        );
        assert_eq!(rib.get_evpn(&ka).unwrap().key(), ka);
        let slot = rib.evpn_index.lookup(&rib.evpn_bodies, &ka).unwrap().0;
        assert!(rib.remove_evpn(&ka));
        let other = evpn_mac_ip(b + 1);
        let kc = other.key();
        rib.insert_evpn(other);
        assert_eq!(rib.evpn_bodies.get(slot).unwrap().key(), kc);
        assert!(rib.get_evpn(&ka).is_none());
        assert!(!rib.remove_evpn(&ka));
        assert_eq!(rib.get_evpn(&kc).unwrap().key(), kc);
        assert_eq!(
            rib.get_evpn(&kb).unwrap().peer_router_id,
            Ipv4Addr::LOCALHOST
        );
    }

    /// The EVPN index and slab stay one table through inserts, replacements,
    /// removals and every way of emptying it: each key reads back its own
    /// latest route, a walk yields exactly the stored keys, and freed slots
    /// are reused.
    #[test]
    fn evpn_index_and_slab_agree_through_churn() {
        const KEYS: u32 = 40_000;
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut model = std::collections::HashMap::new();
        let mut state = 0x9e37_79b9_u32;
        let check = |rib: &AdjRibOut, model: &std::collections::HashMap<u32, Ipv4Addr>| {
            assert_eq!(rib.evpn_len(), model.len());
            assert_eq!(rib.evpn_index.len(), model.len());
            assert_eq!(
                rib.iter_evpn().size_hint(),
                (model.len(), Some(model.len()))
            );
            let walked: std::collections::HashSet<_> =
                rib.iter_evpn().map(EvpnRibRoute::key).collect();
            assert_eq!(walked.len(), model.len());
            for (i, version) in model {
                let key = evpn_mac_ip(*i).key();
                assert!(walked.contains(&key));
                assert_eq!(rib.get_evpn(&key).unwrap().peer_router_id, *version);
            }
        };
        for step in 0..300_000_u32 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let i = (state >> 8) % KEYS;
            let key = evpn_mac_ip(i).key();
            if state >> 30 == 0 {
                assert_eq!(rib.remove_evpn(&key), model.remove(&i).is_some());
                assert!(rib.get_evpn(&key).is_none());
            } else {
                let mut route = evpn_mac_ip(i);
                route.peer_router_id = Ipv4Addr::from(step);
                rib.insert_evpn(route);
                model.insert(i, Ipv4Addr::from(step));
                assert_eq!(
                    rib.get_evpn(&key).unwrap().peer_router_id,
                    Ipv4Addr::from(step)
                );
            }
            assert!(rib.evpn_bodies.slot_count() <= KEYS as usize);
            if step % 50_000 == 49_999 {
                check(&rib, &model);
                match step / 50_000 {
                    1 => rib.clear(),
                    2 => rib.retire_with(&mut || {}),
                    3 => rib.release_evpn_with(&mut || {}),
                    _ => continue,
                }
                model.clear();
                check(&rib, &model);
                assert!(rib.is_empty_all_families());
            }
        }
    }

    /// The last doubling fills the first segment.
    const FIRST_SEGMENT_AT: usize = SEGMENT / 2;

    /// A small EVPN table keeps a small slab until it needs the second half.
    #[test]
    fn evpn_slab_reserves_its_first_segment_once() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let at = u32::try_from(FIRST_SEGMENT_AT).unwrap();
        (0..at).for_each(|i| rib.insert_evpn(evpn_mac_ip(i)));
        assert_eq!(rib.evpn_bodies.capacity(), FIRST_SEGMENT_AT);
        rib.insert_evpn(evpn_mac_ip(at));
        assert_eq!(rib.evpn_bodies.capacity(), SEGMENT);
    }

    /// A reserve for a known batch sizes the route slab as well as the
    /// index, so the batch's inserts allocate and copy no slab segment.
    #[test]
    fn evpn_reserve_sizes_the_slab_for_the_batch() {
        const BATCH: u32 = 100_000;
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        rib.reserve_evpn_with(BATCH as usize, &mut || {});
        let reserved = rib.evpn_bodies.segment_capacities();
        assert!(reserved.iter().sum::<usize>() >= BATCH as usize);
        (0..BATCH).for_each(|i| rib.insert_evpn(evpn_mac_ip(i)));
        assert_eq!(rib.evpn_bodies.segment_capacities(), reserved);
    }

    /// Bytes of one stored EVPN route slot.
    const EVPN_SLOT_BYTES: usize = size_of::<Option<EvpnRibRoute>>();

    /// One receiver's EVPN table driven the way a commit drives it: a
    /// checkpointed reserve for the batch's new rows, then the inserts.
    /// Each call is held to its growth bound as it runs.
    struct EvpnCommits {
        rib: AdjRibOut,
        /// Number of the next route that is new to the table.
        next: u32,
        /// New rows the last reserve still covers.
        covered: usize,
        /// Times the slab's first segment became a whole segment.
        promotions: usize,
        /// Per reserve and its inserts: rows before it, slab bytes moved
        /// and index bytes moved.
        commits: Vec<(usize, usize, usize)>,
    }

    impl EvpnCommits {
        fn new() -> Self {
            Self {
                rib: AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST))),
                next: 0,
                covered: 0,
                promotions: 0,
                commits: Vec::new(),
            }
        }

        /// Return the slab and index growth charges from `evpn_moved_bytes`.
        fn moved(&mut self, call: impl FnOnce(&mut AdjRibOut)) -> (usize, usize) {
            let rows = self.rib.evpn_len();
            let before = self.rib.evpn_growth_probe();
            call(&mut self.rib);
            let after = self.rib.evpn_growth_probe();
            let slab_only = |probe: &EvpnGrowthProbe| (Vec::new(), 0, probe.2.clone());
            let slab = evpn_moved_bytes(&slab_only(&before), &slab_only(&after), rows);
            let index = evpn_moved_bytes(&before, &after, rows) - slab;
            let whole = |probe: &EvpnGrowthProbe| probe.2.first() == Some(&SEGMENT);
            self.promotions += usize::from(!whole(&before) && whole(&after));
            let commit = self.commits.last_mut().expect("a reserve opens the commit");
            commit.1 += slab;
            commit.2 += index;
            (slab, index)
        }

        /// A reserve is checkpointed, so its bound is on what it moves
        /// between two checkpoints: the slab's first segment, at most
        /// `FIRST_SEGMENT_AT` slots (288 KiB), or the index's one
        /// table when it splits, at most 16,384 entries (128 KiB). Index
        /// tables regrow one entry per checkpoint, several tables in one
        /// call, so their sum has no fixed bound and is only recorded.
        fn reserve(&mut self, additional: usize) -> (usize, usize) {
            let rows = self.rib.evpn_len();
            let tables = self.rib.evpn_index.shards().len();
            self.commits.push((rows, 0, 0));
            let mut checkpoints = 0_usize;
            let (slab, index) =
                self.moved(|rib| rib.reserve_evpn_with(additional, &mut || checkpoints += 1));
            assert!(
                slab <= FIRST_SEGMENT_AT * EVPN_SLOT_BYTES,
                "the reserve of {additional} after {rows} rows moved {slab} bytes of routes"
            );
            if self.rib.evpn_index.shards().len() != tables {
                assert!(index <= 1 << 20, "the index split moved {index} bytes");
            }
            assert!(slab + index == 0 || checkpoints > 0, "an unpaced move");
            self.covered = additional;
            (slab, index)
        }

        /// Insert `count` routes that are new to the table. No insert
        /// moves more than 1 MiB, and one the last reserve covers moves no
        /// route and does not split the index.
        fn insert_new(&mut self, count: usize) {
            for _ in 0..count {
                let rows = self.rib.evpn_len();
                let tables = self.rib.evpn_index.shards().len();
                let route = evpn_mac_ip(self.next);
                self.next += 1;
                let (slab, index) = self.moved(|rib| rib.insert_evpn(route));
                assert!(
                    slab + index <= 1 << 20,
                    "the insert after {rows} rows moved {slab} bytes of routes and {index} of index"
                );
                if self.covered > 0 {
                    self.covered -= 1;
                    assert_eq!(slab, 0, "a reserved insert after {rows} rows moved routes");
                    assert_eq!(self.rib.evpn_index.shards().len(), tables, "split");
                }
            }
            assert_eq!(self.rib.evpn_len(), self.rib.evpn_index.len());
        }

        fn remove(&mut self, numbers: std::ops::Range<u32>) {
            for i in numbers {
                assert!(self.rib.remove_evpn(&evpn_mac_ip(i).key()));
            }
        }

        /// The first segment was made whole once if the table passed
        /// `FIRST_SEGMENT_AT` slots.
        fn assert_promoted_once(&self) {
            let passed = self.rib.evpn_bodies.slot_count() > FIRST_SEGMENT_AT;
            assert!(self.promotions <= 1, "{} promotions", self.promotions);
            assert!(!passed || self.promotions == 1, "never promoted");
        }
    }

    /// Consecutive commits under a readiness owner reserve 1,024 new rows
    /// each, from empty to past two slab segments. The slab's
    /// first segment is made whole once, inside the reserve of the message
    /// that crosses `FIRST_SEGMENT_AT` rows.
    #[test]
    fn evpn_batched_commits_promote_the_slab_inside_the_reserve() {
        const BATCH: usize = 1024;
        let mut run = EvpnCommits::new();
        while run.rib.evpn_len() < 2 * SEGMENT + 19 * BATCH {
            run.reserve(BATCH);
            run.insert_new(BATCH);
        }
        run.assert_promoted_once();
        for (rows, slab, index) in &run.commits {
            if slab + index >= 1 << 20 {
                println!("EVPN_COMMIT rows={rows} slab_bytes={slab} index_bytes={index}");
            }
        }
        let crossing = run.commits[FIRST_SEGMENT_AT / BATCH];
        assert_eq!(
            (crossing.0, crossing.1),
            (FIRST_SEGMENT_AT, FIRST_SEGMENT_AT * EVPN_SLOT_BYTES)
        );
        let routes_moved: usize = run.commits.iter().map(|commit| commit.1).sum();
        assert!(routes_moved < 2 * FIRST_SEGMENT_AT * EVPN_SLOT_BYTES);
    }

    /// A large reserve on an empty table allocates whole segments, so
    /// filling them moves no route.
    #[test]
    fn evpn_large_first_reserve_leaves_no_route_to_move() {
        let mut run = EvpnCommits::new();
        run.reserve(20_000);
        run.insert_new(20_000);
        run.assert_promoted_once();
        assert_eq!(run.commits, [(0, 0, 0)]);
    }

    /// Reserves of mixed sizes, some filled, some partly filled and some
    /// not at all, with inserts no reserve covers in between.
    #[test]
    fn evpn_interleaved_reserves_keep_every_call_bounded() {
        let mut run = EvpnCommits::new();
        for (reserve, insert) in [
            (1, 1),
            (FIRST_SEGMENT_AT - 2, FIRST_SEGMENT_AT - 2),
            (1, 1),
            (300, 0),
            (0, 0),
            (5, 300),
            (5000, 100),
            (1024, 2000),
            (70_000, 0),
            (3, 30_000),
            (100_000, 100_000),
            (1024, 1024),
        ] {
            run.reserve(reserve);
            run.insert_new(insert);
        }
        run.assert_promoted_once();
        assert!(run.rib.evpn_len() > 2 * SEGMENT);

        // Small reserves below the threshold, then one that crosses it.
        let mut run = EvpnCommits::new();
        for (reserve, insert) in [(700, 700), (900, 800), (500, 500), (1, 0), (1000, 1000)] {
            run.reserve(reserve);
            run.insert_new(insert);
        }
        run.assert_promoted_once();
    }

    /// Freed slots are reused before the slab grows: a reserve they cover
    /// moves nothing and does not promote, the inserts that reuse them
    /// move no route, and the first reserve beyond half a segment promotes.
    #[test]
    fn evpn_reserve_counts_freed_slots_before_promoting() {
        const BATCH: usize = 1024;
        let mut run = EvpnCommits::new();
        for _ in 0..FIRST_SEGMENT_AT / BATCH {
            run.reserve(BATCH);
            run.insert_new(BATCH);
        }
        run.remove(0..2000);
        assert_eq!(run.reserve(BATCH), (0, 0));
        assert_eq!(run.promotions, 0, "freed slots covered the reserve");
        run.insert_new(BATCH);
        assert_eq!(run.rib.evpn_bodies.slot_count(), FIRST_SEGMENT_AT);
        // 976 slots are free: this batch needs 48 new ones.
        let (slab, _) = run.reserve(BATCH);
        assert_eq!(slab, FIRST_SEGMENT_AT * EVPN_SLOT_BYTES);
        run.insert_new(BATCH);
        run.assert_promoted_once();

        // Without a reserve, an insert promotes only when no slot is free.
        let mut run = EvpnCommits::new();
        run.reserve(0);
        run.insert_new(FIRST_SEGMENT_AT);
        run.remove(0..10);
        run.insert_new(10);
        assert_eq!(run.promotions, 0, "freed slots took the inserts");
        run.insert_new(1);
        run.assert_promoted_once();
    }

    /// Every invariant that ties the EVPN index to its slab, against a
    /// model: each key reads back its latest route, no two keys share a
    /// slot, the slab holds no route the index does not name, and the
    /// family count and emptiness follow the model.
    fn evpn_agrees_with_model(rib: &AdjRibOut, model: &std::collections::BTreeMap<u32, u32>) {
        assert_eq!(rib.evpn_len(), model.len());
        assert_eq!(rib.evpn_index.len(), model.len());
        assert_eq!(rib.evpn_bodies.iter().count(), model.len(), "orphan slot");
        let walked: std::collections::BTreeMap<u32, u32> = rib
            .iter_evpn()
            .map(|route| {
                let rustbgpd_wire::EvpnRoute::MacIp(mac_ip) = &route.route else {
                    panic!("the model stores MAC/IP routes only");
                };
                let Some(IpAddr::V4(ip)) = mac_ip.ip else {
                    panic!("the model stores IPv4 hosts only");
                };
                (u32::from(ip), u32::from(route.peer_router_id))
            })
            .collect();
        assert_eq!(&walked, model);
        let mut handles: Vec<u32> = rib.evpn_index.values().copied().collect();
        handles.sort_unstable();
        handles.dedup();
        assert_eq!(handles.len(), model.len(), "two keys share a slot");
        let evpn: u64 = rib
            .family_counts()
            .into_iter()
            .filter(|(family, _)| *family == (Afi::L2Vpn, Safi::Evpn))
            .map(|(_, count)| count)
            .sum();
        assert_eq!(evpn, model.len() as u64);
        assert_eq!(rib.is_empty_all_families(), model.is_empty());
    }

    /// Random inserts, replacements, removals, reserves and resets (clear,
    /// retire, release) over `keys` keys. `grow` holds resets back and
    /// favors inserts so the table passes one slab segment. Returns the
    /// most rows the table held.
    fn evpn_model_run(seed: u64, keys: u32, ops: u32, grow: bool) -> usize {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut model = std::collections::BTreeMap::new();
        // Addresses of routes stored while the slab's first segment was
        // whole: from then on no stored route may move.
        let mut pinned = std::collections::BTreeMap::new();
        let (mut high, mut peak, mut insert_bias) = (0, 0, 3);
        let mut state = seed | 1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for step in 0..ops {
            let r = next();
            let i = u32::try_from((r >> 16) % u64::from(keys)).unwrap();
            let key = evpn_mac_ip(i).key();
            if step % 40_000 == 0 {
                insert_bias = if grow && step < ops / 2 {
                    4
                } else {
                    1 + next() % 4
                };
            }
            match r % 1000 {
                0 if (r >> 40) % 16 == 0 && !(grow && step < ops / 10 * 9) => {
                    evpn_agrees_with_model(&rib, &model);
                    match next() % 3 {
                        0 => rib.clear(),
                        1 => rib.retire_with(&mut || {}),
                        _ => rib.release_evpn_with(&mut || {}),
                    }
                    model.clear();
                    pinned.clear();
                    high = 0;
                    evpn_agrees_with_model(&rib, &model);
                    assert_eq!(rib.evpn_bodies.slot_count(), 0);
                }
                1 if (r >> 40) % 4 == 0 => {
                    let additional = usize::try_from(next() % 90_000).unwrap();
                    rib.reserve_evpn_with(additional, &mut || {});
                    assert_eq!(rib.evpn_len(), model.len());
                    if rib.evpn_bodies.capacity() < SEGMENT {
                        pinned.clear();
                    }
                }
                x if x % 5 < insert_bias => {
                    let replaced = model.insert(i, step).is_some();
                    let slots = rib.evpn_bodies.segment_capacities();
                    let slot_count = rib.evpn_bodies.slot_count();
                    let mut route = evpn_mac_ip(i);
                    route.peer_router_id = Ipv4Addr::from(step);
                    rib.insert_evpn(route);
                    high = high.max(model.len());
                    peak = peak.max(model.len());
                    let stored = rib.get_evpn(&key).unwrap();
                    assert_eq!(u32::from(stored.peer_router_id), step);
                    if replaced {
                        assert_eq!(rib.evpn_bodies.slot_count(), slot_count, "slot taken");
                        assert_eq!(rib.evpn_bodies.segment_capacities(), slots);
                        if let Some(address) = pinned.get(&i) {
                            assert!(std::ptr::eq(*address, stored), "replace moved it");
                        }
                    }
                    if rib.evpn_bodies.capacity() >= SEGMENT {
                        pinned.insert(i, std::ptr::from_ref(stored));
                    } else {
                        pinned.clear();
                    }
                }
                _ => {
                    assert_eq!(rib.remove_evpn(&key), model.remove(&i).is_some());
                    assert!(rib.get_evpn(&key).is_none());
                    assert!(!rib.remove_evpn(&key));
                    pinned.remove(&i);
                }
            }
            assert_eq!(rib.evpn_len(), model.len());
            // Freed slots are reused: the slab never outgrows the most rows
            // held since it was last emptied.
            assert!(rib.evpn_bodies.slot_count() <= high);
            if rib.evpn_bodies.slot_count() > FIRST_SEGMENT_AT {
                assert!(rib.evpn_bodies.capacity() >= SEGMENT);
            }
            if step % 64 == 0
                && let Some((&k, &address)) = pinned.range(i..).next()
            {
                let stored = rib.get_evpn(&evpn_mac_ip(k).key()).unwrap();
                assert!(std::ptr::eq(address, stored), "a stored route moved");
            }
            if step % 25_000 == 0 {
                evpn_agrees_with_model(&rib, &model);
            }
        }
        evpn_agrees_with_model(&rib, &model);
        peak
    }

    /// The EVPN index and slab against a model at four table sizes: under
    /// the first-segment reserve, around it, and past one slab segment.
    #[test]
    fn evpn_index_and_slab_follow_a_model() {
        for (seed, keys, ops) in [
            (0x2545_f491_4f6c_dd1d, 48, 40_000),
            (0x6a09_e667_f3bc_c909, 700, 80_000),
            (0xbb67_ae85_84ca_a73b, 24_000, 200_000),
        ] {
            evpn_model_run(seed, keys, ops, false);
        }
        let peak = evpn_model_run(0x9e37_79b9_7f4a_7c15, 150_000, 400_000, true);
        assert!(peak > SEGMENT, "the large run held only {peak} rows");
    }

    /// The labeled handle index and its prefix index are sharded maps: no
    /// insert rehashes more than `SHARD_SPLIT_AT` entries.
    #[test]
    fn labeled_maps_grow_by_at_most_one_shard_split_per_insert() {
        for (name, capacity) in [
            (
                "Adj-RIB-Out labeled index",
                (|rib: &AdjRibOut| rib.labeled_index.capacity()) as fn(&AdjRibOut) -> usize,
            ),
            ("Adj-RIB-Out labeled prefix index", |rib: &AdjRibOut| {
                rib.labeled_key_path_ids.capacity()
            }),
        ] {
            crate::fast_hash::assert_growth_bounded_by(
                name,
                &mut AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST))),
                |rib, i| rib.insert_labeled(labeled_host(i)),
                capacity,
                PAST_SHARD_DOUBLING,
                crate::fast_hash::SHARD_SPLIT_AT,
            );
        }
    }

    /// Worst single insert while one receiver's EVPN and labeled maps fill,
    /// on the public insert path. Run with
    /// `cargo test -p rustbgpd-rib --profile scale --lib -- --ignored
    /// adj_rib_out_resize_probe --nocapture --test-threads=1`.
    #[test]
    #[ignore = "measurement"]
    fn adj_rib_out_resize_probe() {
        fn worst<R>(routes: Vec<R>, mut insert: impl FnMut(&mut AdjRibOut, R)) -> f64 {
            let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            let mut worst = std::time::Duration::ZERO;
            for route in routes {
                let started = Instant::now();
                insert(&mut rib, route);
                worst = worst.max(started.elapsed());
            }
            worst.as_secs_f64() * 1e3
        }
        for count in [100_000_u32, 300_000, 1_000_000] {
            let evpn = worst(
                (0..count).map(evpn_mac_ip).collect(),
                AdjRibOut::insert_evpn,
            );
            let labeled = worst(
                (0..count).map(labeled_host).collect(),
                AdjRibOut::insert_labeled,
            );
            println!("RESIZE routes={count} evpn_worst_ms={evpn:.1} labeled_worst_ms={labeled:.1}");
        }
        // The slowest EVPN insert within 4,096 rows of each row count at
        // which the index regrows (its 16 shards cross close together), and
        // the slowest of the whole fill with its row.
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut slowest = [std::time::Duration::ZERO; 3];
        let mut worst = (std::time::Duration::ZERO, 0);
        for (i, route) in (0..120_000_usize).zip((0..).map(evpn_mac_ip)) {
            let started = Instant::now();
            rib.insert_evpn(route);
            let elapsed = started.elapsed();
            worst = worst.max((elapsed, i));
            for (slot, at) in slowest.iter_mut().zip([28_672_usize, 57_344, 114_688]) {
                if at.abs_diff(i) < 4096 {
                    *slot = (*slot).max(elapsed);
                }
            }
        }
        println!(
            "RESIZE evpn_threshold_us={:?} worst_us={} at_row={}",
            slowest.map(|d| d.as_micros()),
            worst.0.as_micros(),
            worst.1
        );
    }

    fn prefix_a() -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24))
    }

    fn prefix_b() -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24))
    }

    fn bgpls_nlri(payload_suffix: u8) -> rustbgpd_wire::bgpls::BgpLsNlri {
        let bytes = [0xfd, 0xe8, 0, 3, 0xaa, 0xbb, payload_suffix];
        rustbgpd_wire::bgpls::decode_bgpls_nlri(&bytes)
            .expect("fixture BGP-LS NLRI decodes")
            .pop()
            .expect("fixture contains one NLRI")
    }

    fn make_bgpls_route(
        family: BgpLsFamily,
        nlri: rustbgpd_wire::bgpls::BgpLsNlri,
        peer_oct: u8,
    ) -> BgpLsRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        BgpLsRibRoute {
            family,
            nlri,
            next_hop: peer.addr(),
            peer,
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: crate::route::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, peer_oct),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    fn vpn_nlri(addr: [u8; 4], len: u8, label: u32) -> VpnNlri {
        VpnNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher::new([0, 0, 0, 0, 0, 0, 0, 1]),
            prefix: VpnPrefix::v4(Ipv4Addr::from(addr), len).unwrap(),
        }
    }

    mod vpn;

    fn make_vpn_route(nlri: VpnNlri, peer_oct: u8) -> VpnRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        VpnRibRoute {
            nlri,
            next_hop: peer.addr(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer,
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: crate::route::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, peer_oct),
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id: 0,
        }
    }

    /// A batch whose keys all land in one nearly full shard must reserve
    /// that shard's headroom, so committing it never rehashes a shard.
    #[test]
    fn vpn_reservation_covers_a_batch_skewed_into_one_shard() {
        use crate::fast_hash::{SHARD_SPLIT_AT, shard_index};
        let route = |n: u32| make_vpn_route(vpn_nlri((0x0a00_0000 + n).to_be_bytes(), 32, 100), 1);
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let split = u32::try_from(SHARD_SPLIT_AT).unwrap() + 1;
        for n in 0..split {
            rib.insert_vpn(route(n));
        }
        assert_eq!(rib.vpn_shard_count(), crate::fast_hash::SHARDS);
        let shard = |n| shard_index(&crate::fast_hash::evpn::Fingerprint::of(&route(n).key()));
        let target = shard(0);
        let mut fresh = (split..).filter(|&n| shard(n) == target);
        let headroom = |rib: &AdjRibOut| {
            let shard = &rib.vpn_routes.shards()[target];
            shard.capacity() - shard.len()
        };
        while headroom(&rib) > 1 {
            rib.insert_vpn(route(fresh.next().unwrap()));
        }
        let batch: Vec<_> = fresh.take(2).map(route).collect();
        rib.reserve_vpn_with(&batch, &mut || {});
        let capacities = |rib: &AdjRibOut| {
            let routes: Vec<_> = rib
                .vpn_routes
                .shards()
                .iter()
                .map(crate::fast_hash::Shard::capacity)
                .collect();
            let index: Vec<_> = (rib.vpn_key_path_ids.shards().iter())
                .map(crate::fast_hash::Shard::capacity)
                .collect();
            (routes, index, rib.vpn_bodies.segment_capacities())
        };
        let reserved = capacities(&rib);
        for route in batch {
            rib.insert_vpn(route);
        }
        assert_eq!(capacities(&rib), reserved, "commit grew a reserved shard");
    }

    #[test]
    fn vpn_insert_remove_iter_isolated_from_unicast_index() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = VpnRibRouteKey {
            nlri_key: nlri.key(),
            path_id: 0,
        };

        rib.insert_vpn(make_vpn_route(nlri.clone(), 1));
        assert_eq!(rib.vpn_len(), 1);
        assert_eq!(rib.iter_vpn().count(), 1);
        assert_eq!(rib.len(), 0);
        assert!(rib.path_ids_for_prefix(&prefix_a()).is_empty());

        // Same RD + prefix + path_id replaces in place.
        rib.insert_vpn(make_vpn_route(nlri, 2));
        assert_eq!(rib.vpn_len(), 1, "same key should replace");
        assert_eq!(
            rib.get_vpn(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );

        assert!(rib.remove_vpn(&key));
        assert_eq!(rib.vpn_len(), 0);
        assert!(!rib.remove_vpn(&key));
    }

    fn make_labeled_route(addr: [u8; 4], len: u8, path_id: u32, peer_oct: u8) -> LabeledRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        LabeledRibRoute {
            nlri: rustbgpd_wire::LabeledNlri {
                labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(addr), len)),
            },
            next_hop: peer.addr(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer,
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: crate::route::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, peer_oct),
            is_stale: false,
            is_llgr_stale: false,
            path_id,
        }
    }

    #[test]
    fn labeled_insert_remove_iter_isolated_from_unicast_index() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        // Same prefix as prefix_a() to prove the tables cannot collide.
        let route = make_labeled_route([10, 0, 0, 0], 24, 0, 1);
        let key = route.key();

        rib.insert_labeled(route);
        assert_eq!(rib.labeled_len(), 1);
        assert_eq!(rib.iter_labeled().count(), 1);
        assert_eq!(rib.len(), 0);
        assert_eq!(rib.vpn_len(), 0);
        assert!(rib.path_ids_for_prefix(&prefix_a()).is_empty());

        // Same prefix + path_id replaces in place.
        rib.insert_labeled(make_labeled_route([10, 0, 0, 0], 24, 0, 2));
        assert_eq!(rib.labeled_len(), 1, "same key should replace");
        assert_eq!(
            rib.get_labeled(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );

        assert!(rib.remove_labeled(&key));
        assert_eq!(rib.labeled_len(), 0);
        assert!(!rib.remove_labeled(&key));
    }

    #[test]
    fn labeled_index_tracks_add_path_multiple_ids() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let prefix = prefix_a();

        assert_eq!(rib.labeled_path_ids_for_key(&prefix).len(), 0);
        rib.insert_labeled(make_labeled_route([10, 0, 0, 0], 24, 1, 1));
        rib.insert_labeled(make_labeled_route([10, 0, 0, 0], 24, 2, 1));
        rib.insert_labeled(make_labeled_route([10, 0, 0, 0], 24, 3, 1));

        let mut ids = rib.labeled_path_ids_for_key(&prefix).to_vec();
        ids.sort_unstable();
        assert_eq!(ids, [1, 2, 3]);

        rib.remove_labeled(&LabeledRibRouteKey { prefix, path_id: 2 });
        let mut ids = rib.labeled_path_ids_for_key(&prefix).to_vec();
        ids.sort_unstable();
        assert_eq!(ids, [1, 3]);

        rib.remove_labeled(&LabeledRibRouteKey { prefix, path_id: 1 });
        rib.remove_labeled(&LabeledRibRouteKey { prefix, path_id: 3 });
        assert_eq!(rib.labeled_path_ids_for_key(&prefix).len(), 0);
    }

    fn make_rtc_route(local_admin: u32, peer_oct: u8) -> RtcRibRoute {
        // 2-octet-AS RT:65001:<local_admin>, origin AS 65001, full /96.
        let rt = 0x0002_FDE9_0000_0000_u64 | u64::from(local_admin);
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        RtcRibRoute {
            nlri: RtcNlri::new(65001, rt, 96).unwrap(),
            next_hop: peer.addr(),
            peer,
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: crate::route::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, peer_oct),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    #[test]
    fn rtc_insert_remove_iter_isolated_from_unicast_index() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let route = make_rtc_route(100, 1);
        let key = route.key();

        rib.insert_rtc(route);
        assert_eq!(rib.rtc_len(), 1);
        assert_eq!(rib.iter_rtc().count(), 1);
        assert_eq!(rib.len(), 0);
        assert_eq!(rib.vpn_len(), 0);
        assert!(rib.path_ids_for_prefix(&prefix_a()).is_empty());

        // Same NLRI + path_id replaces in place.
        rib.insert_rtc(make_rtc_route(100, 2));
        assert_eq!(rib.rtc_len(), 1, "same key should replace");
        assert_eq!(
            rib.get_rtc(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );

        assert!(rib.remove_rtc(&key));
        assert_eq!(rib.rtc_len(), 0);
        assert!(!rib.remove_rtc(&key));
    }

    #[test]
    fn index_tracks_single_best_insert_withdraw() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let p = prefix_a();

        assert!(rib.path_ids_for_prefix(&p).is_empty());
        rib.insert(make_route(p, 0));
        assert_eq!(rib.path_ids_for_prefix(&p).as_slice(), [0]);

        assert!(rib.withdraw(&p, 0));
        assert!(rib.path_ids_for_prefix(&p).is_empty());
        assert!(!rib.withdraw(&p, 0));
    }

    #[test]
    fn index_tracks_add_path_multiple_ids() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let p = prefix_a();

        rib.insert(make_route(p, 1));
        rib.insert(make_route(p, 2));
        rib.insert(make_route(p, 3));

        let mut ids = rib.path_ids_for_prefix(&p).to_vec();
        ids.sort_unstable();
        assert_eq!(ids, [1, 2, 3]);

        rib.withdraw(&p, 2);
        let mut ids = rib.path_ids_for_prefix(&p).to_vec();
        ids.sort_unstable();
        assert_eq!(ids, [1, 3]);
    }

    #[test]
    fn checkpointed_unicast_mutations_cover_index_updates() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let prefix = prefix_a();
        let mut checkpoints = 0;

        rib.insert_with(make_route(prefix, 1), &mut || checkpoints += 1);
        rib.insert_with(make_route(prefix, 2), &mut || checkpoints += 1);

        // Increasing IDs append without walking earlier siblings.
        assert!(checkpoints >= 10);
        assert_eq!(rib.path_ids_for_prefix(&prefix).as_slice(), [1, 2]);

        checkpoints = 0;
        rib.insert_with(make_route(prefix, 0), &mut || checkpoints += 1);
        assert!(
            checkpoints >= 9,
            "search and both shifted pairs are covered"
        );
        checkpoints = 0;
        assert!(rib.withdraw_with(&prefix, 0, &mut || checkpoints += 1));
        assert!(
            checkpoints >= 8,
            "search and both shifted pairs are covered"
        );
        assert_eq!(rib.path_ids_for_prefix(&prefix).as_slice(), [1, 2]);

        checkpoints = 0;
        assert!(rib.withdraw_with(&prefix, 2, &mut || checkpoints += 1));
        assert!(checkpoints >= 6);
        assert_eq!(rib.path_ids_for_prefix(&prefix).as_slice(), [1]);

        checkpoints = 0;
        assert!(rib.withdraw_with(&prefix, 1, &mut || checkpoints += 1));
        assert!(checkpoints >= 7);
        assert!(rib.path_ids_for_prefix(&prefix).is_empty());
    }

    #[test]
    fn a_large_unicast_hint_defers_later_segments_to_the_batch() {
        let mut rib = AdjRibOut::with_hint(PeerId::LOCAL, 1_000_000);
        assert_eq!(rib.bench_route_capacity(), SEGMENT);
        let mut checkpoints = 0;
        rib.reserve_unicast_with(150_000, &mut || checkpoints += 1);
        assert_eq!(checkpoints, 2 * (150_000_usize.div_ceil(SEGMENT) - 1));
        assert!(rib.bench_route_capacity() >= 150_000);
    }

    /// A private table published before the feed arrives starts with one
    /// slot. Charge initialized slots even if the allocator grows in place.
    fn check_unicast_slab_growth(batch: u32) {
        use crate::test_support::GROWING_SLAB_SLOTS;

        const ROWS: u32 = 65_536 + 1024;
        let mut rib = AdjRibOut::with_capacity(PeerId::LOCAL, 1);
        let prefix = |i: u32| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(i << 8), 24));
        let mut peak = 0;
        let mut fill = |rib: &mut AdjRibOut, start: u32, end: u32| {
            for first in (start..end).step_by(batch as usize) {
                let limit = (first + batch).min(end);
                let before = GROWING_SLAB_SLOTS.get();
                if batch > 1 {
                    rib.reserve_unicast_with((limit - first) as usize, &mut || {});
                }
                for i in first..limit {
                    rib.insert(make_route(prefix(i), i));
                }
                peak = peak.max(GROWING_SLAB_SLOTS.get() - before);
            }
        };

        fill(&mut rib, 0, ROWS);
        for i in 4095..4097 {
            assert!(rib.withdraw(&prefix(i), i));
            assert!(rib.get(&prefix(i), i).is_none());
        }
        rib.shrink_unicast_to_fit();
        fill(&mut rib, 4095, 4097);
        assert_eq!(rib.routes.slot_count(), ROWS as usize, "reuse both holes");
        fill(&mut rib, ROWS, ROWS + 4096);
        for i in 0..ROWS + 4096 {
            let route = rib.get(&prefix(i), i).unwrap();
            assert_eq!((route.prefix, route.path_id), (prefix(i), i));
            if !(4095..4097).contains(&i) {
                assert_eq!(rib.handle(&prefix(i), i), Some(i));
            }
        }
        assert!(peak <= 4096, "batch {batch} moved {peak} route slots");
    }

    #[test]
    fn unicast_slab_growth_in_update_batches() {
        check_unicast_slab_growth(1024);
    }

    #[test]
    fn unicast_slab_growth_in_single_inserts() {
        check_unicast_slab_growth(1);
    }

    /// Bytes each insert moved while one unicast table fills with `count`
    /// distinct /24s in a fixed scattered order, as `(rows before the
    /// insert, bytes)` for every insert that moved any. The trie's vectors
    /// and the slab's first segment double, so the capacity an insert adds
    /// is the size of the buffer it had to move.
    fn unicast_growth_moves(count: u32) -> Vec<(u32, usize)> {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let template = make_route(prefix_a(), 0);
        let probe = |rib: &AdjRibOut| {
            let slab = rib.routes.segment_capacities();
            (rib.bench_prefix_index_mem_size(), slab)
        };
        let mut before = probe(&rib);
        let mut moves = Vec::new();
        for row in 0..count {
            // A bijection on 21 bits, repeated until it lands below `count`:
            // every index once, in an order like a hash table's.
            let mut index = row;
            loop {
                index = index.wrapping_mul(0x9E37_79B1) & 0x1F_FFFF;
                index ^= index >> 11;
                index = index.wrapping_mul(0x85EB_CA6B) & 0x1F_FFFF;
                index ^= index >> 7;
                if index < count {
                    break;
                }
            }
            let mut route = template.clone();
            route.prefix = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from((1 << 24) + (index << 8)),
                24,
            ));
            rib.insert(route);
            let after = probe(&rib);
            let regrown = before
                .1
                .iter()
                .zip(&after.1)
                .filter(|(old, new)| old != new);
            let slab = regrown.map(|(old, _)| *old).sum::<usize>() * size_of::<Option<Route>>();
            let bytes = after.0 - before.0 + slab;
            if bytes != 0 {
                moves.push((row, bytes));
            }
            before = after;
        }
        assert_eq!(rib.len(), count as usize);
        moves
    }

    /// Every unicast receiver and group table holds one trie cell per
    /// prefix in a vector that doubles by copying, and nothing can reserve
    /// it. Filling one table with 1.2M prefixes never moves more than 6 MiB
    /// in one insert, across the doubling at 1,048,576 cells.
    /// Red proof: a 24-byte cell moves 25,165,824 bytes at that doubling.
    ///
    /// The cells a table needs depend on the order its prefixes arrive in:
    /// this order crosses 1,048,576 cells at 581,000 prefixes and sorted
    /// order at 1,048,568, while filling the trie nodes in strict rotation
    /// crosses 2,097,152 cells at 660,759 and moves 8 MiB there. The trie's
    /// node vector (16 bytes a slot) doubles the same way; these dense /24s
    /// are its best case, 2 MiB.
    #[test]
    fn unicast_trie_growth_moves_at_most_six_mebibytes_per_insert() {
        let moves = unicast_growth_moves(1_200_000);
        for (rows, bytes) in moves.iter().filter(|(_, bytes)| *bytes >= 1 << 20) {
            println!("UNICAST_GROWTH rows={rows} moved_bytes={bytes}");
        }
        let worst = moves.iter().max_by_key(|(_, bytes)| *bytes).unwrap();
        assert!(
            worst.1 <= 6 << 20,
            "the insert after {} rows moved {} bytes",
            worst.0,
            worst.1
        );
        assert!(
            moves.iter().any(|(_, bytes)| *bytes >= 4 << 20),
            "the fill never crossed 1,048,576 trie cells"
        );
    }

    /// A route handle and a list slot each have 31 bits, and the last list
    /// slot is not the value of a cell the trie has just created.
    #[test]
    fn path_cell_limits_are_exact() {
        let top = PathCell::LIST;
        assert_eq!(PathCell::one(top - 1).route(), Ok(top - 1));
        assert_eq!(PathCell::list(0).route(), Err(0));
        assert_eq!(PathCell::list(top - 2).route(), Err(top - 2));
        assert_ne!(PathCell::list(top - 2), PathCell::VACANT);
        assert!(std::panic::catch_unwind(|| PathCell::one(top)).is_err());
        assert!(std::panic::catch_unwind(|| PathCell::list(top - 1)).is_err());
    }

    fn model_prefix(index: u32) -> Prefix {
        if index.is_multiple_of(2) {
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(0x0a00_0000 + (index << 8)),
                24,
            ))
        } else {
            let addr = std::net::Ipv6Addr::new(
                0x2001,
                0xdb8,
                u16::try_from(index).unwrap(),
                0,
                0,
                0,
                0,
                0,
            );
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, 48))
        }
    }

    /// Every unicast accessor agrees with a plain ordered map through
    /// inserts, replacements, second paths, withdrawals back to one path and
    /// to none, re-inserts and every way of emptying the table, for both
    /// families. A prefix keeps a path list only while it has two or more
    /// paths, and freed lists and route slots are reused.
    #[test]
    fn unicast_cells_follow_a_model() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let mut model = BTreeMap::<Prefix, BTreeMap<u32, Route>>::new();
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |bound: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            u32::try_from(seed >> 33).unwrap() % bound
        };
        let (mut promoted, mut demoted, mut emptied) = (0, 0, 0);
        for step in 0..20_000_u32 {
            let prefix = model_prefix(next(PREFIXES));
            let path_id = next(PATH_IDS) * 7;
            match next(100) {
                0 => {
                    match next(5) {
                        0 => rib.clear_unicast(),
                        1 => rib.release_unicast(),
                        2 => rib.release_unicast_with(&mut || {}),
                        3 => rib.clear(),
                        _ => rib.retire_with(&mut || {}),
                    }
                    model.clear();
                    emptied += 1;
                }
                1..=55 => {
                    let mut route = make_route(prefix, path_id);
                    route.next_hop = IpAddr::V4(Ipv4Addr::from(step));
                    // Listing order is by source peer before path ID.
                    route.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::from(100 - path_id)));
                    let paths = model.entry(prefix).or_default();
                    promoted += usize::from(paths.len() == 1 && !paths.contains_key(&path_id));
                    paths.insert(path_id, route.clone());
                    let action = model_action(&route);
                    rib.insert_with_next_hop(route, action, &mut || {});
                }
                _ => {
                    let paths = model.get_mut(&prefix);
                    let existed = paths.is_some_and(|paths| {
                        let existed = paths.remove(&path_id).is_some();
                        demoted += usize::from(existed && paths.len() == 1);
                        existed
                    });
                    model.retain(|_, paths| !paths.is_empty());
                    assert_eq!(rib.withdraw(&prefix, path_id), existed, "step {step}");
                }
            }
            assert_unicast_matches(&rib, &model, step);
        }
        assert!(
            promoted > 500 && demoted > 500 && emptied > 50,
            "the walk covered each change"
        );
    }

    const PREFIXES: u32 = 12;
    const PATH_IDS: u32 = 5;
    type Row = (Prefix, u32, IpAddr, PeerId);

    fn row(route: &Route) -> Row {
        (route.prefix, route.path_id, route.next_hop, route.peer)
    }

    /// The next-hop action the model admits a route with, from its next hop.
    fn model_action(route: &Route) -> Option<NextHopAction> {
        let IpAddr::V4(next_hop) = route.next_hop else {
            return None;
        };
        match u32::from(next_hop) % 3 {
            0 => None,
            1 => Some(NextHopAction::Self_),
            _ => Some(NextHopAction::Specific(route.next_hop)),
        }
    }

    fn assert_unicast_matches(
        rib: &AdjRibOut,
        model: &BTreeMap<Prefix, BTreeMap<u32, Route>>,
        step: u32,
    ) {
        {
            let rows = model.values().map(BTreeMap::len).sum::<usize>();
            assert_eq!(rib.len(), rows, "step {step}");
            let v6 = model.keys().filter(|p| matches!(p, Prefix::V6(_))).count();
            assert_eq!(rib.unicast_prefix_count(Afi::Ipv6), v6);
            assert_eq!(rib.unicast_prefix_count(Afi::Ipv4), model.len() - v6);
            for index in 0..PREFIXES {
                let prefix = model_prefix(index);
                let paths = model.get(&prefix).cloned().unwrap_or_default();
                let ids: Vec<u32> = paths.keys().copied().collect();
                assert_eq!(
                    rib.path_ids_for_prefix(&prefix).to_vec(),
                    ids,
                    "step {step}"
                );
                assert_eq!(
                    rib.iter_prefix(&prefix).map(row).collect::<Vec<_>>(),
                    paths.values().map(row).collect::<Vec<_>>(),
                    "step {step}"
                );
                for path_id in (0..PATH_IDS * 7).chain([u32::MAX, 1 << 31]) {
                    assert_eq!(
                        rib.get(&prefix, path_id).map(row),
                        paths.get(&path_id).map(row),
                        "step {step}"
                    );
                    assert_eq!(
                        rib.next_hop_override(&prefix, path_id).cloned(),
                        paths.get(&path_id).and_then(model_action),
                        "step {step}"
                    );
                }
            }
            let mut ordered: Vec<&Route> = model.values().flat_map(BTreeMap::values).collect();
            ordered.sort_unstable_by_key(|route| route_query_key(route));
            assert_eq!(
                rib.iter_ordered_from(None).map(row).collect::<Vec<_>>(),
                ordered.into_iter().map(row).collect::<Vec<_>>(),
                "step {step}"
            );
            let mut stored: Vec<Row> = rib.iter().map(row).collect();
            stored.sort_unstable();
            let flat = model.values().flat_map(BTreeMap::values);
            assert_eq!(stored, flat.map(row).collect::<Vec<_>>(), "step {step}");

            let lists = model.values().filter(|paths| paths.len() >= 2).count();
            assert_eq!(
                rib.path_lists.len(),
                lists,
                "step {step}: a path list leaked"
            );
            assert!(
                rib.path_lists.slot_count() <= PREFIXES as usize,
                "list slots are reused"
            );
            assert!(rib.routes.slot_count() <= (PREFIXES * PATH_IDS) as usize);
        }
    }

    /// The cell of a prefix names its route while it has one path and a
    /// path list while it has more, whichever path arrives or leaves first.
    #[test]
    fn unicast_cell_is_a_handle_for_one_path_and_a_list_for_more() {
        for prefix in [model_prefix(0), model_prefix(1)] {
            for (first, second) in [(3, 8), (8, 3)] {
                let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
                // Another prefix's list holds slot 0 throughout.
                rib.insert(make_route(prefix_b(), 1));
                rib.insert(make_route(prefix_b(), 2));
                rib.insert(make_route(prefix, first));
                let handle = rib.handle(&prefix, first).unwrap();
                let cell = |rib: &AdjRibOut| rib.prefix_path_ids.get(&prefix).copied();
                assert_eq!(cell(&rib), Some(PathCell(handle)));
                assert_eq!(rib.path_lists.len(), 1);

                rib.insert(make_route(prefix, second));
                assert_eq!(cell(&rib), Some(PathCell(1 | PathCell::LIST)));
                assert_eq!(rib.path_ids_for_prefix(&prefix).as_slice(), [3, 8]);
                assert_eq!(rib.handle(&prefix, first), Some(handle));
                assert_eq!(rib.path_lists.len(), 2);

                assert!(rib.withdraw(&prefix, first));
                let survivor = rib.handle(&prefix, second).unwrap();
                assert_eq!(cell(&rib), Some(PathCell(survivor)));
                assert_eq!(rib.path_ids_for_prefix(&prefix).as_slice(), [second]);
                assert_eq!(rib.path_lists.len(), 1);
                assert!(!rib.withdraw(&prefix, first));

                rib.insert(make_route(prefix, first));
                assert_eq!(
                    cell(&rib),
                    Some(PathCell(1 | PathCell::LIST)),
                    "the freed list slot"
                );
                assert_eq!(rib.path_lists.slot_count(), 2);
                assert!(rib.withdraw(&prefix, first));
                assert!(rib.withdraw(&prefix, second));
                assert_eq!(cell(&rib), None);
                assert_eq!(rib.path_ids_for_prefix(&prefix_b()).as_slice(), [1, 2]);
                assert_eq!(rib.len(), 2);
            }
        }
    }

    #[test]
    fn index_handles_duplicate_insert() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let p = prefix_a();

        rib.insert(make_route(p, 0));
        rib.insert(make_route(p, 0)); // replace, not duplicate
        assert_eq!(rib.path_ids_for_prefix(&p).as_slice(), [0]);
        assert_eq!(rib.len(), 1);
    }

    #[test]
    fn index_isolated_per_prefix() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let pa = prefix_a();
        let pb = prefix_b();

        rib.insert(make_route(pa, 0));
        rib.insert(make_route(pb, 0));
        rib.insert(make_route(pb, 1));

        assert_eq!(rib.path_ids_for_prefix(&pa).as_slice(), [0]);
        let mut ids_b = rib.path_ids_for_prefix(&pb).to_vec();
        ids_b.sort_unstable();
        assert_eq!(ids_b, [0, 1]);

        rib.withdraw(&pa, 0);
        assert!(rib.path_ids_for_prefix(&pa).is_empty());
        assert_eq!(rib.path_ids_for_prefix(&pb).len(), 2);
    }

    #[test]
    fn clear_resets_index() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        rib.insert(make_route(prefix_a(), 0));
        rib.insert(make_route(prefix_b(), 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(13), 1));

        rib.clear();
        assert!(rib.path_ids_for_prefix(&prefix_a()).is_empty());
        assert!(rib.path_ids_for_prefix(&prefix_b()).is_empty());
        assert!(rib.is_empty());
        assert_eq!(rib.bgpls_len(), 0);
    }

    #[test]
    fn clear_unicast_keeps_capacity_and_other_families() {
        let mut rib =
            AdjRibOut::with_capacity(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)), 64);
        rib.insert(make_route(prefix_a(), 0));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(15), 1));
        let capacity = rib.bench_route_capacity();

        rib.clear_unicast();

        assert!(rib.is_empty());
        assert_eq!(rib.bench_route_capacity(), capacity);
        assert_eq!(rib.vpn_len(), 1);
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn release_unicast_drops_capacity_and_keeps_other_families() {
        let mut rib =
            AdjRibOut::with_capacity(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)), 64);
        rib.insert(make_route(prefix_a(), 0));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(16), 1));
        assert!(rib.bench_route_capacity() >= 64);

        rib.release_unicast();

        assert!(rib.is_empty());
        assert_eq!(rib.bench_route_capacity(), 0);
        assert_eq!(rib.vpn_len(), 1);
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn release_unicast_with_checkpoints_keeps_other_families() {
        let mut rib =
            AdjRibOut::with_capacity(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)), 8);
        rib.insert(make_route(prefix_a(), 1));
        rib.insert(make_route(prefix_a(), 2));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(19), 1));
        let mut checkpoints = 0;

        rib.release_unicast_with(&mut || checkpoints += 1);

        assert!(checkpoints > 0);
        assert_eq!(rib.len(), 0);
        assert!(rib.path_ids_for_prefix(&prefix_a()).is_empty());
        assert_eq!(rib.vpn_len(), 1);
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn clear_vpn_keeps_capacity_and_other_families() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for octet in 1..=64 {
            rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, octet, 0], 24, 100), 1));
        }
        rib.insert(make_route(prefix_a(), 0));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(17), 1));
        let capacities = rib.bench_vpn_capacities();

        rib.clear_vpn();

        assert_eq!(rib.vpn_len(), 0);
        assert_eq!(rib.bench_vpn_capacities(), capacities);
        assert!(rib.get(&prefix_a(), 0).is_some());
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn release_vpn_drops_capacity_and_keeps_other_families() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for octet in 1..=64 {
            rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, octet, 0], 24, 100), 1));
        }
        rib.insert(make_route(prefix_a(), 0));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(18), 1));
        let capacities = rib.bench_vpn_capacities();
        assert!(capacities.0 > 0 && capacities.1 > 0);

        rib.release_vpn();

        assert_eq!(rib.vpn_len(), 0);
        assert_eq!(rib.bench_vpn_capacities(), (0, 0));
        assert!(rib.get(&prefix_a(), 0).is_some());
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn release_vpn_with_checkpoints_keeps_other_families() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        rib.insert(make_route(prefix_a(), 0));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 2, 0], 24, 100), 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(20), 1));
        let mut checkpoints = 0;

        rib.release_vpn_with(&mut || checkpoints += 1);

        assert!(checkpoints > 0);
        assert_eq!(rib.vpn_len(), 0);
        assert_eq!(
            rib.vpn_path_ids_for_key(&vpn_nlri([10, 0, 1, 0], 24, 100).key())
                .len(),
            0
        );
        assert_eq!(rib.len(), 1);
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn detached_retirement_pages_every_advertised_family_and_add_path() {
        use std::sync::Arc;

        let mut rib = AdjRibOut::new(PeerId::LOCAL).with_vpn_key_log();
        let mut owners = Vec::new();
        for id in 0..5 {
            let mut route = make_route(prefix_a(), id);
            route.peer = PeerId::LOCAL;
            owners.push(Arc::downgrade(&route.attributes));
            let source = LocalExportSource::from_route(&route);
            let action = if id == 0 {
                NextHopAction::Self_
            } else {
                NextHopAction::Specific(route.next_hop)
            };
            rib.insert_with_next_hop(route, Some(action), &mut || {});
            rib.set_local_export_source((prefix_a(), id), source);
        }
        // This slab hole must consume the first unit.
        rib.insert(make_route(prefix_b(), 0));
        rib.withdraw(&prefix_b(), 0);
        let flowspec = crate::test_support::make_flowspec_route(Ipv4Addr::LOCALHOST);
        let evpn = evpn_mac_ip(7);
        let bgpls = make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(3), 1);
        let vpn = make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1);
        let labeled = labeled_host(4);
        let rtc = make_rtc_route(102, 1);
        for attrs in [
            &flowspec.attributes,
            &evpn.attributes,
            &bgpls.attributes,
            &vpn.attributes,
            &labeled.attributes,
            &rtc.attributes,
        ] {
            owners.push(Arc::downgrade(attrs));
        }
        rib.insert_flowspec(flowspec);
        rib.insert_evpn(evpn);
        rib.insert_bgpls(bgpls);
        rib.insert_vpn(vpn);
        rib.insert_labeled(labeled);
        rib.insert_rtc(rtc);

        let mut retired = RetiringAdjRibOut::new(rib);
        let live = || {
            owners
                .iter()
                .filter(|attrs| attrs.strong_count() != 0)
                .count()
        };
        assert_eq!(live(), owners.len());
        assert!(!retired.retire_page(&mut 0, &mut || {}));
        assert!(!retired.retire_page(&mut 1, &mut || {}));
        assert_eq!(live(), owners.len(), "the first slot was vacant");
        for _ in 0..512 {
            let before = live();
            let mut budget = 1;
            let done = retired.retire_page(&mut budget, &mut || {});
            let after = live();
            assert_eq!(after, retired.remaining_rows());
            assert!(
                before - after <= 1 - budget,
                "real row drops exceed the page"
            );
            if done {
                assert_eq!(after, 0);
                return;
            }
        }
        panic!("detached family and index retirement did not finish");
    }

    #[test]
    fn sparse_private_rtc_map_charges_each_row_and_releases_its_allocation() {
        fn work(capacity: usize) -> usize {
            let mut table = AdjRibOut::new(PeerId::LOCAL);
            table.rtc_routes.reserve(capacity);
            for i in 1..=8 {
                table.insert_rtc(make_rtc_route(i, 1));
            }
            for i in 2..8 {
                assert!(table.remove_rtc(&make_rtc_route(i, 1).key()));
            }
            assert!(table.rtc_routes.capacity() >= capacity);
            let mut owner = RetiringAdjRibOut::new(table);
            assert_eq!(owner.remaining_rows(), 2);
            for charged in 1..128 {
                let before = owner.remaining_rows();
                let mut budget = 1;
                let finished = owner.retire_page(&mut budget, &mut || {});
                let after = owner.remaining_rows();
                assert!(before - after <= 1 - budget);
                if before > 0 && after == 0 {
                    assert!(
                        !finished,
                        "last RTC entry spent the unit before backing release"
                    );
                }
                if finished {
                    assert_eq!(after, 0);
                    return charged;
                }
                assert_eq!(budget, 0);
            }
            panic!("sparse RTC retirement did not finish");
        }
        assert_eq!(work(256), work(32_768));
    }

    #[test]
    fn retire_with_releases_sparse_slabs_before_table_drop() {
        const ROWS: usize = 1_000_000;
        let mut rib = AdjRibOut::with_capacity(PeerId::LOCAL, ROWS);
        // Reserve only the bodies so index cleanup cannot mask missing checkpoints.
        rib.evpn_bodies.reserve_with(ROWS, &mut || {});
        rib.insert(make_route(prefix_a(), 1));
        rib.insert(make_route(prefix_a(), 2));
        rib.insert_evpn(evpn_mac_ip(7));
        assert_eq!(rib.path_lists.len(), 1);

        let mut boundaries = 0;
        rib.retire_with(&mut ClassifiedCheckpoint(|progress| {
            if matches!(progress, RetirementProgress::Boundary) {
                boundaries += 1;
            }
        }));

        let segments = 2 * ROWS.div_ceil(SEGMENT) + 1;
        assert!(
            boundaries >= 2 * segments,
            "{boundaries} boundaries for {segments} slab segments"
        );
        assert!(rib.routes.retirement_finished());
        assert!(rib.path_lists.retirement_finished());
        assert!(rib.evpn_bodies.retirement_finished());
    }

    #[test]
    fn retire_with_checkpoints_every_populated_family() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        rib.insert(make_route(prefix_a(), 0));
        rib.insert_flowspec(crate::test_support::make_flowspec_route(Ipv4Addr::new(
            10, 0, 0, 1,
        )));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1));
        rib.insert_labeled(make_labeled_route([10, 0, 2, 0], 24, 0, 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(21), 1));
        rib.insert_rtc(make_rtc_route(101, 1));
        let mut checkpoints = 0;

        rib.retire_with(&mut || checkpoints += 1);

        assert!(checkpoints >= 34, "every populated family is checkpointed");
        assert_eq!(rib.len(), 0);
        assert_eq!(rib.flowspec_len(), 0);
        assert_eq!(rib.vpn_len(), 0);
        assert_eq!(rib.labeled_len(), 0);
        assert_eq!(rib.bgpls_len(), 0);
        assert_eq!(rib.rtc_len(), 0);
    }

    #[test]
    fn shrink_unicast_to_fit_preserves_routes_index_and_other_families() {
        let mut rib =
            AdjRibOut::with_capacity(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)), 64);
        rib.insert(make_route(prefix_a(), 0));
        rib.insert(make_route(prefix_b(), 1));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(17), 1));
        let capacity_before = rib.bench_route_capacity();

        rib.shrink_unicast_to_fit();

        let capacity_after = rib.bench_route_capacity();
        assert!(capacity_after >= rib.len());
        assert!(capacity_after <= capacity_before);
        assert_eq!(rib.get(&prefix_a(), 0).unwrap().prefix, prefix_a());
        assert_eq!(rib.get(&prefix_b(), 1).unwrap().prefix, prefix_b());
        assert_eq!(rib.path_ids_for_prefix(&prefix_a()).as_slice(), [0]);
        assert_eq!(rib.path_ids_for_prefix(&prefix_b()).as_slice(), [1]);
        assert_eq!(rib.vpn_len(), 1);
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn bgpls_insert_remove_isolated_from_unicast_index() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let nlri = bgpls_nlri(14);
        let key = BgpLsRouteKey {
            family: BgpLsFamily::LinkState,
            nlri: nlri.key(),
            path_id: 0,
        };

        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, nlri.clone(), 1));
        assert_eq!(rib.bgpls_len(), 1);
        assert_eq!(rib.iter_bgpls().count(), 1);
        assert_eq!(rib.len(), 0);
        assert!(rib.path_ids_for_prefix(&prefix_a()).is_empty());

        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, nlri, 2));
        assert_eq!(rib.bgpls_len(), 1, "same opaque key should replace");
        assert_eq!(
            rib.get_bgpls(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );

        assert!(rib.remove_bgpls(&key));
        assert_eq!(rib.bgpls_len(), 0);
        assert!(!rib.remove_bgpls(&key));
    }

    #[test]
    fn iter_prefix_uses_index() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let pa = prefix_a();
        let pb = prefix_b();

        rib.insert(make_route(pa, 1));
        rib.insert(make_route(pa, 2));
        rib.insert(make_route(pb, 0));

        let routes_a: Vec<_> = rib.iter_prefix(&pa).collect();
        assert_eq!(routes_a.len(), 2);
        assert!(routes_a.iter().all(|r| r.prefix == pa));

        let routes_b: Vec<_> = rib.iter_prefix(&pb).collect();
        assert_eq!(routes_b.len(), 1);

        let routes_none: Vec<_> = rib
            .iter_prefix(&Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(192, 168, 0, 0),
                16,
            )))
            .collect();
        assert!(routes_none.is_empty());
    }

    /// `family_counts` buckets every family map by AFI/SAFI (RFC 8671
    /// BMP stat type 17 source) and omits empty families.
    #[test]
    fn family_counts_buckets_all_family_maps() {
        let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(rib.family_counts().len(), 0);

        rib.insert(make_route(prefix_a(), 0));
        rib.insert(make_route(prefix_b(), 0));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 1, 0], 24, 100), 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(1), 1));

        let counts = rib.family_counts();
        let get = |family: (Afi, Safi)| {
            counts
                .iter()
                .find(|(f, _)| *f == family)
                .map(|(_, count)| *count)
        };
        assert_eq!(get((Afi::Ipv4, Safi::Unicast)), Some(2));
        assert_eq!(get((Afi::Ipv4, Safi::MplsVpn)), Some(1));
        assert_eq!(get((Afi::BgpLs, Safi::BgpLs)), Some(1));
        assert_eq!(
            get((Afi::L2Vpn, Safi::Evpn)),
            None,
            "empty families are omitted"
        );
        assert_eq!(counts.len(), 3);

        // Fill every family slot with a different row count, so any slot
        // the maintained counters map to the wrong family shows up.
        let v6 = |i: u32| std::net::Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i));
        for i in 0..2 {
            rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 2, i], 32, 100), 1));
        }
        for i in 0..4 {
            rib.insert(make_route(
                Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(v6(i), 128)),
                0,
            ));
        }
        for i in 0..5 {
            let mut nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
            nlri.prefix = VpnPrefix::v6(v6(i), 128).unwrap();
            rib.insert_vpn(make_vpn_route(nlri, 1));
        }
        for i in 0..6 {
            rib.insert_labeled(labeled_host(i));
        }
        for i in 0..7 {
            let mut route = labeled_host(i);
            route.nlri.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(v6(i), 128));
            rib.insert_labeled(route);
        }
        let rd = Some(RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]));
        for (afi, rd, rules) in [
            (Afi::Ipv4, None, 8),
            (Afi::Ipv6, None, 9),
            (Afi::Ipv4, rd, 10),
            (Afi::Ipv6, rd, 11),
        ] {
            for port in 0..rules {
                let mut route = crate::test_support::make_flowspec_route(Ipv4Addr::LOCALHOST);
                route.afi = afi;
                route.rd = rd;
                route.rule.components =
                    vec![rustbgpd_wire::FlowSpecComponent::DestinationPort(vec![
                        rustbgpd_wire::NumericMatch {
                            end_of_list: true,
                            and_bit: false,
                            lt: false,
                            gt: false,
                            eq: true,
                            value: port,
                        },
                    ])];
                rib.insert_flowspec(route);
            }
        }
        for i in 0..12 {
            let mut nlri = bgpls_nlri(i);
            nlri.route_distinguisher = Some([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
            rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkStateVpn, nlri, 1));
        }
        for i in 0..13 {
            rib.insert_evpn(evpn_mac_ip(i));
        }
        for i in 0..14 {
            rib.insert_rtc(make_rtc_route(i, 1));
        }

        let sorted = |mut counts: Vec<((Afi, Safi), u64)>| {
            counts.sort_unstable_by_key(|((afi, safi), _)| (*afi as u16, *safi as u8));
            counts
        };
        let walked = sorted(rib.family_counts());
        assert_eq!(walked.len(), 14, "every advertised family has rows");
        let mut sizes: Vec<u64> = walked.iter().map(|(_, count)| *count).collect();
        sizes.sort_unstable();
        assert_eq!(sizes, (1..=14).collect::<Vec<u64>>(), "one size per family");
        assert_eq!(
            sorted(rib.maintained_family_counts()),
            walked,
            "the maintained counters agree with the walk"
        );
    }
}
