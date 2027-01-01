//! Adj-RIB-In: the routes received from one peer, per address family,
//! before best-path selection. Unicast routes are keyed by
//! `(Prefix, path_id)` for Add-Path, and LLGR stale tagging is tracked here.

use crate::PeerId;
use crate::adj_rib_out::{RetirementCheckpoint, RetirementProgress};

// Route-bearing maps use FxHash (rustc-hash) rather than the default SipHash
// for a pure insert/lookup speedup on the convergence + churn hot path.
//
// HashDoS tradeoff (deliberate): these keys — `Prefix`, `(Prefix, path_id)`,
// `EvpnRouteKey`, `FlowSpecRule`, and the interned attribute sets — ARE
// peer-fed (decoded from received UPDATE NLRI / attributes), and FxHash is
// deterministic, so it gives no collision resistance against an adversary who
// crafts colliding keys. We accept that here because the BGP peer threat model
// differs fundamentally from the anonymous-client scenario SipHash defends:
//   1. Peers are explicitly configured + (typically) authenticated — not
//      arbitrary internet clients.
//   2. Nothing bounds collision-chain length below a map's total key count,
//      and that count has no default bound. `max_prefixes` and the
//      per-family bounds are optional with no default, and `warning` keeps
//      accepting past them. They count unique prefixes, with the Add-Path
//      paths of one prefix sharing a slot, so `(Prefix, path_id)` keys can
//      reach a bound times the per-prefix Add-Path receive cap
//      (`transport::session`), and interned attribute sets are bounded only
//      by the route count. Set a bound with `shutdown` or `block` for
//      lower-trust neighbors to cap total table size; it does not make the
//      hasher collision-resistant.
//   3. A peer able to mount this already has strictly higher-impact vectors
//      (route hijack / leak / churn flood) that dominate the threat model.
// This matches the non-DoS-resistant internal hash tables FRR and BIRD use.
// `BgpLsRouteKey` joins the same class once ADR-0077 receive wiring lands.
// The hasher is named once in `crate::fast_hash`; it is imported below under
// the std names so the storage type declarations read unchanged.
use rustbgpd_wire::{
    Afi, EvpnRouteKey, Ipv4Prefix, Ipv6Prefix, PathAttribute, Prefix, RpkiValidation, Safi,
};
use smallvec::SmallVec;
use std::collections::BTreeMap;

use crate::attr_set::AttrSet;
use crate::fast_hash::ShardedMap;
use crate::fast_hash::evpn::RouteIndex;
use crate::prefix_map::FamilyPrefixMap;
use crate::route::{
    BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FlowSpecKey, FlowSpecRoute,
    FlowSpecRouteKey, LabeledRibRoute, LabeledRibRouteKey, Route, RtcRibRoute, RtcRibRouteKey,
    VpnRibRoute, VpnRibRouteKey,
};
use crate::slab::RouteSlab;
use crate::update::RpkiValidationCounts;
use crate::update::{PageSource, RouteQueryKey, route_query_key};
use std::cmp::Ordering;

#[cfg(not(test))]
type IndexedPathId = u32;
#[cfg(test)]
type IndexedPathId = tests::CountedPathId;

/// Path count above which a key's sorted vector becomes an ordered tree.
const PATH_INDEX_PROMOTE_ABOVE: usize = 16;
/// Path count at which an ordered tree returns to a sorted vector. The gap to
/// [`PATH_INDEX_PROMOTE_ABOVE`] keeps a path flapping at the boundary from
/// rebuilding the index on every flap.
const PATH_INDEX_DEMOTE_AT: usize = 8;

#[cfg(test)]
thread_local! {
    /// Paths that walks of one prefix have read.
    pub(crate) static PREFIX_PATHS_READ: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Adj-RIB-In tables probed through the per-key VPN/labeled lookup.
    pub(crate) static FAMILY_TABLE_VISITS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// One inline path for ordinary BGP; a sorted vector for ordinary Add-Path
/// keys; an ordered tree for retained siblings, whose count can span several
/// LLGR sessions. The vector grows and keeps capacity like the `SmallVec` it
/// replaced, so heap per key at up to 16 paths does not grow.
#[derive(Debug, Default)]
enum PathIndex<V> {
    #[default]
    Empty,
    One(u32, V),
    Small(Vec<(IndexedPathId, V)>),
    #[expect(
        clippy::box_collection,
        reason = "Boxing keeps the rare crowded variant from widening every entry."
    )]
    Many(Box<BTreeMap<IndexedPathId, V>>),
}

// Keep only the active iterator: chained optional ranges inflate every
// single-path selection iterator and force large copies in best-path selection.
enum PathIndexIter<'a, V> {
    One(Option<(u32, V)>),
    Small(std::slice::Iter<'a, (IndexedPathId, V)>),
    Many(std::collections::btree_map::Range<'a, IndexedPathId, V>),
}

/// Pick the ordered Adj-RIB-In walk without boxing or collecting the page.
enum OrderedPathsIter<A, B> {
    Uniform(A),
    Mixed(B),
}

impl<A, B> Iterator for OrderedPathsIter<A, B>
where
    A: Iterator,
    B: Iterator<Item = A::Item>,
{
    type Item = A::Item;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Uniform(iter) => iter.next(),
            Self::Mixed(iter) => iter.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Uniform(iter) => iter.size_hint(),
            Self::Mixed(iter) => iter.size_hint(),
        }
    }
}

impl<V: Copy> Iterator for PathIndexIter<'_, V> {
    type Item = (u32, V);

    #[inline]
    #[cfg_attr(
        not(test),
        expect(
            clippy::useless_conversion,
            reason = "Tests substitute a comparison-counting key; production keys remain u32."
        )
    )]
    fn next(&mut self) -> Option<Self::Item> {
        let next = match self {
            Self::One(path) => path.take(),
            Self::Small(paths) => paths.next().map(|&(id, value)| (id.into(), value)),
            Self::Many(paths) => paths.next().map(|(&id, &value)| (id.into(), value)),
        };
        #[cfg(test)]
        if next.is_some() {
            tests::record_path_visit();
        }
        next
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::One(path) => {
                let len = usize::from(path.is_some());
                (len, Some(len))
            }
            Self::Small(paths) => paths.size_hint(),
            Self::Many(paths) => paths.size_hint(),
        }
    }
}

#[cfg_attr(
    not(test),
    expect(
        clippy::useless_conversion,
        reason = "Tests substitute a comparison-counting key; production keys remain u32."
    )
)]
impl<V: Copy> PathIndex<V> {
    fn get(&self, path_id: u32) -> Option<V> {
        match self {
            Self::Empty => None,
            Self::One(id, value) => (*id == path_id).then_some(*value),
            Self::Small(paths) => paths
                .binary_search_by(|(id, _)| id.cmp(&path_id.into()))
                .ok()
                .map(|pos| paths[pos].1),
            Self::Many(paths) => paths.get(&path_id.into()).copied(),
        }
    }

    fn insert(&mut self, path_id: u32, value: V) -> Option<V> {
        match self {
            Self::Empty => {
                *self = Self::One(path_id, value);
                None
            }
            Self::One(id, old) if *id == path_id => Some(std::mem::replace(old, value)),
            Self::One(id, old) => {
                let (old, new) = (((*id).into(), *old), (path_id.into(), value));
                let mut paths = Vec::with_capacity(2);
                if *id < path_id {
                    paths.extend([old, new]);
                } else {
                    paths.extend([new, old]);
                }
                *self = Self::Small(paths);
                None
            }
            Self::Small(paths) => match paths.binary_search_by(|(id, _)| id.cmp(&path_id.into())) {
                Ok(pos) => Some(std::mem::replace(&mut paths[pos].1, value)),
                Err(_) if paths.len() >= PATH_INDEX_PROMOTE_ABOVE => {
                    let mut tree: BTreeMap<_, _> = std::mem::take(paths).into_iter().collect();
                    tree.insert(path_id.into(), value);
                    *self = Self::Many(Box::new(tree));
                    None
                }
                Err(pos) => {
                    paths.insert(pos, (path_id.into(), value));
                    None
                }
            },
            Self::Many(paths) => paths.insert(path_id.into(), value),
        }
    }

    /// Remove one path. A vector keeps its capacity, as the `SmallVec` did,
    /// so a second path flapping on a key does not reallocate.
    fn remove(&mut self, path_id: u32) -> Option<V> {
        match self {
            Self::One(id, value) if *id == path_id => {
                let removed = *value;
                *self = Self::Empty;
                Some(removed)
            }
            Self::Empty | Self::One(..) => None,
            Self::Small(paths) => {
                let pos = paths
                    .binary_search_by(|(id, _)| id.cmp(&path_id.into()))
                    .ok()?;
                let (_, removed) = paths.remove(pos);
                if paths.is_empty() {
                    *self = Self::Empty;
                }
                Some(removed)
            }
            Self::Many(paths) => {
                let removed = paths.remove(&path_id.into());
                if paths.len() <= PATH_INDEX_DEMOTE_AT {
                    *self = Self::Small(std::mem::take(&mut **paths).into_iter().collect());
                }
                removed
            }
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(..) => 1,
            Self::Small(paths) => paths.len(),
            Self::Many(paths) => paths.len(),
        }
    }

    fn iter(&self) -> PathIndexIter<'_, V> {
        self.iter_after(None)
    }

    fn iter_after(&self, after: Option<u32>) -> PathIndexIter<'_, V> {
        use std::ops::Bound::{Excluded, Unbounded};
        match self {
            Self::Empty => PathIndexIter::One(None),
            Self::One(id, value) => PathIndexIter::One(
                after
                    .is_none_or(|after| *id > after)
                    .then_some((*id, *value)),
            ),
            Self::Small(paths) => {
                let start = after.map_or(0, |after| {
                    let after = IndexedPathId::from(after);
                    paths.partition_point(|(id, _)| *id <= after)
                });
                PathIndexIter::Small(paths[start..].iter())
            }
            Self::Many(paths) => {
                let start: std::ops::Bound<IndexedPathId> =
                    after.map_or(Unbounded, |id| Excluded(id.into()));
                PathIndexIter::Many(paths.range((start, Unbounded)))
            }
        }
    }

    /// Release a retired entry. Inline and vector entries free in one step;
    /// consuming a tree releases its nodes incrementally instead of leaving a
    /// crowded key's whole tree to one destructor.
    fn retire_with(self, checkpoint: &mut impl RetirementCheckpoint) {
        if let Self::Many(paths) = self {
            for _ in *paths {
                checkpoint.checkpoint(RetirementProgress::Progress);
            }
        }
    }
}

/// Routes of one family of one peer held for GR or LLGR retention. A route is
/// counted once: as `stale` when its GR-stale flag is set, otherwise as
/// `llgr_stale` when its LLGR-stale flag is set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StaleRouteCounts {
    /// GR-stale routes (restart window or awaiting End-of-RIB).
    pub stale: u64,
    /// LLGR-stale routes.
    pub llgr_stale: u64,
}

impl StaleRouteCounts {
    /// Every route counted, GR- or LLGR-stale.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.stale + self.llgr_stale
    }
}

/// A route's retention class, `None` while it is fresh.
type Retention = Option<((Afi, Safi), bool)>;

/// What every Adj-RIB-In route type exposes for stale accounting.
trait RetainedRoute {
    fn stale_flags(&self) -> (bool, bool);
    fn family(&self) -> (Afi, Safi);

    /// `Some((family, is_gr_stale))` when the route counts as retained. The
    /// family is computed only for a stale route, so the fresh-route insert
    /// path pays two flag reads.
    fn retention(&self) -> Retention {
        match self.stale_flags() {
            (false, false) => None,
            (stale, _) => Some((self.family(), stale)),
        }
    }
}

impl RetainedRoute for Route {
    fn stale_flags(&self) -> (bool, bool) {
        (self.is_stale, self.status.is_llgr_stale())
    }
    fn family(&self) -> (Afi, Safi) {
        match self.prefix {
            Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
            Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
        }
    }
}

impl RetainedRoute for FlowSpecRoute {
    fn stale_flags(&self) -> (bool, bool) {
        (self.is_stale, self.is_llgr_stale)
    }
    fn family(&self) -> (Afi, Safi) {
        FlowSpecRoute::family(self)
    }
}

impl RetainedRoute for EvpnRibRoute {
    fn stale_flags(&self) -> (bool, bool) {
        (self.is_stale, self.is_llgr_stale)
    }
    fn family(&self) -> (Afi, Safi) {
        (Afi::L2Vpn, Safi::Evpn)
    }
}

impl RetainedRoute for BgpLsRibRoute {
    fn stale_flags(&self) -> (bool, bool) {
        (self.is_stale, self.is_llgr_stale)
    }
    fn family(&self) -> (Afi, Safi) {
        self.family.to_afi_safi()
    }
}

impl RetainedRoute for VpnRibRoute {
    fn stale_flags(&self) -> (bool, bool) {
        (self.is_stale, self.status.is_llgr_stale())
    }
    fn family(&self) -> (Afi, Safi) {
        self.afi_safi()
    }
}

impl RetainedRoute for LabeledRibRoute {
    fn stale_flags(&self) -> (bool, bool) {
        (self.is_stale, self.is_llgr_stale)
    }
    fn family(&self) -> (Afi, Safi) {
        self.afi_safi()
    }
}

impl RetainedRoute for RtcRibRoute {
    fn stale_flags(&self) -> (bool, bool) {
        (self.is_stale, self.is_llgr_stale)
    }
    fn family(&self) -> (Afi, Safi) {
        self.afi_safi()
    }
}

/// Maintained per-family stale counts for one route table. A table spans at
/// most three families (`FlowSpec`: IPv4, IPv6 and VPN-IPv4), so the lookup
/// is a short linear probe. A `Vec` keeps the per-table cost at one empty
/// header; it allocates only when the table first holds a stale route.
#[derive(Debug, Default)]
struct StaleCounters(Vec<((Afi, Safi), StaleRouteCounts)>);

impl StaleCounters {
    /// Move one route from `before` to `after`. O(1).
    fn shift(&mut self, before: Retention, after: Retention) {
        if before == after {
            return;
        }
        if let Some((family, stale)) = before {
            let counts = self.entry(family);
            let n = if stale {
                &mut counts.stale
            } else {
                &mut counts.llgr_stale
            };
            debug_assert!(*n > 0, "stale counter underflow for {family:?}");
            *n = n.saturating_sub(1);
        }
        if let Some((family, stale)) = after {
            let counts = self.entry(family);
            if stale {
                counts.stale += 1;
            } else {
                counts.llgr_stale += 1;
            }
        }
    }

    fn entry(&mut self, family: (Afi, Safi)) -> &mut StaleRouteCounts {
        let pos = self
            .0
            .iter()
            .position(|(f, _)| *f == family)
            .unwrap_or_else(|| {
                self.0.push((family, StaleRouteCounts::default()));
                self.0.len() - 1
            });
        &mut self.0[pos].1
    }

    fn iter(&self) -> impl Iterator<Item = ((Afi, Safi), StaleRouteCounts)> + '_ {
        self.0
            .iter()
            .copied()
            .filter(|(_, counts)| counts.total() > 0)
    }
}

/// Apply `mutate` to every route, moving each one's stale accounting with it.
fn for_each_counted<'a, K: 'a, R: RetainedRoute + 'a>(
    routes: impl Iterator<Item = (K, &'a mut R)>,
    counts: &mut StaleCounters,
    mut mutate: impl FnMut(K, &mut R),
) {
    for (key, route) in routes {
        let before = route.retention();
        mutate(key, route);
        counts.shift(before, route.retention());
    }
}

/// A keyed route table whose stale counts are maintained on every mutation.
/// Reads go through `Deref`; every write goes through the methods below, so
/// no caller can change a route's stale flags without the counters seeing it.
#[derive(Debug)]
struct StaleTracked<K, V> {
    map: ShardedMap<K, V>,
    counts: StaleCounters,
}

impl<K, V> Default for StaleTracked<K, V> {
    fn default() -> Self {
        Self {
            map: ShardedMap::default(),
            counts: StaleCounters::default(),
        }
    }
}

impl<K: Eq + std::hash::Hash, V: RetainedRoute> StaleTracked<K, V> {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            map: ShardedMap::with_capacity(capacity),
            counts: StaleCounters::default(),
        }
    }

    fn insert(&mut self, key: K, route: V) -> Option<V> {
        let after = route.retention();
        let previous = self.map.insert(key, route);
        self.counts
            .shift(previous.as_ref().and_then(RetainedRoute::retention), after);
        previous
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let previous = self.map.remove(key);
        if let Some(route) = &previous {
            self.counts.shift(route.retention(), None);
        }
        previous
    }

    fn clear(&mut self) {
        self.map.clear();
        self.counts = StaleCounters::default();
    }

    /// Mutate one route in place.
    fn update(&mut self, key: &K, mutate: impl FnOnce(&mut V)) {
        if let Some(route) = self.map.get_mut(key) {
            let before = route.retention();
            mutate(route);
            self.counts.shift(before, route.retention());
        }
    }

    /// Mutate every route in place.
    fn for_each_mut(&mut self, mutate: impl FnMut(&K, &mut V)) {
        self.for_each_mut_with_checkpoint(&mut || {}, mutate);
    }

    /// [`Self::for_each_mut`] with a checkpoint before every visited route.
    fn for_each_mut_with_checkpoint(
        &mut self,
        checkpoint: &mut impl FnMut(),
        mutate: impl FnMut(&K, &mut V),
    ) {
        for_each_counted(
            self.map.iter_mut().inspect(|_| checkpoint()),
            &mut self.counts,
            mutate,
        );
    }
}

impl<K, V> std::ops::Deref for StaleTracked<K, V> {
    type Target = ShardedMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

/// `FlowSpec`, labeled and RT-Constrain keys.
type UnpagedKeys = (
    std::collections::HashSet<FlowSpecKey>,
    std::collections::HashSet<LabeledRibRouteKey>,
    std::collections::HashSet<RtcRibRouteKey>,
);

/// EVPN bodies keep their slots when the key index grows or splits, so MRT
/// can resume a bounded walk without retaining a second copy of the table.
#[derive(Debug, Default)]
struct EvpnSlab {
    index: RouteIndex,
    routes: RouteSlab<EvpnRibRoute>,
    counts: StaleCounters,
    /// A reset invalidates snapshot cursors even if its new slots look alike.
    identity: Option<std::sync::Arc<()>>,
}

impl EvpnSlab {
    fn insert(&mut self, key: &EvpnRouteKey, route: EvpnRibRoute) -> bool {
        self.identity.get_or_insert_with(|| std::sync::Arc::new(()));
        let after = route.retention();
        let previous =
            self.index
                .insert_route(&mut self.routes, key, route, RetainedRoute::retention);
        self.counts.shift(previous.flatten(), after);
        previous.is_some()
    }

    fn remove(&mut self, key: &EvpnRouteKey) -> Option<EvpnRibRoute> {
        let handle = self.index.remove_slot(&self.routes, key)?;
        let previous = self
            .routes
            .remove(handle)
            .expect("EVPN index names a live slot");
        self.counts.shift(previous.retention(), None);
        Some(previous)
    }

    fn get(&self, key: &EvpnRouteKey) -> Option<&EvpnRibRoute> {
        self.index.lookup(&self.routes, key).map(|(_, route)| route)
    }

    fn len(&self) -> usize {
        self.routes.len()
    }

    fn values(&self) -> impl Iterator<Item = &EvpnRibRoute> {
        // Ordinary walks keep the hash iterator's live-entry traversal;
        // slab vacancies must not hide work between caller checkpoints.
        self.index.values().map(|&handle| {
            self.routes
                .get(handle)
                .expect("EVPN index names a live slot")
        })
    }

    fn clear(&mut self) {
        self.index.clear();
        self.routes.clear();
        self.counts = StaleCounters::default();
        self.identity = None;
    }

    fn retire_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        crate::adj_rib_out::release_sharded_map(&mut self.index, checkpoint);
        self.routes.release_with(checkpoint);
    }

    fn update(&mut self, key: &EvpnRouteKey, mutate: impl FnOnce(&mut EvpnRibRoute)) {
        if let Some((handle, _)) = self.index.lookup(&self.routes, key) {
            let route = self
                .routes
                .get_mut(handle)
                .expect("EVPN index names a live slot");
            let before = route.retention();
            mutate(route);
            self.counts.shift(before, route.retention());
        }
    }

    fn for_each_mut_with_checkpoint(
        &mut self,
        checkpoint: &mut impl FnMut(),
        mut mutate: impl FnMut(&EvpnRouteKey, &mut EvpnRibRoute),
    ) {
        // Vacancies are work too: a nearly empty slab must still checkpoint.
        for slot in self.routes.iter_slots_mut() {
            checkpoint();
            if let Some(route) = slot {
                let before = route.retention();
                mutate(&route.key(), route);
                self.counts.shift(before, route.retention());
            }
        }
    }

    #[cfg(test)]
    fn contains_key(&self, key: &EvpnRouteKey) -> bool {
        self.get(key).is_some()
    }
}

#[cfg(test)]
impl std::ops::Index<&EvpnRouteKey> for EvpnSlab {
    type Output = EvpnRibRoute;

    fn index(&self, key: &EvpnRouteKey) -> &Self::Output {
        self.get(key).expect("EVPN route exists")
    }
}

/// Path-index lookups (one per `PathSlab` find, insert, removal or key walk)
/// made on this thread, for the selection work tests.
#[cfg(test)]
pub(crate) mod path_index_lookups {
    thread_local! {
        static LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record() {
        LOOKUPS.with(|count| count.set(count.get() + 1));
    }

    /// The lookups since the last call.
    pub(crate) fn take() -> usize {
        LOOKUPS.with(|count| count.replace(0))
    }
}

/// Unicast prefix groups yielded by the ordered prefix walk, for work tests.
#[cfg(test)]
pub(crate) mod prefix_group_visits {
    thread_local! {
        static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record() {
        VISITS.with(|count| count.set(count.get() + 1));
    }

    /// The visits since the last call.
    pub(crate) fn take() -> usize {
        VISITS.with(|count| count.replace(0))
    }
}

/// Add-Path route bodies of one keyed family, stored densely behind `u32`
/// handles like the unicast `routes` slab, with an index from route identity
/// to its `(path_id, handle)` pairs and maintained stale counts.
///
/// A best-path rescan of one key walks the key's handles in path-ID order and
/// reads each body from its slot, instead of probing a large hashed route map
/// once per stored path. VPN path zero uses `AdjRibIn::vpn_zero` instead of
/// the ordered index, but shares this slab and its stale counters.
#[derive(Debug)]
struct PathSlab<K, R> {
    routes: RouteSlab<R>,
    counts: StaleCounters,
    index: ShardedMap<K, PathIndex<u32>>,
}

impl<K, R> Default for PathSlab<K, R> {
    fn default() -> Self {
        Self {
            routes: RouteSlab::default(),
            counts: StaleCounters::default(),
            index: ShardedMap::default(),
        }
    }
}

impl<K: Eq + std::hash::Hash, R: RetainedRoute> PathSlab<K, R> {
    fn handle(&self, key: &K, path_id: u32) -> Option<u32> {
        #[cfg(test)]
        path_index_lookups::record();
        self.index.get(key)?.get(path_id)
    }

    fn get(&self, key: &K, path_id: u32) -> Option<&R> {
        self.routes.get(self.handle(key, path_id)?)
    }

    /// Insert or replace one path. Returns `true` when a stored path was
    /// replaced; a replacement keeps its slot.
    ///
    /// # Panics
    ///
    /// Panics if the index references a vacant slot or the slab exhausts its
    /// `u32` handle space.
    fn insert(&mut self, key: K, path_id: u32, route: R) -> bool {
        #[cfg(test)]
        path_index_lookups::record();
        let ids = self.index.get_or_default(key);
        if let Some(handle) = ids.get(path_id) {
            let previous = self
                .routes
                .get(handle)
                .expect("Adj-RIB-In path index references a live route");
            self.counts.shift(previous.retention(), route.retention());
            self.routes.set(handle, route);
            true
        } else {
            self.counts.shift(None, route.retention());
            ids.insert(path_id, self.routes.insert(route));
            false
        }
    }

    /// Remove one path from the index and drop it in its slab slot,
    /// freeing the slot, with checkpoints around the logarithmic path-index
    /// removal. Returns whether the path was stored.
    fn discard_with_checkpoint(
        &mut self,
        key: &K,
        path_id: u32,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        #[cfg(test)]
        path_index_lookups::record();
        let Some(ids) = self.index.get_mut(key) else {
            return false;
        };
        checkpoint();
        let Some(handle) = ids.remove(path_id) else {
            return false;
        };
        checkpoint();
        if ids.is_empty() {
            self.index.remove(key);
        }
        self.discard_handle(handle)
    }

    fn discard_handle(&mut self, handle: u32) -> bool {
        let Some(route) = self.routes.get(handle) else {
            return false;
        };
        self.counts.shift(route.retention(), None);
        self.routes.discard(handle)
    }

    /// Every path stored for `key`, in path-ID order.
    fn iter_key(&self, key: &K) -> impl Iterator<Item = &R> + use<'_, K, R> {
        #[cfg(test)]
        path_index_lookups::record();
        let routes = &self.routes;
        self.index
            .get(key)
            .map_or(PathIndexIter::One(None), PathIndex::iter)
            .filter_map(move |(_, handle)| routes.get(handle))
    }

    /// Mutate one stored path in place.
    fn update(&mut self, key: &K, path_id: u32, mutate: impl FnOnce(&mut R)) {
        if let Some(handle) = self.handle(key, path_id)
            && let Some(route) = self.routes.get_mut(handle)
        {
            let before = route.retention();
            mutate(route);
            self.counts.shift(before, route.retention());
        }
    }

    /// Mutate every stored path in place, checkpointing every slot visited
    /// (vacancies included).
    fn for_each_mut_with_checkpoint(
        &mut self,
        checkpoint: &mut impl FnMut(),
        mut mutate: impl FnMut(&mut R),
    ) {
        for route in self.routes.iter_slots_mut() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            let before = route.retention();
            mutate(route);
            self.counts.shift(before, route.retention());
        }
    }

    fn iter(&self) -> impl Iterator<Item = &R> {
        self.routes.iter()
    }

    /// Every allocated slot in handle order, vacancies included.
    fn iter_slots(&self) -> impl Iterator<Item = Option<&R>> {
        self.routes.iter_slots()
    }

    fn len(&self) -> usize {
        self.routes.len()
    }

    fn clear(&mut self) {
        self.routes.clear();
        self.counts = StaleCounters::default();
        self.index.clear();
    }

    /// Release the slab and index incrementally.
    fn retire_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        self.routes.release_with(checkpoint);
        crate::adj_rib_out::release_sharded_map_values(
            &mut self.index,
            checkpoint,
            |(_, paths), checkpoint| paths.retire_with(checkpoint),
        );
    }
}

/// Per-peer Adj-RIB-In: stores the routes received from a single peer.
///
/// Routes are keyed by `(Prefix, path_id)` to support Add-Path (RFC 7911).
/// Non-Add-Path peers always use `path_id = 0`.
///
/// A secondary `prefix_index` maps each prefix to its path IDs,
/// enabling O(candidates) `iter_prefix()` lookups instead of O(N) full scans.
///
/// Path attribute interning happens *before* routes reach this table: the
/// RIB manager deduplicates identical `Arc<AttrSet>` allocations
/// across ALL peers through its global [`crate::attr_intern::AttrInternTable`]
/// (LAN-336), so this struct only stores whatever `Arc`s it is handed.
#[derive(Debug)]
pub struct AdjRibIn {
    peer: PeerId,
    /// Stored unicast routes whose source peer is not this table's owner.
    /// Production writes keep this zero, so per-prefix path IDs are already
    /// in query order; a synthesized mixed-source table falls back to sorting.
    foreign_source_routes: usize,
    /// Unicast route bodies, stored densely behind `u32` handles (LAN-335).
    /// The `(prefix, path_id)` identity lives on the routes themselves and in
    /// `prefix_index`; there is no separate keyed route map — a hashbrown
    /// bucket array carrying inline `Route` values was the dominant heap cost
    /// at high N (docs/perf/rebaseline-2026-07.md).
    routes: RouteSlab<Route>,
    /// Maintained GR/LLGR stale counts for `routes`; the other tables carry
    /// their own in [`StaleTracked`].
    unicast_stale: StaleCounters,
    /// Primary index: prefix → `(path_id, slab handle)` pairs stored for that
    /// prefix, backed by a family-split prefix trie. The single-path case
    /// stays inline; Add-Path siblings use an ordered tree.
    prefix_index: FamilyPrefixMap<PathIndex<u32>>,
    /// Route keys where `LLGR_STALE` was injected locally by this daemon.
    llgr_stale_local_tags: ShardedMap<(Prefix, u32), ()>,
    /// Unicast routes already stale when a later session's routes were
    /// marked, each with the generation of the first such mark. A
    /// replacement, withdrawal or removal drops the key as it happens, so
    /// every entry is a route no later session has supplied. Absent until
    /// a mark finds one and freed when the last entry goes.
    inherited: InheritedRows,
    /// Exact `(prefix, path_id)` counts by RPKI state for IPv4 unicast.
    rpki_counts_v4: RpkiValidationCounts,
    /// Exact `(prefix, path_id)` counts by RPKI state for IPv6 unicast.
    rpki_counts_v6: RpkiValidationCounts,
    /// `FlowSpec` routes keyed by AFI, rule, and Add-Path ID.
    flowspec_routes: StaleTracked<FlowSpecRouteKey, FlowSpecRoute>,
    /// Path counts indexed by `[global, VPN]` and then `[IPv4, IPv6]`.
    flowspec_counts: [[usize; 2]; 2],
    /// `FlowSpec` route keys where `LLGR_STALE` was injected locally.
    flowspec_llgr_stale_local_tags: ShardedMap<FlowSpecRouteKey, ()>,
    /// Set once a `FlowSpec` route with a non-zero Add-Path ID is stored.
    /// While clear, every stored `FlowSpec` key has path ID 0.
    flowspec_add_path_seen: bool,
    /// Set once any unicast prefix stores more than one Add-Path path.
    /// Monotonic (`false` -> `true`) until [`Self::clear`], so a peer that
    /// once held two paths for a prefix keeps taking the per-peer lookup path
    /// afterward.
    unicast_multi_path_seen: bool,
    /// EVPN routes keyed by RFC 7432 route identity.
    evpn_routes: EvpnSlab,
    /// BGP-LS routes keyed by opaque RFC 9552 route identity.
    bgpls_routes: StaleTracked<BgpLsRouteKey, BgpLsRibRoute>,
    /// All VPNv4/VPNv6 bodies. Only nonzero path IDs need the ordered
    /// sibling index. Neither index moves a body when siblings come or go.
    vpn_routes: PathSlab<rustbgpd_wire::VpnRouteKey, VpnRibRoute>,
    /// Path zero (including ordinary BGP) sorts before every other ID.
    /// Compare the complete key in the shared slab on fingerprint matches.
    vpn_zero: RouteIndex,
    /// Labeled-unicast routes in a slab, indexed by RFC 8277 prefix and then
    /// Add-Path path ID (the SAFI 4 analog of `vpn_routes`). Deliberately
    /// separate from the unicast `routes` slab (ADR-0077 §2).
    labeled_routes: PathSlab<Prefix, LabeledRibRoute>,
    /// RT-Constrain routes keyed by RFC 4684 RT membership identity.
    rtc_routes: StaleTracked<RtcRibRouteKey, RtcRibRoute>,
    /// EVPN route keys where `LLGR_STALE` was injected locally by this daemon
    /// during promotion from GR-stale → LLGR-stale. Used to distinguish
    /// locally-injected communities (which we strip on clear) from
    /// peer-originated ones (which must be preserved).
    evpn_llgr_stale_local_tags: ShardedMap<EvpnRouteKey, ()>,
    /// BGP-LS route keys where `LLGR_STALE` was injected locally (see
    /// `evpn_llgr_stale_local_tags`).
    bgpls_llgr_stale_local_tags: ShardedMap<BgpLsRouteKey, ()>,
    /// VPN route keys where `LLGR_STALE` was injected locally (see
    /// `evpn_llgr_stale_local_tags`).
    vpn_llgr_stale_local_tags: ShardedMap<VpnRibRouteKey, ()>,
    /// Labeled-unicast route keys where `LLGR_STALE` was injected locally
    /// (see `evpn_llgr_stale_local_tags`).
    labeled_llgr_stale_local_tags: ShardedMap<LabeledRibRouteKey, ()>,
    /// RTC route keys where `LLGR_STALE` was injected locally (see
    /// `evpn_llgr_stale_local_tags`).
    rtc_llgr_stale_local_tags: ShardedMap<RtcRibRouteKey, ()>,
    /// The shared route-page clock published with the last change to this
    /// source's unicast rows; `None` until the first one. A fenced
    /// peer-scoped received continuation anchored before it is refused.
    pub(crate) last_unicast_write: Option<crate::update::RoutePageVersion>,
}

impl AdjRibIn {
    /// Retire a detached table after selection and withdrawal consumers finish.
    pub(crate) fn retire_with(mut self, checkpoint: &mut impl RetirementCheckpoint) {
        self.routes.release_with(checkpoint);
        self.prefix_index
            .release_values_with(checkpoint, PathIndex::retire_with);
        crate::adj_rib_out::release_sharded_map(&mut self.flowspec_routes.map, checkpoint);
        self.evpn_routes.retire_with(checkpoint);
        crate::adj_rib_out::release_sharded_map(&mut self.bgpls_routes.map, checkpoint);
        crate::adj_rib_out::release_sharded_map(&mut self.vpn_zero, checkpoint);
        self.vpn_routes.retire_with(checkpoint);
        self.labeled_routes.retire_with(checkpoint);
        crate::adj_rib_out::release_sharded_map(&mut self.rtc_routes.map, checkpoint);
        crate::adj_rib_out::release_sharded_map(&mut self.llgr_stale_local_tags, checkpoint);
        crate::adj_rib_out::release_sharded_map(
            &mut self.flowspec_llgr_stale_local_tags,
            checkpoint,
        );
        crate::adj_rib_out::release_sharded_map(&mut self.evpn_llgr_stale_local_tags, checkpoint);
        crate::adj_rib_out::release_sharded_map(&mut self.bgpls_llgr_stale_local_tags, checkpoint);
        crate::adj_rib_out::release_sharded_map(&mut self.vpn_llgr_stale_local_tags, checkpoint);
        crate::adj_rib_out::release_sharded_map(
            &mut self.labeled_llgr_stale_local_tags,
            checkpoint,
        );
        crate::adj_rib_out::release_sharded_map(&mut self.rtc_llgr_stale_local_tags, checkpoint);
        checkpoint.checkpoint(RetirementProgress::Boundary);
        drop(self);
        checkpoint.checkpoint(RetirementProgress::Boundary);
    }

    /// A large detached unicast slab, including holes left by previous withdrawals.
    pub(crate) fn needs_paged_unicast_retirement(&self, page: usize) -> bool {
        self.routes.slot_count() > page
    }

    /// Whether a departure can take this table in pages. `FlowSpec`, labeled
    /// and RT-Constrain routes have none, so they must fit into its first turn.
    pub(crate) fn only_paged_families(&self, first_turn: usize) -> bool {
        self.bgpls_len() == 0 && self.unpaged_slot_count() <= first_turn
    }

    pub(crate) fn only_unicast_retirement(&self) -> bool {
        self.only_paged_families(0)
            && self.evpn_routes.routes.retirement_finished()
            && self.vpn_routes.routes.retirement_finished()
    }

    /// `FlowSpec`, labeled and RT-Constrain routes, with labeled holes.
    fn unpaged_slot_count(&self) -> usize {
        self.flowspec_len() + self.labeled_routes.routes.slot_count() + self.rtc_len()
    }

    /// Take the `FlowSpec`, labeled and RT-Constrain routes out of a detached
    /// table and return their keys.
    pub(crate) fn take_unpaged_routes(&mut self) -> UnpagedKeys {
        self.flowspec_counts = Default::default();
        (
            std::mem::take(&mut self.flowspec_routes)
                .values()
                .map(FlowSpecRoute::selection_key)
                .collect(),
            std::mem::take(&mut self.labeled_routes)
                .iter_slots()
                .flatten()
                .map(LabeledRibRoute::key)
                .collect(),
            std::mem::take(&mut self.rtc_routes)
                .values()
                .map(RtcRibRoute::key)
                .collect(),
        )
    }

    /// VPN slots, including holes left by previous withdrawals.
    pub(crate) fn vpn_slot_count(&self) -> usize {
        self.vpn_routes.routes.slot_count()
    }

    /// EVPN slots, including holes left by previous withdrawals.
    pub(crate) fn evpn_slot_count(&self) -> usize {
        self.evpn_routes.routes.slot_count()
    }

    /// Whether a departure has retired every unicast slot and prefix.
    pub(crate) fn unicast_departed(&self) -> bool {
        self.routes.slot_count() == 0 && self.unicast_prefix_count() == 0
    }

    /// From slot `*next`, the keys of up to `limit` routes that remote
    /// routers act on for a whole segment or service: Ethernet A-D, inclusive
    /// multicast and Ethernet segment. Reads at most `slots` slots.
    pub(crate) fn evpn_segment_keys(
        &self,
        next: &mut usize,
        slots: usize,
        limit: usize,
        mut visit: impl FnMut(),
    ) -> std::collections::HashSet<EvpnRouteKey> {
        let mut keys = std::collections::HashSet::new();
        let end = next.saturating_add(slots).min(self.evpn_slot_count());
        while *next < end && keys.len() < limit {
            visit();
            let slot = u32::try_from(*next).expect("slab handles are u32");
            if let Some(route) = self.evpn_routes.routes.get(slot)
                && matches!(route.route_type(), 1 | 3 | 4)
            {
                keys.insert(route.key());
            }
            *next += 1;
        }
        keys
    }

    /// Take the routes in the next `buckets` index buckets from `*next` on
    /// out of a detached table, stopping after `limit`, and return their
    /// keys. `None` after the last bucket.
    ///
    /// Every EVPN table hashes a key alike, so the keys of one page are close
    /// together in each client's index too. In slot order, each key costs a
    /// cache miss in the index of every client.
    pub(crate) fn take_evpn_departure_page(
        &mut self,
        next: &mut (usize, usize),
        buckets: usize,
        limit: usize,
        mut visit: impl FnMut(),
    ) -> Option<std::collections::HashSet<EvpnRouteKey>> {
        let EvpnSlab { index, routes, .. } = &mut self.evpn_routes;
        let mut keys = std::collections::HashSet::with_capacity(limit);
        let taken = index.take_buckets(next, buckets, |entry| {
            visit();
            keys.extend(entry.and_then(|(_, slot)| Some(routes.remove(slot)?.key())));
            keys.len() < limit
        });
        taken.then_some(keys)
    }

    /// Free the next `budget` VPN or EVPN slots of a detached table. The
    /// routes in them are all taken.
    pub(crate) fn free_departure_slots(
        &mut self,
        vpn: bool,
        budget: usize,
        mut visit: impl FnMut(),
    ) {
        for _ in 0..budget {
            let taken = if vpn {
                if self.vpn_slot_count() == 0 {
                    break;
                }
                self.vpn_routes.routes.pop_retiring_slot().is_none()
            } else {
                if self.evpn_slot_count() == 0 {
                    break;
                }
                self.evpn_routes.routes.pop_retiring_slot().is_none()
            };
            visit();
            debug_assert!(taken, "every route left with its bucket");
        }
    }

    /// [`Self::take_evpn_departure_page`] for VPN routes. The shards of the
    /// index for path ID zero come first, then those of the other path IDs.
    /// All paths of a prefix leave in one page, so the last ones can exceed
    /// `limit`.
    pub(crate) fn take_vpn_departure_page(
        &mut self,
        next: &mut (usize, usize),
        buckets: usize,
        limit: usize,
        mut visit: impl FnMut(),
    ) -> Option<std::collections::HashSet<VpnRibRouteKey>> {
        let PathSlab { index, routes, .. } = &mut self.vpn_routes;
        let mut keys = std::collections::HashSet::with_capacity(limit);
        let zero_shards = self.vpn_zero.shards().len();
        let (mut left, mut taken) = (buckets, false);
        if next.0 < zero_shards {
            let siblings = !index.is_empty();
            taken = self.vpn_zero.take_buckets(next, buckets, |entry| {
                visit();
                left -= 1;
                if let Some(route) = entry.and_then(|(_, slot)| routes.remove(slot)) {
                    let key = route.key();
                    if siblings && let Some(paths) = index.remove(&key.nlri_key) {
                        for (_, slot) in paths.iter() {
                            keys.extend(routes.remove(slot).map(|route| route.key()));
                        }
                    }
                    keys.insert(key);
                }
                keys.len() < limit
            });
        }
        if next.0 >= zero_shards && left != 0 && keys.len() < limit {
            let mut at = (next.0 - zero_shards, next.1);
            taken |= index.take_buckets(&mut at, left, |entry| {
                visit();
                if let Some((_, paths)) = entry {
                    for (_, slot) in paths.iter() {
                        keys.extend(routes.remove(slot).map(|route| route.key()));
                    }
                }
                keys.len() < limit
            });
            *next = (at.0 + zero_shards, at.1);
        }
        taken.then_some(keys)
    }

    #[cfg(feature = "bench-internals")]
    pub(crate) fn unicast_slots_retired(&self) -> bool {
        self.routes.retirement_finished()
    }

    /// Empty path lists remain as a conflict index until the last outbound
    /// page has been delivered.
    pub(crate) fn has_departing_prefix(&self, prefix: &Prefix) -> bool {
        self.prefix_index.get(prefix).is_some()
    }

    /// Retire one physical page. Each prefix is selected once, after its last
    /// path retires. Return true after the conflict index has also retired.
    pub(crate) fn retire_unicast_departure_page(
        &mut self,
        budget: usize,
        candidate_budget: usize,
        prefixes: &mut std::collections::HashSet<Prefix>,
        retired_prefixes: &mut Vec<Prefix>,
        mut candidate_count: impl FnMut(&Prefix) -> usize,
        mut visit: impl FnMut(),
    ) -> bool {
        if self.routes.retirement_finished() {
            // Move sorted conflict identities into a trivially droppable array.
            // Reserve once before the first page so no later poll copies earlier keys.
            let start = retired_prefixes.len();
            if start == 0 {
                retired_prefixes.reserve_exact(self.unicast_prefix_count());
            }
            retired_prefixes.extend(self.release_prefixes_from(None).take(budget));
            for prefix in &retired_prefixes[start..] {
                visit();
                self.prefix_index.remove(prefix);
            }
            return self.unicast_departed();
        }
        let mut candidates = 0usize;
        for _ in 0..budget {
            if self.routes.retirement_finished() {
                break;
            }
            visit();
            if let Some(route) = self.routes.pop_retiring_slot() {
                if route.peer != self.peer {
                    self.foreign_source_routes -= 1;
                }
                let ids = self
                    .prefix_index
                    .get_mut(&route.prefix)
                    .expect("departing path indexed");
                let removed = ids.remove(route.path_id);
                debug_assert!(removed.is_some());
                if !self.llgr_stale_local_tags.is_empty() {
                    self.llgr_stale_local_tags
                        .remove(&(route.prefix, route.path_id));
                }
                if ids.is_empty() && prefixes.insert(route.prefix) {
                    candidates = candidates.saturating_add(candidate_count(&route.prefix));
                    if candidates >= candidate_budget {
                        break;
                    }
                }
            }
        }
        false
    }

    /// Create a new empty Adj-RIB-In for the given peer.
    #[must_use]
    pub fn new(peer: PeerId) -> Self {
        Self::with_capacity(peer, 0, 0)
    }

    /// Create a new Adj-RIB-In with estimated capacities for the first batch.
    #[must_use]
    pub fn with_capacity(peer: PeerId, route_capacity: usize, flowspec_capacity: usize) -> Self {
        let route_capacity = route_capacity.max(16);
        let flowspec_capacity = flowspec_capacity.max(4);
        Self {
            peer,
            foreign_source_routes: 0,
            routes: RouteSlab::with_capacity(route_capacity),
            unicast_stale: StaleCounters::default(),
            prefix_index: FamilyPrefixMap::default(),
            llgr_stale_local_tags: ShardedMap::default(),
            inherited: None,
            rpki_counts_v4: RpkiValidationCounts::default(),
            rpki_counts_v6: RpkiValidationCounts::default(),
            flowspec_routes: StaleTracked::with_capacity(flowspec_capacity),
            flowspec_counts: [[0; 2]; 2],
            flowspec_llgr_stale_local_tags: ShardedMap::default(),
            flowspec_add_path_seen: false,
            unicast_multi_path_seen: false,
            evpn_routes: EvpnSlab::default(),
            bgpls_routes: StaleTracked::default(),
            vpn_routes: PathSlab::default(),
            vpn_zero: RouteIndex::default(),
            labeled_routes: PathSlab::default(),
            rtc_routes: StaleTracked::default(),
            evpn_llgr_stale_local_tags: ShardedMap::default(),
            bgpls_llgr_stale_local_tags: ShardedMap::default(),
            vpn_llgr_stale_local_tags: ShardedMap::default(),
            labeled_llgr_stale_local_tags: ShardedMap::default(),
            rtc_llgr_stale_local_tags: ShardedMap::default(),
            last_unicast_write: None,
        }
    }

    /// Return the peer address this RIB belongs to.
    #[must_use]
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// GR/LLGR stale-route counts for every family that holds any, from
    /// counters maintained on each mutation: O(families), never a route scan.
    pub fn stale_route_counts(&self) -> impl Iterator<Item = ((Afi, Safi), StaleRouteCounts)> + '_ {
        self.unicast_stale
            .iter()
            .chain(self.flowspec_routes.counts.iter())
            .chain(self.evpn_routes.counts.iter())
            .chain(self.bgpls_routes.counts.iter())
            .chain(self.vpn_routes.counts.iter())
            .chain(self.labeled_routes.counts.iter())
            .chain(self.rtc_routes.counts.iter())
    }

    /// Routes held GR- or LLGR-stale across every family table.
    #[must_use]
    pub fn retained_stale_count(&self) -> u64 {
        self.stale_route_counts()
            .map(|(_, counts)| counts.total())
            .sum()
    }

    /// The same counts as [`Self::stale_route_counts`], recomputed by
    /// scanning every table. The consistency oracle for the maintained
    /// counters; sorted by family.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn scanned_stale_route_counts(&self) -> Vec<((Afi, Safi), StaleRouteCounts)> {
        let mut counts = StaleCounters::default();
        let mut add = |retention: Retention| counts.shift(None, retention);
        self.routes.iter().for_each(|r| add(r.retention()));
        self.flowspec_routes
            .values()
            .for_each(|r| add(r.retention()));
        self.evpn_routes.values().for_each(|r| add(r.retention()));
        self.bgpls_routes.values().for_each(|r| add(r.retention()));
        self.vpn_routes.iter().for_each(|r| add(r.retention()));
        self.labeled_routes.iter().for_each(|r| add(r.retention()));
        self.rtc_routes.values().for_each(|r| add(r.retention()));
        let mut counts: Vec<_> = counts.iter().collect();
        counts.sort_by_key(|((afi, safi), _)| (*afi as u16, *safi as u8));
        counts
    }

    /// Maintained counts, sorted like [`Self::scanned_stale_route_counts`].
    #[cfg(test)]
    #[must_use]
    pub(crate) fn maintained_stale_route_counts(&self) -> Vec<((Afi, Safi), StaleRouteCounts)> {
        let mut counts: Vec<_> = self.stale_route_counts().collect();
        counts.sort_by_key(|((afi, safi), _)| (*afi as u16, *safi as u8));
        counts
    }

    /// GR-stale identities in one family bound promotion and purge outputs.
    pub(crate) fn gr_stale_family_len(&self, family: (Afi, Safi)) -> usize {
        self.retained_family_len(family, false)
    }

    /// GR-stale, or with `llgr` LLGR-stale, identities in one family.
    pub(crate) fn retained_family_len(&self, family: (Afi, Safi), llgr: bool) -> usize {
        let count = self
            .stale_route_counts()
            .find_map(|(found, counts)| {
                (found == family).then_some(if llgr {
                    counts.llgr_stale
                } else {
                    counts.stale
                })
            })
            .unwrap_or(0);
        usize::try_from(count).expect("maintained route count fits addressable storage")
    }

    /// Insert or replace a route. Clears any stale tag on the key.
    ///
    /// Attribute interning is the caller's job: the RIB manager interns
    /// `route.attributes` through its global
    /// [`crate::attr_intern::AttrInternTable`] before insertion.
    ///
    /// Returns `true` if replacing `(prefix, path_id)` displaced an
    /// attribute allocation. Count these towards deferred intern GC.
    /// Reannouncements sharing the old allocation still replace the row
    /// (including next hop and freshness) but cannot orphan the set.
    ///
    /// # Panics
    ///
    /// Panics if the internal prefix-index/slab invariant is violated or the
    /// slab exhausts its `u32` handle space.
    pub fn insert(&mut self, route: Route) -> bool {
        // The tag set is populated only by `promote_to_llgr_stale`, i.e. only
        // while a down peer sits in its LLGR window, so it is empty for
        // essentially every insert. `remove` hashes the key before it touches
        // the table and has no empty fast path, so on the daemon's hottest
        // loop that is a per-route hash plus group probe for nothing. Every
        // family below guards the same way.
        if !self.llgr_stale_local_tags.is_empty() {
            self.llgr_stale_local_tags
                .remove(&(route.prefix, route.path_id));
        }
        if self.inherited.is_some() {
            self.forget_inherited(&(route.prefix, route.path_id));
        }

        let prefix = route.prefix;
        let path_id = route.path_id;
        let foreign_source = route.peer != self.peer;
        let ids = self.prefix_index.entry_or_default(prefix);
        if let Some(handle) = ids.get(path_id) {
            let previous = self
                .routes
                .get(handle)
                .expect("Adj-RIB-In prefix index references a live route");
            let previous_foreign_source = previous.peer != self.peer;
            let previous_state = previous.validation_state;
            let displaced = !std::sync::Arc::ptr_eq(&previous.attributes, &route.attributes);
            // A re-advertisement replaces a stale path with a fresh one.
            self.unicast_stale
                .shift(previous.retention(), route.retention());
            if previous_state != route.validation_state {
                let counts = match prefix {
                    Prefix::V4(_) => &mut self.rpki_counts_v4,
                    Prefix::V6(_) => &mut self.rpki_counts_v6,
                };
                counts.decrement(previous_state);
                counts.increment(route.validation_state);
            }
            self.routes.set(handle, route);
            if previous_foreign_source != foreign_source {
                if foreign_source {
                    self.foreign_source_routes += 1;
                } else {
                    self.foreign_source_routes -= 1;
                }
            }
            displaced
        } else {
            match prefix {
                Prefix::V4(_) => self.rpki_counts_v4.increment(route.validation_state),
                Prefix::V6(_) => self.rpki_counts_v6.increment(route.validation_state),
            }
            self.unicast_stale.shift(None, route.retention());
            if foreign_source {
                self.foreign_source_routes += 1;
            }
            let handle = self.routes.insert(route);
            ids.insert(path_id, handle);
            self.unicast_multi_path_seen |= ids.len() > 1;
            false
        }
    }

    /// Withdraw a route by prefix and path ID. Returns `true` if it existed.
    pub fn withdraw(&mut self, prefix: &Prefix, path_id: u32) -> bool {
        self.take_route(prefix, path_id).is_some()
    }

    /// Move one received unicast path out, maintaining every removal index.
    /// The caller owns subsequent selection and distribution bookkeeping.
    pub(crate) fn take_route(&mut self, prefix: &Prefix, path_id: u32) -> Option<Route> {
        if !self.llgr_stale_local_tags.is_empty() {
            self.llgr_stale_local_tags.remove(&(*prefix, path_id));
        }
        self.remove_route_entry(prefix, path_id)
    }

    /// Slab handle for the route stored at `(prefix, path_id)`, if any.
    fn route_handle(&self, prefix: &Prefix, path_id: u32) -> Option<u32> {
        self.prefix_index.get(prefix)?.get(path_id)
    }

    /// Remove a route from both the prefix index and the slab, freeing its
    /// slot. Every unicast removal path routes through here so the index and
    /// slab can never disagree.
    fn remove_route_entry(&mut self, prefix: &Prefix, path_id: u32) -> Option<Route> {
        self.remove_route_entry_with_checkpoint(prefix, path_id, &mut || {})
    }

    /// [`Self::remove_route_entry`] with checkpoints around the logarithmic
    /// path-index removal.
    fn remove_route_entry_with_checkpoint(
        &mut self,
        prefix: &Prefix,
        path_id: u32,
        checkpoint: &mut impl FnMut(),
    ) -> Option<Route> {
        let ids = self.prefix_index.get_mut(prefix)?;
        checkpoint();
        let handle = ids.remove(path_id)?;
        checkpoint();
        if ids.is_empty() {
            self.prefix_index.remove(prefix);
        }
        let route = self.routes.remove(handle)?;
        if route.peer != self.peer {
            self.foreign_source_routes -= 1;
        }
        if self.inherited.is_some() {
            self.forget_inherited(&(route.prefix, route.path_id));
        }
        self.unicast_stale.shift(route.retention(), None);
        match route.prefix {
            Prefix::V4(_) => self.rpki_counts_v4.decrement(route.validation_state),
            Prefix::V6(_) => self.rpki_counts_v6.decrement(route.validation_state),
        }
        Some(route)
    }

    /// Remove every route from this Adj-RIB-In — unicast, `FlowSpec`, EVPN,
    /// BGP-LS, VPN, labeled-unicast, and RTC — plus all secondary indices
    /// and stale tags. Used when the per-peer Adj-RIB-In needs to be wiped
    /// without also dropping the [`AdjRibIn`] struct itself. The caller must
    /// follow up with [`crate::attr_intern::AttrInternTable::gc`] to reclaim
    /// attribute sets the dropped routes were the last users of.
    pub fn clear(&mut self) {
        self.routes.clear();
        self.foreign_source_routes = 0;
        self.inherited = None;
        self.unicast_stale = StaleCounters::default();
        self.prefix_index.clear();
        self.unicast_multi_path_seen = false;
        self.rpki_counts_v4 = RpkiValidationCounts::default();
        self.rpki_counts_v6 = RpkiValidationCounts::default();
        self.clear_flowspec();
        self.evpn_routes.clear();
        self.bgpls_routes.clear();
        self.vpn_zero.clear();
        self.vpn_routes.clear();
        self.labeled_routes.clear();
        self.rtc_routes.clear();
        self.llgr_stale_local_tags.clear();
        self.evpn_llgr_stale_local_tags.clear();
        self.bgpls_llgr_stale_local_tags.clear();
        self.vpn_llgr_stale_local_tags.clear();
        self.labeled_llgr_stale_local_tags.clear();
        self.rtc_llgr_stale_local_tags.clear();
    }

    /// Return the number of unicast routes stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Live path counts in GR retention's family-table order.
    pub(crate) fn family_table_lengths(&self) -> [usize; 7] {
        [
            self.len(),
            self.flowspec_len(),
            self.evpn_len(),
            self.bgpls_len(),
            self.vpn_len(),
            self.labeled_len(),
            self.rtc_len(),
        ]
    }

    /// Unicast routes stored per AFI as `[IPv4, IPv6]`, read from the RPKI
    /// buckets every stored path identity is counted in.
    #[must_use]
    pub fn unicast_lens(&self) -> [usize; 2] {
        [self.rpki_counts_v4, self.rpki_counts_v6].map(|counts| {
            usize::try_from(counts.invalid + counts.valid + counts.not_found).unwrap_or(usize::MAX)
        })
    }

    /// Return the backing capacity of the unicast route map.
    ///
    /// Exposed only to benchmark / memory-profile harnesses so they can
    /// distinguish route-count growth from hash-table capacity cliffs.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn bench_route_capacity(&self) -> usize {
        self.routes.capacity()
    }

    /// Return the number of exact prefixes in the secondary unicast index.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn bench_prefix_index_len(&self) -> usize {
        self.prefix_index.len()
    }

    /// Return the prefix trie's structural memory, excluding stored values'
    /// own heap allocations.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn bench_prefix_index_mem_size(&self) -> usize {
        self.prefix_index.mem_size()
    }

    /// Return `true` if no unicast routes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Iterate over all stored routes.
    pub fn iter(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter()
    }

    /// Seek directly to prefix identities, without inspecting their Add-Path siblings.
    pub(crate) fn release_prefixes_from(
        &self,
        start: Option<Prefix>,
    ) -> impl Iterator<Item = Prefix> {
        self.prefix_index.iter_from(start).map(|(key, _)| key)
    }

    /// Unicast routes grouped by prefix, in [`Prefix`] order, for the
    /// prefixes strictly after `after`.
    pub(crate) fn iter_prefix_groups_after(
        &self,
        after: Option<Prefix>,
    ) -> impl Iterator<Item = (Prefix, usize, impl Iterator<Item = &Route>)> {
        let routes = &self.routes;
        self.prefix_index
            .iter_from(after)
            .skip_while(move |(prefix, _)| Some(*prefix) == after)
            .map(move |(prefix, ids)| {
                #[cfg(test)]
                prefix_group_visits::record();
                let paths = ids.iter().filter_map(move |(_, handle)| routes.get(handle));
                (prefix, ids.len(), paths)
            })
    }

    /// Seek once per prefix, resuming inside the first group if a BMP chunk
    /// split its ordered paths. A deleted cursor prefix needs no special case.
    pub(crate) fn iter_prefix_paths_from(
        &self,
        start: Option<Prefix>,
        after: Option<(Prefix, u32)>,
    ) -> impl Iterator<Item = (Prefix, impl Iterator<Item = &Route>)> {
        let routes = &self.routes;
        self.prefix_index
            .iter_from(start)
            .map(move |(prefix, ids)| {
                #[cfg(test)]
                prefix_group_visits::record();
                let resume = after.filter(|(key, _)| *key == prefix).map(|(_, id)| id);
                let paths = ids
                    .iter_after(resume)
                    .filter_map(move |(_, handle)| routes.get(handle));
                (prefix, paths)
            })
    }

    pub(crate) fn unicast_prefix_count(&self) -> usize {
        self.unicast_prefix_counts().iter().sum()
    }

    /// Distinct prefixes, `[IPv4, IPv6]`. O(1).
    pub(crate) fn unicast_prefix_counts(&self) -> [usize; 2] {
        [Afi::Ipv4, Afi::Ipv6].map(|afi| self.prefix_index.family_len(afi))
    }

    /// Every allocated unicast slot, vacancies included, so a checkpointed
    /// walk can yield between holes of a sparse table.
    pub(crate) fn iter_slots(&self) -> impl Iterator<Item = Option<&Route>> {
        self.routes.iter_slots()
    }

    /// Iterate unicast routes in route-query identity order, beginning at
    /// the cursor prefix and excluding identities at or before `after`.
    ///
    /// The prefix trie supplies prefix ordering; sorting each prefix's paths
    /// preserves full query identity order even for caller-supplied routes with
    /// a source peer different from this table's owner.
    pub fn iter_ordered_from(&self, after: Option<RouteQueryKey>) -> impl Iterator<Item = &Route> {
        self.iter_ordered_family_from(after, None)
    }

    pub(crate) fn iter_ordered_family_from(
        &self,
        after: Option<RouteQueryKey>,
        family: Option<Afi>,
    ) -> impl Iterator<Item = &Route> {
        let routes = &self.routes;
        let start = crate::update::route_query_start_prefix(after, family);
        if self.foreign_source_routes == 0 {
            let source = PageSource::of(self.peer);
            OrderedPathsIter::Uniform(
                self.prefix_index
                    .iter_from(start)
                    .flat_map(move |(prefix, ids)| {
                        let after_id = after.and_then(|cursor| {
                            if cursor.0 != prefix {
                                return None;
                            }
                            match source.cmp(&cursor.1) {
                                Ordering::Less => Some(u32::MAX),
                                Ordering::Equal => Some(cursor.2),
                                Ordering::Greater => None,
                            }
                        });
                        ids.iter_after(after_id)
                            .filter_map(move |(_, handle)| routes.get(handle))
                    })
                    .filter(move |route| {
                        after.is_none_or(|cursor| route_query_key(route) > cursor)
                    }),
            )
        } else {
            OrderedPathsIter::Mixed(
                self.prefix_index
                    .iter_from(start)
                    .flat_map(move |(_, ids)| {
                        let mut ordered: SmallVec<[(u32, u32); 1]> = ids.iter().collect();
                        ordered.sort_unstable_by_key(|(_, handle)| {
                            routes.get(*handle).map(route_query_key)
                        });
                        ordered
                            .into_iter()
                            .filter_map(move |(_, handle)| routes.get(handle))
                    })
                    .filter(move |route| {
                        after.is_none_or(|cursor| route_query_key(route) > cursor)
                    }),
            )
        }
    }

    /// Ordered exact-prefix walk with the same path-ID seek as
    /// [`Self::iter_ordered_family_from`].
    pub(crate) fn iter_ordered_prefix_from(
        &self,
        prefix: Prefix,
        after: Option<RouteQueryKey>,
    ) -> impl Iterator<Item = &Route> {
        let routes = &self.routes;
        let paths = self
            .prefix_index
            .get(&prefix)
            .filter(|_| after.is_none_or(|cursor| cursor.0 <= prefix));
        if self.foreign_source_routes == 0 {
            let source = PageSource::of(self.peer);
            let after_id = after.and_then(|cursor| {
                if cursor.0 != prefix {
                    return None;
                }
                match source.cmp(&cursor.1) {
                    Ordering::Less => Some(u32::MAX),
                    Ordering::Equal => Some(cursor.2),
                    Ordering::Greater => None,
                }
            });
            OrderedPathsIter::Uniform(
                paths
                    .into_iter()
                    .flat_map(move |ids| {
                        ids.iter_after(after_id)
                            .filter_map(move |(_, handle)| routes.get(handle))
                    })
                    .filter(move |route| {
                        after.is_none_or(|cursor| route_query_key(route) > cursor)
                    }),
            )
        } else {
            OrderedPathsIter::Mixed(
                paths
                    .into_iter()
                    .flat_map(move |ids| {
                        let mut ordered: SmallVec<[(u32, u32); 1]> = ids.iter().collect();
                        ordered.sort_unstable_by_key(|(_, handle)| {
                            routes.get(*handle).map(route_query_key)
                        });
                        ordered
                            .into_iter()
                            .filter_map(move |(_, handle)| routes.get(handle))
                    })
                    .filter(move |route| {
                        after.is_none_or(|cursor| route_query_key(route) > cursor)
                    }),
            )
        }
    }

    /// Resume a received-candidate scan inside one covering prefix, including
    /// losing Add-Path paths. The trie seeks directly to the relevant subtree.
    /// The cursor is the last prefix and path ID visited, not API order.
    /// Its owner must invalidate it on any relevant candidate mutation.
    pub(crate) fn iter_covered_from(
        &self,
        covering: Prefix,
        after: Option<(Prefix, u32)>,
    ) -> impl Iterator<Item = ((Prefix, u32), &Route)> {
        let routes = &self.routes;
        self.prefix_index
            .iter_from(Some(after.map_or(covering, |cursor| cursor.0)))
            .take_while(move |(prefix, _)| match (covering, *prefix) {
                (Prefix::V4(cover), Prefix::V4(prefix)) => {
                    prefix.len >= cover.len && Ipv4Prefix::new(prefix.addr, cover.len) == cover
                }
                (Prefix::V6(cover), Prefix::V6(prefix)) => {
                    prefix.len >= cover.len && Ipv6Prefix::new(prefix.addr, cover.len) == cover
                }
                _ => false,
            })
            .flat_map(move |(prefix, ids)| {
                let after_id = after
                    .filter(|cursor| cursor.0 == prefix)
                    .map(|cursor| cursor.1);
                ids.iter_after(after_id)
                    .filter_map(move |(path_id, handle)| {
                        routes.get(handle).map(|route| ((prefix, path_id), route))
                    })
            })
    }

    /// Mutate every unicast route while maintaining exact RPKI path counts.
    ///
    /// This crate-private callback is the only whole-route mutation boundary.
    /// Callers may update route data freely, but must preserve the indexed
    /// `(prefix, path_id)` identity. Changes to `validation_state` are
    /// reflected in the route family's counters before the next route is
    /// visited.
    ///
    /// # Panics
    ///
    /// Panics if a callback changes the route's indexed identity.
    #[cfg(test)]
    pub(crate) fn for_each_route_mut_accounting_rpki(
        &mut self,
        mut mutate: impl FnMut(&mut Route),
    ) {
        let Self {
            routes,
            unicast_stale,
            rpki_counts_v4,
            rpki_counts_v6,
            ..
        } = self;
        for route in routes.iter_mut() {
            let old_prefix = route.prefix;
            let old_path_id = route.path_id;
            let old_state = route.validation_state;
            let old_retention = route.retention();
            mutate(route);
            assert_eq!(
                (route.prefix, route.path_id),
                (old_prefix, old_path_id),
                "whole-route mutation must preserve indexed route identity"
            );
            unicast_stale.shift(old_retention, route.retention());
            let new_state = route.validation_state;
            if old_state == new_state {
                continue;
            }
            let counts = match old_prefix {
                Prefix::V4(_) => &mut *rpki_counts_v4,
                Prefix::V6(_) => &mut *rpki_counts_v6,
            };
            counts.decrement(old_state);
            counts.increment(new_state);
        }
    }

    pub(crate) fn unicast_slot_count(&self) -> usize {
        self.routes.slot_count()
    }

    pub(crate) fn vpn_slot(&self, slot: usize) -> Option<&VpnRibRoute> {
        self.vpn_routes.routes.get(u32::try_from(slot).ok()?)
    }

    /// Mutate rank only. A received path ID of zero has a separate index,
    /// even when nonzero siblings exist for the same destination.
    pub(crate) fn refresh_vpn_hops(
        &mut self,
        key: &rustbgpd_wire::VpnRouteKey,
        mut visit: impl FnMut(&mut VpnRibRoute),
    ) {
        let table = &mut self.vpn_routes;
        if !self.vpn_zero.is_empty()
            && let Some(route) = self.vpn_zero.lookup_mut(
                &mut table.routes,
                &VpnRibRouteKey {
                    nlri_key: *key,
                    path_id: 0,
                },
            )
        {
            visit(route);
        }
        if let Some(ids) = table.index.get(key) {
            for (_, handle) in ids.iter() {
                if let Some(route) = table.routes.get_mut(handle) {
                    visit(route);
                }
            }
        }
    }

    pub(crate) fn unicast_slot(&self, slot: usize) -> Option<&Route> {
        self.routes.get(u32::try_from(slot).ok()?)
    }

    /// Refresh both verdicts for one selection unit, maintaining the
    /// per-family RPKI counters before reporting each origin-state change.
    pub(crate) fn revalidate_prefix(
        &mut self,
        prefix: &Prefix,
        mut validate: impl FnMut(&mut Route) -> (RpkiValidation, rustbgpd_wire::AspaValidation),
        mut on_changed: impl FnMut(Prefix),
    ) -> u64 {
        let Self {
            routes,
            prefix_index,
            rpki_counts_v4,
            rpki_counts_v6,
            ..
        } = self;
        let mut visited = 0_u64;
        if let Some(ids) = prefix_index.get(prefix) {
            for (_, handle) in ids.iter() {
                let Some(route) = routes.get_mut(handle) else {
                    continue;
                };
                visited = visited.saturating_add(1);
                let old_state = route.validation_state;
                let (new_state, aspa) = validate(route);
                route.aspa_state = aspa;
                if old_state == new_state {
                    continue;
                }
                let counts = match route.prefix {
                    Prefix::V4(_) => &mut *rpki_counts_v4,
                    Prefix::V6(_) => &mut *rpki_counts_v6,
                };
                counts.decrement(old_state);
                counts.increment(new_state);
                route.validation_state = new_state;
                on_changed(route.prefix);
            }
        }
        visited
    }

    /// Exact post-policy Adj-RIB-In RPKI path counts for non-empty unicast
    /// families. Callers project negotiated zero rows from absent entries.
    #[must_use]
    pub fn rpki_validation_counts(&self) -> Vec<((Afi, Safi), RpkiValidationCounts)> {
        let mut counts = Vec::with_capacity(2);
        if !self.rpki_counts_v4.is_empty() {
            counts.push(((Afi::Ipv4, Safi::Unicast), self.rpki_counts_v4));
        }
        if !self.rpki_counts_v6.is_empty() {
            counts.push(((Afi::Ipv6, Safi::Unicast), self.rpki_counts_v6));
        }
        counts
    }

    /// Look up a route by prefix and path ID.
    #[must_use]
    pub fn get(&self, prefix: &Prefix, path_id: u32) -> Option<&Route> {
        self.routes.get(self.route_handle(prefix, path_id)?)
    }

    /// Transition one stored path to a new RPKI validation state while
    /// maintaining the exact per-family counters. Returns `false` when the
    /// identity is absent or already has `new_state`.
    #[cfg(test)]
    pub(crate) fn transition_rpki_validation(
        &mut self,
        prefix: &Prefix,
        path_id: u32,
        new_state: RpkiValidation,
    ) -> bool {
        let Some(handle) = self.route_handle(prefix, path_id) else {
            return false;
        };
        let route = self
            .routes
            .get_mut(handle)
            .expect("Adj-RIB-In prefix index references a live route");
        let old_state = route.validation_state;
        if old_state == new_state {
            return false;
        }
        let counts = match prefix {
            Prefix::V4(_) => &mut self.rpki_counts_v4,
            Prefix::V6(_) => &mut self.rpki_counts_v6,
        };
        counts.decrement(old_state);
        counts.increment(new_state);
        route.validation_state = new_state;
        true
    }

    /// Every stored unicast prefix equal to or more specific than `covering`:
    /// a trie walk under `covering`, never a table scan.
    pub fn prefixes_within(&self, covering: &Prefix) -> impl Iterator<Item = Prefix> {
        self.prefix_index
            .children(covering)
            .map(|(prefix, _)| prefix)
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

    /// Number of stored paths for one exact prefix.
    pub(crate) fn prefix_path_count(&self, prefix: &Prefix) -> usize {
        self.prefix_index.get(prefix).map_or(0, PathIndex::len)
    }

    pub(crate) fn unicast_multi_path_seen(&self) -> bool {
        self.unicast_multi_path_seen
    }

    /// Iterate all paths of one exact prefix through its existing index.
    pub fn iter_prefix(&self, prefix: &Prefix) -> impl Iterator<Item = &Route> + use<'_> {
        self.iter_prefix_after(prefix, None)
    }

    /// The path that stands for `prefix` where paths have no ID: 0, which a
    /// neighbor without Add-Path uses, or else the lowest.
    pub(crate) fn first_path_id(&self, prefix: &Prefix) -> Option<u32> {
        self.iter_prefix(prefix).next().map(|route| route.path_id)
    }

    /// [`Self::first_path_id`] for a VPN route.
    pub(crate) fn first_vpn_path_id(&self, key: &rustbgpd_wire::VpnRouteKey) -> Option<u32> {
        self.iter_vpn_for_nlri(key)
            .next()
            .map(|route| route.path_id)
    }

    /// Resume selection at the path after `after`, seeking within this exact prefix.
    pub(crate) fn iter_prefix_after(
        &self,
        prefix: &Prefix,
        after: Option<u32>,
    ) -> impl Iterator<Item = &Route> + use<'_> {
        self.prefix_index
            .get(prefix)
            .map_or(PathIndexIter::One(None), |paths| paths.iter_after(after))
            .inspect(|_| {
                #[cfg(test)]
                PREFIX_PATHS_READ.set(PREFIX_PATHS_READ.get() + 1);
            })
            .filter_map(move |(_, handle)| self.routes.get(handle))
    }

    #[cfg(test)]
    pub(crate) fn take_path_visits() -> usize {
        tests::take_path_visits()
    }

    /// Mark all routes matching the given address family as stale
    /// (RFC 4724 §4.2, with neither LLGR nor the RFC 8538 N bit).
    /// Returns the prefixes of previously GR-stale routes removed at this
    /// reset. LLGR-stale routes keep their original per-family deadline.
    pub fn mark_stale(&mut self, family: (Afi, Safi)) -> Vec<Prefix> {
        self.mark_stale_with_checkpoint(family, false, None, &mut || {})
    }

    /// [`Self::mark_stale`] checkpointing every slot visited (vacancies
    /// included), removal and scratch retirement.
    ///
    /// With `inherit`, a route still stale after the consecutive-restart
    /// deletion and not yet recorded is recorded as inherited under that
    /// generation, in the same walk.
    pub(crate) fn mark_stale_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        inherit: Option<u32>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<Prefix> {
        self.mark_stale_keys_with_checkpoint(family, retain_gr_stale, inherit, checkpoint)
            .into_iter()
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// [`Self::mark_stale_with_checkpoint`], returning the deleted path keys.
    pub(crate) fn mark_stale_keys_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        inherit: Option<u32>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        self.mark_stale_keys_inner(family, retain_gr_stale, inherit, checkpoint)
    }

    fn mark_stale_keys_inner(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        inherit: Option<u32>,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        // Only unicast routes live in the slab (`route_matches_family`).
        if family.1 != Safi::Unicast {
            return Vec::new();
        }
        let deleted = if retain_gr_stale {
            Vec::new()
        } else {
            self.sweep_stale_family_keys_with_checkpoint(family, false, checkpoint)
        };
        for route in self.routes.iter_slots_mut() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if !route_matches_family(route, family) {
                continue;
            }
            mark_unicast_route(route, inherit, &mut self.inherited, &mut self.unicast_stale);
        }
        deleted
    }

    /// [`Self::mark_stale_with_checkpoint`] for one unicast prefix. Passes
    /// each deleted path to `changed` and returns whether there was one.
    pub(crate) fn mark_prefix_stale(
        &mut self,
        prefix: &Prefix,
        retain_gr_stale: bool,
        inherit: Option<u32>,
        changed: &mut impl FnMut((Prefix, u32)),
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let Some(paths) = self.prefix_index.get(prefix) else {
            return false;
        };
        let mut deleted = Vec::new();
        for (path_id, handle) in paths.iter() {
            checkpoint();
            let Some(route) = self.routes.get_mut(handle) else {
                continue;
            };
            if route.is_stale && !retain_gr_stale {
                deleted.push(path_id);
            } else {
                mark_unicast_route(route, inherit, &mut self.inherited, &mut self.unicast_stale);
            }
        }
        for &path_id in &deleted {
            changed((*prefix, path_id));
            self.llgr_stale_local_tags.remove(&(*prefix, path_id));
            self.remove_route_entry_with_checkpoint(prefix, path_id, checkpoint);
        }
        !deleted.is_empty()
    }

    /// Drop one inherited key, freeing the record with its last entry.
    fn forget_inherited(&mut self, key: &(Prefix, u32)) {
        if let Some(inherited) = self.inherited.as_mut()
            && inherited.remove(key).is_some()
            && inherited.is_empty()
        {
            self.inherited = None;
        }
    }

    /// Forget every inherited key.
    pub(crate) fn clear_inherited(&mut self) {
        self.inherited = None;
    }

    /// Inherited unicast keys whose generation `ends` accepts and whose
    /// route is still stale, checkpointing each entry visited.
    pub(crate) fn inherited_keys_with_checkpoint(
        &self,
        ends: impl Fn(u32) -> bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        let Some(inherited) = self.inherited.as_deref() else {
            return Vec::new();
        };
        let mut keys = Vec::new();
        for (&(prefix, path_id), &generation) in inherited {
            checkpoint();
            if ends(generation)
                && self
                    .get(&prefix, path_id)
                    .is_some_and(|route| route.is_stale || route.status.is_llgr_stale())
            {
                keys.push((prefix, path_id));
            }
        }
        keys
    }

    /// Inherited keys held, for tests.
    #[cfg(test)]
    pub(crate) fn inherited_len(&self) -> usize {
        self.inherited
            .as_deref()
            .map_or(0, std::collections::HashMap::len)
    }

    /// Clear the stale flag on routes matching the given address family.
    /// Returns the prefixes of the routes this changed: a GR or LLGR stale
    /// flag cleared, or the locally added `LLGR_STALE` community removed.
    pub fn clear_stale(&mut self, family: (Afi, Safi)) -> Vec<Prefix> {
        self.clear_stale_with_checkpoint(family, false, &mut || {})
    }

    /// Clear one family's GR and LLGR stale flags, or with `llgr_only` just
    /// the LLGR flag, checkpointing every slot visited (vacancies included),
    /// each local community cleanup and scratch retirement.
    pub(crate) fn clear_stale_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr_only: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<Prefix> {
        self.clear_stale_keys_with_checkpoint(family, llgr_only, checkpoint)
            .into_iter()
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// [`Self::clear_stale_with_checkpoint`], returning changed path keys.
    pub(crate) fn clear_stale_keys_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr_only: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        // Only unicast routes live in the slab (`route_matches_family`).
        if family.1 != Safi::Unicast {
            return Vec::new();
        }
        let tags = self.llgr_stale_local_tags.len();
        let mut changed = Vec::with_capacity(
            self.retained_family_len(family, false) + self.retained_family_len(family, true) + tags,
        );
        checkpoint();
        let mut clear_local_llgr = Vec::with_capacity(tags);
        checkpoint();
        for route in self.routes.iter_slots_mut() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if route_matches_family(route, family) {
                let key = (route.prefix, route.path_id);
                let tagged = self.llgr_stale_local_tags.contains_key(&key);
                if (route.is_stale && !llgr_only) || route.status.is_llgr_stale() || tagged {
                    changed.push(key);
                }
                let before = route.retention();
                if !llgr_only {
                    route.is_stale = false;
                }
                route.status.set_llgr_stale(false);
                self.unicast_stale.shift(before, route.retention());
                if tagged {
                    clear_local_llgr.push(key);
                }
            }
        }
        self.clear_local_llgr_stale_community(&clear_local_llgr, checkpoint);
        retire_llgr_keys(clear_local_llgr, checkpoint);
        changed
    }

    /// Remove all routes whose family is NOT in `keep`, returning their
    /// prefixes.  Used during graceful restart to withdraw routes for
    /// families not covered by the peer's GR capability.
    pub fn withdraw_families_except(&mut self, keep: &[(Afi, Safi)]) -> Vec<Prefix> {
        self.withdraw_families_except_with_checkpoint(keep, &mut || {})
    }

    /// [`Self::withdraw_families_except`] checkpointing every slot visited
    /// (vacancies included), removal and scratch retirement.
    pub(crate) fn withdraw_families_except_with_checkpoint(
        &mut self,
        keep: &[(Afi, Safi)],
        checkpoint: &mut impl FnMut(),
    ) -> Vec<Prefix> {
        self.withdraw_families_except_keys_with_checkpoint(keep, checkpoint)
            .into_iter()
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// [`Self::withdraw_families_except_with_checkpoint`], returning withdrawn path keys.
    pub(crate) fn withdraw_families_except_keys_with_checkpoint(
        &mut self,
        keep: &[(Afi, Safi)],
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        let mut to_remove: Vec<(Prefix, u32)> = Vec::new();
        checkpoint();
        let routes = self.routes.len();
        for route in self.routes.iter_slots() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if !keep.iter().any(|&fam| route_matches_family(route, fam)) {
                if to_remove.is_empty() {
                    // Withdrawals are rare; reserve only once one exists.
                    to_remove.reserve_exact(routes);
                    checkpoint();
                }
                to_remove.push((route.prefix, route.path_id));
            }
        }
        checkpoint();
        for key in &to_remove {
            checkpoint();
            self.llgr_stale_local_tags.remove(key);
            self.remove_route_entry_with_checkpoint(&key.0, key.1, checkpoint);
            checkpoint();
        }
        checkpoint();
        to_remove
    }

    /// Remove all stale routes, returning their prefixes.
    #[cfg(test)]
    pub fn sweep_stale(&mut self) -> Vec<Prefix> {
        let stale: Vec<(Prefix, u32)> = self
            .routes
            .iter()
            .filter(|r| r.is_stale)
            .map(|r| (r.prefix, r.path_id))
            .collect();
        let mut prefixes = Vec::new();
        for key in &stale {
            prefixes.push(key.0);
            self.llgr_stale_local_tags.remove(key);
            self.remove_route_entry(&key.0, key.1);
        }
        prefixes
    }

    /// Remove stale routes for a specific family, returning their prefixes.
    /// Used when a family was in GR but not in the peer's LLGR capability.
    #[cfg(test)]
    pub fn sweep_stale_family(&mut self, family: (Afi, Safi)) -> Vec<Prefix> {
        self.sweep_stale_family_with_checkpoint(family, false, &mut || {})
    }

    /// Remove one family's GR-stale routes, or with `llgr` its LLGR-stale
    /// routes, checkpointing every slot visited (vacancies included),
    /// removal and scratch retirement.
    #[cfg(test)]
    pub(crate) fn sweep_stale_family_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<Prefix> {
        self.sweep_stale_family_keys_with_checkpoint(family, llgr, checkpoint)
            .into_iter()
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// `sweep_stale_family_with_checkpoint`, returning removed path keys.
    pub(crate) fn sweep_stale_family_keys_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        if family.1 != Safi::Unicast {
            return Vec::new();
        }
        checkpoint();
        let mut stale: Vec<(Prefix, u32)> =
            Vec::with_capacity(self.retained_family_len(family, llgr));
        checkpoint();
        stale.extend(
            self.routes
                .iter_slots()
                .inspect(|_| checkpoint())
                .flatten()
                .filter(|r| {
                    (if llgr {
                        r.status.is_llgr_stale()
                    } else {
                        r.is_stale
                    }) && route_matches_family(r, family)
                })
                .map(|r| (r.prefix, r.path_id)),
        );
        checkpoint();
        for key in &stale {
            checkpoint();
            self.llgr_stale_local_tags.remove(key);
            self.remove_route_entry_with_checkpoint(&key.0, key.1, checkpoint);
            checkpoint();
        }
        checkpoint();
        stale
    }

    /// Resolve unicast GR End-of-RIB in one classification pass: remove
    /// unrefreshed GR/LLGR paths and clear local LLGR tags on retained paths.
    /// Returns every changed prefix, including duplicates for Add-Path.
    #[cfg(test)]
    pub(crate) fn finish_gr_family(&mut self, family: (Afi, Safi)) -> Vec<Prefix> {
        self.finish_gr_family_with_checkpoint(family, &mut || {})
    }

    /// Checkpoints every slot visited (vacancies included), removal, local
    /// community cleanup and scratch retirement; scratch is reserved from
    /// the maintained stale counts and the local-tag count.
    #[cfg(test)]
    pub(crate) fn finish_gr_family_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        checkpoint: &mut impl FnMut(),
    ) -> Vec<Prefix> {
        self.finish_gr_family_keys_with_checkpoint(family, checkpoint)
            .into_iter()
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// `finish_gr_family_with_checkpoint`, returning changed path keys.
    pub(crate) fn finish_gr_family_keys_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        // Only unicast routes live in the slab (`route_matches_family`).
        if family.1 != Safi::Unicast {
            return Vec::new();
        }
        let tags = self.llgr_stale_local_tags.len();
        let mut stale = Vec::with_capacity(
            self.retained_family_len(family, false) + self.retained_family_len(family, true),
        );
        checkpoint();
        let mut clear_local_llgr = Vec::with_capacity(tags);
        checkpoint();
        for route in self.routes.iter_slots().inspect(|_| checkpoint()).flatten() {
            if route_matches_family(route, family) {
                let key = (route.prefix, route.path_id);
                if route.is_stale || route.status.is_llgr_stale() {
                    stale.push(key);
                } else if self.llgr_stale_local_tags.contains_key(&key) {
                    clear_local_llgr.push(key);
                }
            }
        }
        let mut changed = Vec::with_capacity(stale.len() + clear_local_llgr.len());
        checkpoint();
        for key in &stale {
            checkpoint();
            changed.push(*key);
            self.llgr_stale_local_tags.remove(key);
            self.remove_route_entry_with_checkpoint(&key.0, key.1, checkpoint);
            checkpoint();
        }
        retire_llgr_keys(stale, checkpoint);
        self.clear_local_llgr_stale_community(&clear_local_llgr, checkpoint);
        for key in &clear_local_llgr {
            checkpoint();
            changed.push(*key);
        }
        retire_llgr_keys(clear_local_llgr, checkpoint);
        changed
    }

    /// Whether End-of-RIB still has unicast routes of `family` to remove:
    /// with `llgr` LLGR-stale ones, with `gr` GR-stale ones. A locally tagged
    /// route is LLGR-stale: whatever ends that state also removes the tag.
    pub(crate) fn owes_end_of_rib(&self, family: (Afi, Safi), gr: bool, llgr: bool) -> bool {
        (llgr && self.retained_family_len(family, true) != 0)
            || (gr && self.retained_family_len(family, false) != 0)
    }

    /// End-of-RIB for one unicast prefix: with `gr` remove its GR-stale paths,
    /// with `llgr` its LLGR-stale ones, and clear the local LLGR tag of the
    /// others. Passes each changed path to `changed` and returns whether there
    /// was one.
    pub(crate) fn finish_prefix_stale(
        &mut self,
        prefix: &Prefix,
        gr: bool,
        llgr: bool,
        changed: &mut impl FnMut((Prefix, u32)),
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let Some(paths) = self.prefix_index.get(prefix) else {
            return false;
        };
        let (mut stale, mut tagged) = (Vec::new(), Vec::new());
        for (path_id, handle) in paths.iter() {
            checkpoint();
            let Some(route) = self.routes.get(handle) else {
                continue;
            };
            let key = (*prefix, path_id);
            if (llgr && route.status.is_llgr_stale()) || (gr && route.is_stale) {
                stale.push(key);
            } else if llgr && self.llgr_stale_local_tags.contains_key(&key) {
                tagged.push(key);
            }
        }
        for key in &stale {
            self.llgr_stale_local_tags.remove(key);
            self.remove_route_entry_with_checkpoint(&key.0, key.1, checkpoint);
        }
        self.clear_local_llgr_stale_community(&tagged, checkpoint);
        stale.iter().chain(&tagged).copied().for_each(changed);
        !stale.is_empty() || !tagged.is_empty()
    }

    /// Promote GR-stale routes to LLGR-stale for the given family (RFC 9494).
    ///
    /// - Routes with `NO_LLGR` community are removed (must not enter LLGR).
    /// - Remaining stale routes: `is_stale=false`, `is_llgr_stale=true`,
    ///   `LLGR_STALE` community added.
    ///
    /// Returns prefixes affected (for best-path recalc).
    pub fn promote_to_llgr_stale(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) -> Vec<Prefix> {
        self.promote_to_llgr_stale_with_checkpoint(family, attr_intern, &mut || {})
    }

    pub(crate) fn promote_to_llgr_stale_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<Prefix> {
        self.promote_to_llgr_stale_keys_with_checkpoint(family, attr_intern, checkpoint)
            .into_iter()
            .map(|(prefix, _)| prefix)
            .collect()
    }

    /// [`Self::promote_to_llgr_stale_with_checkpoint`], returning changed path keys.
    pub(crate) fn promote_to_llgr_stale_keys_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<(Prefix, u32)> {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        if family.1 != Safi::Unicast {
            return Vec::new();
        }
        checkpoint();
        let capacity = self.gr_stale_family_len(family);
        let mut no_llgr_keys: Vec<(Prefix, u32)> = Vec::new();
        checkpoint();
        for route in self.routes.iter_slots() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if route.is_stale
                && route_matches_family(route, family)
                && route.communities().contains(&COMMUNITY_NO_LLGR)
            {
                if no_llgr_keys.is_empty() {
                    no_llgr_keys.reserve_exact(capacity);
                    checkpoint();
                }
                no_llgr_keys.push((route.prefix, route.path_id));
            }
        }
        let mut affected = Vec::with_capacity(capacity);
        checkpoint();
        for key in &no_llgr_keys {
            checkpoint();
            affected.push(*key);
            self.llgr_stale_local_tags.remove(key);
            self.remove_route_entry_with_checkpoint(&key.0, key.1, checkpoint);
            checkpoint();
        }
        // Walk slots, not routes, so vacancies of a sparse slab yield too.
        for route in self.routes.iter_slots_mut() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if route.is_stale && route_matches_family(route, family) {
                let key = (route.prefix, route.path_id);
                promote_unicast_route(
                    route,
                    &mut self.unicast_stale,
                    &mut self.llgr_stale_local_tags,
                    attr_intern,
                    checkpoint,
                );
                affected.push(key);
            }
        }
        retire_llgr_keys(no_llgr_keys, checkpoint);
        affected
    }

    /// [`Self::promote_to_llgr_stale`] for one prefix. Passes each promoted or
    /// removed path to `changed` and returns whether there was one.
    pub(crate) fn promote_prefix_to_llgr_stale(
        &mut self,
        prefix: &Prefix,
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        changed: &mut impl FnMut((Prefix, u32)),
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        let Some(paths) = self.prefix_index.get(prefix) else {
            return false;
        };
        let mut any = false;
        let mut no_llgr = Vec::new();
        for (path_id, handle) in paths.iter() {
            let Some(route) = self.routes.get_mut(handle).filter(|route| route.is_stale) else {
                continue;
            };
            any = true;
            changed((*prefix, path_id));
            if route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_NO_LLGR)
            {
                no_llgr.push(path_id);
            } else {
                promote_unicast_route(
                    route,
                    &mut self.unicast_stale,
                    &mut self.llgr_stale_local_tags,
                    attr_intern,
                    checkpoint,
                );
            }
        }
        for path_id in no_llgr {
            self.llgr_stale_local_tags.remove(&(*prefix, path_id));
            self.remove_route_entry_with_checkpoint(prefix, path_id, checkpoint);
        }
        any
    }

    /// Remove all LLGR-stale routes, returning their prefixes.
    #[cfg(test)]
    pub fn sweep_llgr_stale(&mut self) -> Vec<Prefix> {
        let stale: Vec<(Prefix, u32)> = self
            .routes
            .iter()
            .filter(|r| r.status.is_llgr_stale())
            .map(|r| (r.prefix, r.path_id))
            .collect();
        let mut prefixes = Vec::new();
        for key in &stale {
            prefixes.push(key.0);
            self.llgr_stale_local_tags.remove(key);
            self.remove_route_entry(&key.0, key.1);
        }
        prefixes
    }

    /// Remove LLGR-stale routes for a specific family, returning their
    /// prefixes. `EoR` during the LLGR phase deletes what was not
    /// re-advertised (RFC 4724 §4.1 via RFC 9494 §4.2).
    #[cfg(test)]
    pub fn sweep_llgr_stale_family(&mut self, family: (Afi, Safi)) -> Vec<Prefix> {
        self.sweep_stale_family_with_checkpoint(family, true, &mut || {})
    }

    /// Clear the LLGR-stale flag on routes matching the given family.
    /// Called when `EoR` is received during LLGR phase. Returns the prefixes
    /// of the routes this changed: the LLGR-stale flag cleared, or the
    /// locally added `LLGR_STALE` community removed.
    pub fn clear_llgr_stale(&mut self, family: (Afi, Safi)) -> Vec<Prefix> {
        self.clear_stale_with_checkpoint(family, true, &mut || {})
    }

    // --- FlowSpec methods ---

    /// Insert or replace a `FlowSpec` route.
    ///
    /// Returns `true` if an existing route at the same key was replaced.
    pub fn insert_flowspec(&mut self, route: FlowSpecRoute) -> bool {
        let key = route.key();
        if !self.flowspec_llgr_stale_local_tags.is_empty() {
            self.flowspec_llgr_stale_local_tags.remove(&key);
        }
        self.flowspec_add_path_seen |= route.path_id != 0;
        let count = &mut self.flowspec_counts[usize::from(key.rd.is_some())]
            [usize::from(key.afi == Afi::Ipv6)];
        let replaced = self.flowspec_routes.insert(key, route).is_some();
        *count += usize::from(!replaced);
        replaced
    }

    /// Withdraw a `FlowSpec` route by family-complete key.
    pub fn withdraw_flowspec(&mut self, key: &FlowSpecRouteKey) -> bool {
        if !self.flowspec_llgr_stale_local_tags.is_empty() {
            self.flowspec_llgr_stale_local_tags.remove(key);
        }
        if self.flowspec_routes.remove(key).is_none() {
            return false;
        }
        self.flowspec_counts[usize::from(key.rd.is_some())][usize::from(key.afi == Afi::Ipv6)] -= 1;
        true
    }

    /// Iterate over all `FlowSpec` routes.
    pub fn iter_flowspec(&self) -> impl Iterator<Item = &FlowSpecRoute> {
        self.flowspec_routes.values()
    }

    pub(crate) fn get_flowspec(&self, key: &FlowSpecRouteKey) -> Option<&FlowSpecRoute> {
        self.flowspec_routes.get(key)
    }

    /// Whether a `FlowSpec` route with a non-zero Add-Path ID has been stored
    /// since the table was last cleared. No session negotiates Add-Path for
    /// `FlowSpec` and injection uses path ID 0, so this is normally false and
    /// a rule's only possible row is the one keyed with path ID 0.
    pub(crate) fn flowspec_add_path_seen(&self) -> bool {
        self.flowspec_add_path_seen
    }

    // --- EVPN methods (RFC 7432) ---
    //
    // Insert / withdraw / iter for route-reflector distribution, plus full
    // GR + LLGR stale handling parallel to unicast and FlowSpec: see
    // mark_stale_evpn / clear_stale_evpn / sweep_stale_evpn /
    // promote_to_llgr_stale_evpn / sweep_llgr_stale_evpn /
    // clear_llgr_stale_evpn below.

    /// Insert or replace an EVPN route, keyed by its RFC 7432 identity.
    ///
    /// Re-advertising the same key with a new attribute set (notably RFC 7432
    /// §7.7 MAC Mobility, which increments a sequence number on every move)
    /// strands the previous interned set. Callers must run
    /// [`crate::attr_intern::AttrInternTable::gc`] after a batch of
    /// inserts/withdraws to reclaim it — see the EVPN
    /// announce/withdraw/inject paths in the RIB manager.
    ///
    /// Returns `true` if an existing route at the same key was replaced.
    pub fn insert_evpn(&mut self, route: EvpnRibRoute) -> bool {
        let key = route.key();
        // Re-advertising a key drops any record that *we* locally injected
        // LLGR_STALE on the prior version of it — exactly as unicast `insert`
        // and FlowSpec `insert_flowspec` clear their stale tags. Without this,
        // a later EoR (`clear_llgr_stale_evpn`) would treat this fresh route as
        // locally tagged and strip a peer-originated LLGR_STALE off it.
        if !self.evpn_llgr_stale_local_tags.is_empty() {
            self.evpn_llgr_stale_local_tags.remove(&key);
        }
        self.evpn_routes.insert(&key, route)
    }

    /// Withdraw an EVPN route. Returns `true` if it existed.
    pub fn withdraw_evpn(&mut self, key: &EvpnRouteKey) -> bool {
        // Mirror unicast `withdraw` / FlowSpec `withdraw_flowspec`: a withdrawn
        // key can no longer carry a locally-injected LLGR_STALE tag.
        if !self.evpn_llgr_stale_local_tags.is_empty() {
            self.evpn_llgr_stale_local_tags.remove(key);
        }
        self.evpn_routes.remove(key).is_some()
    }

    /// Look up an EVPN route by key.
    #[must_use]
    pub fn get_evpn(&self, key: &EvpnRouteKey) -> Option<&EvpnRibRoute> {
        self.evpn_routes.get(key)
    }

    /// Iterate over all EVPN routes in this Adj-RIB-In.
    pub fn iter_evpn(&self) -> impl Iterator<Item = &EvpnRibRoute> {
        self.evpn_routes.values()
    }

    /// Snapshot identity and upper slot bound; neither follows hash-index growth.
    pub(crate) fn evpn_snapshot_state(&self) -> (Option<std::sync::Arc<()>>, usize) {
        (
            self.evpn_routes.identity.clone(),
            self.evpn_routes.routes.slot_count(),
        )
    }

    /// Read a stable EVPN slot directly, including its vacant case.
    pub(crate) fn evpn_snapshot_slot(&self, slot: u32) -> Option<&EvpnRibRoute> {
        self.evpn_routes.routes.get(slot)
    }

    #[cfg(test)]
    pub(crate) fn evpn_index_shards(&self) -> usize {
        self.evpn_routes.index.shards().len()
    }

    /// Return the number of EVPN routes stored.
    #[must_use]
    pub fn evpn_len(&self) -> usize {
        self.evpn_routes.len()
    }

    // --- EVPN GR/LLGR stale handling (RFC 4724 + RFC 9494) ---
    //
    // Follows the unicast pattern (not FlowSpec): EvpnRibRoute attributes
    // are Arc<AttrSet>, so community injection goes through
    // copy-on-write `AttrSet::edit` to preserve the intern-table sharing invariant.
    //
    // EVPN has a single family tuple (Afi::L2Vpn, Safi::Evpn), so family
    // match checks reduce to direct equality.

    /// Mark all EVPN routes as stale if `family == (L2Vpn, Evpn)`.
    ///
    /// With neither LLGR nor the RFC 8538 N bit, remove previously GR-stale
    /// routes and return their keys for withdrawal. LLGR-stale routes stay in
    /// LLGR.
    pub fn mark_stale_evpn(&mut self, family: (Afi, Safi)) -> Vec<EvpnRouteKey> {
        self.mark_stale_evpn_with_checkpoint(family, false, &mut || {})
    }

    /// [`Self::mark_stale_evpn`] checkpointing every visited route, removal and
    /// marked route.
    pub(crate) fn mark_stale_evpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<EvpnRouteKey> {
        if family != (Afi::L2Vpn, Safi::Evpn) {
            return Vec::new();
        }
        let deleted = if retain_gr_stale {
            Vec::new()
        } else {
            self.sweep_stale_family_evpn_with_checkpoint(family, false, checkpoint)
        };
        // LLGR-stale routes are retained as-is (RFC 9494: consecutive resets
        // neither delete nor re-mark them; the original deadline governs).
        self.evpn_routes
            .for_each_mut_with_checkpoint(checkpoint, |_, route| {
                if !route.is_llgr_stale {
                    route.is_stale = true;
                }
            });
        deleted
    }

    /// Clear the stale flag on EVPN routes (both `is_stale` and
    /// `is_llgr_stale`), stripping any locally-injected `LLGR_STALE`
    /// community. Peer-originated `LLGR_STALE` communities are preserved.
    pub fn clear_stale_evpn(&mut self, family: (Afi, Safi)) {
        self.clear_stale_evpn_with_checkpoint(family, false, &mut || {});
    }

    /// Clear the GR and LLGR stale flags, or with `llgr_only` just the
    /// LLGR flag, checkpointing every visited route, each local community
    /// cleanup and scratch retirement.
    pub(crate) fn clear_stale_evpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr_only: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        if family != (Afi::L2Vpn, Safi::Evpn) {
            return;
        }
        let mut clear_local_llgr = Vec::with_capacity(self.evpn_llgr_stale_local_tags.len());
        checkpoint();
        self.evpn_routes
            .for_each_mut_with_checkpoint(checkpoint, |key, route| {
                if !llgr_only {
                    route.is_stale = false;
                }
                route.is_llgr_stale = false;
                if self.evpn_llgr_stale_local_tags.contains_key(key) {
                    clear_local_llgr.push(*key);
                }
            });
        self.clear_local_llgr_stale_evpn_community(&clear_local_llgr, checkpoint);
        retire_llgr_keys(clear_local_llgr, checkpoint);
    }

    /// Remove all stale EVPN routes, returning their keys.
    #[cfg(test)]
    pub fn sweep_stale_evpn(&mut self) -> Vec<EvpnRouteKey> {
        self.sweep_stale_family_evpn_with_checkpoint((Afi::L2Vpn, Safi::Evpn), false, &mut || {})
    }

    /// Remove stale EVPN routes if `family == (L2Vpn, Evpn)`. Used when a
    /// family was in GR but not in the peer's LLGR capability.
    #[cfg(test)]
    pub fn sweep_stale_family_evpn(&mut self, family: (Afi, Safi)) -> Vec<EvpnRouteKey> {
        self.sweep_stale_family_evpn_with_checkpoint(family, false, &mut || {})
    }

    /// GR-stale, or with `llgr` LLGR-stale, EVPN removal with checkpoints.
    pub(crate) fn sweep_stale_family_evpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<EvpnRouteKey> {
        if family != (Afi::L2Vpn, Safi::Evpn) {
            return Vec::new();
        }
        checkpoint();
        let mut stale: Vec<EvpnRouteKey> =
            Vec::with_capacity(self.retained_family_len(family, llgr));
        checkpoint();
        stale.extend(
            self.evpn_routes
                .routes
                .iter_slots()
                .inspect(|_| checkpoint())
                .flatten()
                .filter(|r| if llgr { r.is_llgr_stale } else { r.is_stale })
                .map(EvpnRibRoute::key),
        );
        for key in &stale {
            checkpoint();
            self.evpn_llgr_stale_local_tags.remove(key);
            self.evpn_routes.remove(key);
            checkpoint();
        }
        checkpoint();
        stale
    }

    /// Promote GR-stale EVPN routes to LLGR-stale (RFC 9494).
    ///
    /// - Routes with `NO_LLGR` community are removed (must not enter LLGR).
    /// - Remaining stale routes: `is_stale=false`, `is_llgr_stale=true`,
    ///   `LLGR_STALE` community added via `AttrSet::edit`.
    ///
    /// Returns keys affected (for best-path recalc).
    pub fn promote_to_llgr_stale_evpn(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) -> Vec<EvpnRouteKey> {
        self.promote_to_llgr_stale_evpn_with_checkpoint(family, attr_intern, &mut || {})
    }

    pub(crate) fn promote_to_llgr_stale_evpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<EvpnRouteKey> {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        if family != (Afi::L2Vpn, Safi::Evpn) {
            return Vec::new();
        }
        checkpoint();
        let capacity = self.gr_stale_family_len(family);
        let mut no_llgr_keys: Vec<EvpnRouteKey> = Vec::new();
        checkpoint();
        for slot in self.evpn_routes.routes.iter_slots() {
            checkpoint();
            let Some(route) = slot else { continue };
            if route.is_stale && route.communities().contains(&COMMUNITY_NO_LLGR) {
                if no_llgr_keys.is_empty() {
                    no_llgr_keys.reserve_exact(capacity);
                    checkpoint();
                }
                no_llgr_keys.push(route.key());
            }
        }
        let mut affected = Vec::with_capacity(capacity);
        checkpoint();
        for key in &no_llgr_keys {
            checkpoint();
            affected.push(*key);
            self.evpn_llgr_stale_local_tags.remove(key);
            self.evpn_routes.remove(key);
            checkpoint();
        }
        for slot in self.evpn_routes.routes.iter_slots_mut() {
            checkpoint();
            let Some(route) = slot else { continue };
            let before = route.retention();
            if route.is_stale {
                route.is_stale = false;
                route.is_llgr_stale = true;
                checkpoint();
                if AttrSet::edit(&mut route.attributes, add_llgr_stale_community) {
                    self.evpn_llgr_stale_local_tags.insert(route.key(), ());
                }
                checkpoint();
                attr_intern.intern(&mut route.attributes);
                checkpoint();
                affected.push(route.key());
            }
            self.evpn_routes.counts.shift(before, route.retention());
        }
        retire_llgr_keys(no_llgr_keys, checkpoint);
        affected
    }

    /// Remove all LLGR-stale EVPN routes, returning their keys.
    #[cfg(test)]
    pub fn sweep_llgr_stale_evpn(&mut self) -> Vec<EvpnRouteKey> {
        self.sweep_stale_family_evpn_with_checkpoint((Afi::L2Vpn, Safi::Evpn), true, &mut || {})
    }

    /// Remove LLGR-stale EVPN routes if `family == (L2Vpn, Evpn)`, returning
    /// their keys. `EoR` during the LLGR phase deletes what was not
    /// re-advertised (RFC 4724 §4.1 via RFC 9494 §4.2).
    #[cfg(test)]
    pub fn sweep_llgr_stale_family_evpn(&mut self, family: (Afi, Safi)) -> Vec<EvpnRouteKey> {
        if family != (Afi::L2Vpn, Safi::Evpn) {
            return Vec::new();
        }
        self.sweep_llgr_stale_evpn()
    }

    /// Clear the LLGR-stale flag on EVPN routes. Called when `EoR` is
    /// received during LLGR phase.
    pub fn clear_llgr_stale_evpn(&mut self, family: (Afi, Safi)) {
        self.clear_stale_evpn_with_checkpoint(family, true, &mut || {});
    }

    // --- BGP-LS methods (ADR-0077 receive/API slice) ---

    /// Insert or replace a BGP-LS route, keyed by opaque RFC 9552 identity.
    ///
    /// Returns `true` if an existing route at the same opaque key was replaced.
    /// A replacement may strand the previous route's interned attribute set.
    /// BGP-LS batch callers run [`crate::attr_intern::AttrInternTable::gc`]
    /// once after any replacement or real withdrawal, after Loc-RIB
    /// recomputation has dropped any selected-route clone.
    pub fn insert_bgpls(&mut self, route: BgpLsRibRoute) -> bool {
        let key = route.key();
        // Mirror unicast `insert` / `insert_evpn`: a re-advertised key drops
        // any record that *we* locally injected LLGR_STALE on its prior
        // version, so a later EoR never strips a peer-originated community.
        if !self.bgpls_llgr_stale_local_tags.is_empty() {
            self.bgpls_llgr_stale_local_tags.remove(&key);
        }
        self.bgpls_routes.insert(key, route).is_some()
    }

    /// Withdraw a BGP-LS route. Returns `true` if it existed.
    pub fn withdraw_bgpls(&mut self, key: &BgpLsRouteKey) -> bool {
        // A withdrawn key can no longer carry a locally-injected LLGR_STALE tag.
        if !self.bgpls_llgr_stale_local_tags.is_empty() {
            self.bgpls_llgr_stale_local_tags.remove(key);
        }
        self.bgpls_routes.remove(key).is_some()
    }

    /// Withdraw all BGP-LS routes from this Adj-RIB-In.
    ///
    /// Not on the GR path: BGP-LS spans two family tuples ((`BgpLs`,
    /// `BgpLs`) and (`BgpLs`, `BgpLsVpn`)), so GR entry prunes per tuple
    /// rather than clearing the table. A tuple the peer advertised for GR is
    /// retained by `mark_stale_bgpls` and stays visible to `iter_bgpls` —
    /// which is what keeps ORR vantages resolved through the restart window
    /// — then either promotes via `promote_to_llgr_stale_bgpls` or is swept
    /// by `sweep_stale_bgpls` / `sweep_stale_family_bgpls` when its deadline
    /// fires. A tuple outside the peer's GR capability is withdrawn key by
    /// key at GR entry instead. This whole-table clear stays available for
    /// dropping every BGP-LS object at once, and clears the locally-injected
    /// `LLGR_STALE` tags with them.
    pub fn withdraw_all_bgpls(&mut self) -> Vec<BgpLsRouteKey> {
        let keys: Vec<_> = self.bgpls_routes.keys().cloned().collect();
        self.bgpls_routes.clear();
        self.bgpls_llgr_stale_local_tags.clear();
        keys
    }

    /// Look up a BGP-LS route by opaque key.
    #[must_use]
    pub fn get_bgpls(&self, key: &BgpLsRouteKey) -> Option<&BgpLsRibRoute> {
        self.bgpls_routes.get(key)
    }

    /// Iterate over all BGP-LS routes in this Adj-RIB-In.
    pub fn iter_bgpls(&self) -> impl Iterator<Item = &BgpLsRibRoute> {
        self.bgpls_routes.values()
    }

    /// Return the number of BGP-LS routes stored.
    #[must_use]
    pub fn bgpls_len(&self) -> usize {
        self.bgpls_routes.len()
    }

    // --- BGP-LS GR/LLGR stale handling (RFC 4724 + RFC 9494) ---
    //
    // Follows the EVPN pattern: BgpLsRibRoute attributes are
    // Arc<AttrSet>, so community injection goes through
    // copy-on-write `AttrSet::edit` to preserve the intern-table sharing invariant.
    //
    // Unlike EVPN, BGP-LS spans two family tuples — (BgpLs, BgpLs) and
    // (BgpLs, BgpLsVpn) — which the GR capability lists separately, so every
    // helper filters by the exact tuple via BgpLsFamily.

    /// Mark BGP-LS routes of the given family tuple as stale (RFC 4724 §4.2
    /// helper retention on session drop).
    ///
    /// With neither LLGR nor the RFC 8538 N bit, remove previously GR-stale
    /// routes and return their keys for withdrawal. LLGR-stale routes stay in
    /// LLGR.
    pub fn mark_stale_bgpls(&mut self, family: (Afi, Safi)) -> Vec<BgpLsRouteKey> {
        self.mark_stale_bgpls_with_checkpoint(family, false, &mut || {})
    }

    /// [`Self::mark_stale_bgpls`] checkpointing every visited route, removal and
    /// marked route.
    pub(crate) fn mark_stale_bgpls_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<BgpLsRouteKey> {
        let Some(fam) = BgpLsFamily::from_afi_safi(family.0, family.1) else {
            return Vec::new();
        };
        let deleted = if retain_gr_stale {
            Vec::new()
        } else {
            self.sweep_stale_family_bgpls_with_checkpoint(family, false, checkpoint)
        };
        // LLGR-stale routes are retained as-is (RFC 9494: consecutive resets
        // neither delete nor re-mark them; the original deadline governs).
        self.bgpls_routes
            .for_each_mut_with_checkpoint(checkpoint, |_, route| {
                if route.family == fam && !route.is_llgr_stale {
                    route.is_stale = true;
                }
            });
        deleted
    }

    /// Clear the stale flag on BGP-LS routes of the given family tuple (both
    /// `is_stale` and `is_llgr_stale`), stripping any locally-injected
    /// `LLGR_STALE` community. Peer-originated `LLGR_STALE` communities are
    /// preserved. Called when the session re-establishes (RFC 4724 §4.1).
    pub fn clear_stale_bgpls(&mut self, family: (Afi, Safi)) {
        self.clear_stale_bgpls_with_checkpoint(family, false, &mut || {});
    }

    /// Clear the GR and LLGR stale flags, or with `llgr_only` just the
    /// LLGR flag, checkpointing every visited route, each local community
    /// cleanup and scratch retirement.
    pub(crate) fn clear_stale_bgpls_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr_only: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        let Some(fam) = BgpLsFamily::from_afi_safi(family.0, family.1) else {
            return;
        };
        let mut clear_local_llgr = Vec::with_capacity(self.bgpls_llgr_stale_local_tags.len());
        checkpoint();
        self.bgpls_routes
            .for_each_mut_with_checkpoint(checkpoint, |key, route| {
                if route.family == fam {
                    if !llgr_only {
                        route.is_stale = false;
                    }
                    route.is_llgr_stale = false;
                    if self.bgpls_llgr_stale_local_tags.contains_key(key) {
                        clear_local_llgr.push(key.clone());
                    }
                }
            });
        self.clear_local_llgr_stale_bgpls_community(&clear_local_llgr, checkpoint);
        retire_llgr_keys(clear_local_llgr, checkpoint);
    }

    /// Remove all stale BGP-LS routes (both tuples), returning their keys.
    /// Timer-expiry purge (RFC 4724 §4.1: stale routes deleted when the
    /// restart timer expires or `EoR` sweeps).
    #[cfg(test)]
    pub fn sweep_stale_bgpls(&mut self) -> Vec<BgpLsRouteKey> {
        let stale: Vec<BgpLsRouteKey> = self
            .bgpls_routes
            .iter()
            .filter(|(_, r)| r.is_stale)
            .map(|(k, _)| k.clone())
            .collect();
        for key in &stale {
            self.bgpls_llgr_stale_local_tags.remove(key);
            self.bgpls_routes.remove(key);
        }
        stale
    }

    /// Remove stale BGP-LS routes of the given family tuple, returning their
    /// keys. Used when a family was in GR but not in the peer's LLGR
    /// capability.
    #[cfg(test)]
    pub fn sweep_stale_family_bgpls(&mut self, family: (Afi, Safi)) -> Vec<BgpLsRouteKey> {
        self.sweep_stale_family_bgpls_with_checkpoint(family, false, &mut || {})
    }

    /// GR-stale, or with `llgr` LLGR-stale, BGP-LS removal with checkpoints.
    pub(crate) fn sweep_stale_family_bgpls_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<BgpLsRouteKey> {
        let Some(fam) = BgpLsFamily::from_afi_safi(family.0, family.1) else {
            return Vec::new();
        };
        checkpoint();
        let mut stale: Vec<BgpLsRouteKey> =
            Vec::with_capacity(self.retained_family_len(family, llgr));
        checkpoint();
        stale.extend(
            self.bgpls_routes
                .iter()
                .inspect(|_| checkpoint())
                .filter(|(_, r)| {
                    (if llgr { r.is_llgr_stale } else { r.is_stale }) && r.family == fam
                })
                .map(|(k, _)| k.clone()),
        );
        for key in &stale {
            checkpoint();
            self.bgpls_llgr_stale_local_tags.remove(key);
            self.bgpls_routes.remove(key);
            checkpoint();
        }
        checkpoint();
        stale
    }

    /// Promote GR-stale BGP-LS routes of the given family tuple to LLGR-stale
    /// (RFC 9494 §4.2/§4.3).
    ///
    /// - Routes with `NO_LLGR` community are removed (must not enter LLGR).
    /// - Remaining stale routes: `is_stale=false`, `is_llgr_stale=true`,
    ///   `LLGR_STALE` community added via `AttrSet::edit`.
    ///
    /// Returns keys affected (for best-path recalc).
    pub fn promote_to_llgr_stale_bgpls(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) -> Vec<BgpLsRouteKey> {
        self.promote_to_llgr_stale_bgpls_with_checkpoint(family, attr_intern, &mut || {})
    }

    pub(crate) fn promote_to_llgr_stale_bgpls_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<BgpLsRouteKey> {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        let Some(fam) = BgpLsFamily::from_afi_safi(family.0, family.1) else {
            return Vec::new();
        };
        checkpoint();
        let capacity = self.gr_stale_family_len(family);
        let mut no_llgr_keys: Vec<BgpLsRouteKey> = Vec::new();
        checkpoint();
        for (_, route) in self.bgpls_routes.iter() {
            checkpoint();
            if route.is_stale
                && route.family == fam
                && route.communities().contains(&COMMUNITY_NO_LLGR)
            {
                if no_llgr_keys.is_empty() {
                    no_llgr_keys.reserve_exact(capacity);
                    checkpoint();
                }
                no_llgr_keys.push(route.key());
            }
        }
        let mut affected = Vec::with_capacity(capacity);
        checkpoint();
        for key in &no_llgr_keys {
            checkpoint();
            affected.push(key.clone());
            self.bgpls_llgr_stale_local_tags.remove(key);
            self.bgpls_routes.remove(key);
            checkpoint();
        }
        self.bgpls_routes.for_each_mut(|_, route| {
            checkpoint();
            if route.is_stale && route.family == fam {
                route.is_stale = false;
                route.is_llgr_stale = true;
                checkpoint();
                if AttrSet::edit(&mut route.attributes, add_llgr_stale_community) {
                    self.bgpls_llgr_stale_local_tags.insert(route.key(), ());
                }
                checkpoint();
                attr_intern.intern(&mut route.attributes);
                checkpoint();
                affected.push(route.key());
            }
        });
        retire_llgr_keys(no_llgr_keys, checkpoint);
        affected
    }

    /// Remove all LLGR-stale BGP-LS routes, returning their keys
    /// (RFC 9494 §4.3: LLGR timer expiry).
    #[cfg(test)]
    pub fn sweep_llgr_stale_bgpls(&mut self) -> Vec<BgpLsRouteKey> {
        let stale: Vec<BgpLsRouteKey> = self
            .bgpls_routes
            .iter()
            .filter(|(_, r)| r.is_llgr_stale)
            .map(|(k, _)| k.clone())
            .collect();
        for key in &stale {
            self.bgpls_llgr_stale_local_tags.remove(key);
            self.bgpls_routes.remove(key);
        }
        stale
    }

    /// Remove LLGR-stale BGP-LS routes of the given family tuple, returning
    /// their keys. `EoR` during the LLGR phase deletes what was not
    /// re-advertised (RFC 4724 §4.1 via RFC 9494 §4.2).
    #[cfg(test)]
    pub fn sweep_llgr_stale_family_bgpls(&mut self, family: (Afi, Safi)) -> Vec<BgpLsRouteKey> {
        self.sweep_stale_family_bgpls_with_checkpoint(family, true, &mut || {})
    }

    /// Clear the LLGR-stale flag on BGP-LS routes of the given family tuple,
    /// stripping only locally-injected `LLGR_STALE` communities. Called when
    /// `EoR` is received during the LLGR phase (RFC 9494 §4.2).
    pub fn clear_llgr_stale_bgpls(&mut self, family: (Afi, Safi)) {
        self.clear_stale_bgpls_with_checkpoint(family, true, &mut || {});
    }

    /// Per-shard capacities of the path-zero index and shared VPN slab capacity.
    #[cfg(test)]
    pub(crate) fn vpn_storage_capacities(&self) -> (Vec<usize>, usize) {
        (
            self.vpn_zero
                .shards()
                .iter()
                .map(crate::fast_hash::Shard::capacity)
                .collect(),
            self.vpn_routes.routes.capacity(),
        )
    }

    /// Insert or replace a VPNv4/VPNv6 route.
    ///
    /// Returns `true` if an existing route at the same RD + prefix + path-id was
    /// replaced. A replacement may strand the previous route's interned attribute
    /// set; VPN batch callers run [`crate::attr_intern::AttrInternTable::gc`]
    /// once after any replacement or real withdrawal, after Loc-RIB
    /// recomputation has dropped any selected-route clone.
    pub fn insert_vpn(&mut self, route: VpnRibRoute) -> bool {
        let key = route.key();
        // Mirror unicast `insert` / `insert_evpn`: a re-advertised key drops
        // any record that *we* locally injected LLGR_STALE on its prior
        // version, so a later EoR never strips a peer-originated community.
        if !self.vpn_llgr_stale_local_tags.is_empty() {
            self.vpn_llgr_stale_local_tags.remove(&key);
        }
        if key.path_id != 0 {
            return self.vpn_routes.insert(key.nlri_key, key.path_id, route);
        }
        #[cfg(test)]
        path_index_lookups::record();
        let after = route.retention();
        let previous = self.vpn_zero.insert_route(
            &mut self.vpn_routes.routes,
            &key,
            route,
            RetainedRoute::retention,
        );
        self.vpn_routes.counts.shift(previous.flatten(), after);
        previous.is_some()
    }

    /// Withdraw a VPN route. Returns `true` if it existed.
    pub fn withdraw_vpn(&mut self, key: &VpnRibRouteKey) -> bool {
        self.remove_vpn_entry(key)
    }

    /// Shared VPN removal: drops the route, its slab slot and index entry,
    /// and its locally-injected LLGR tag. Every VPN removal path (withdraw
    /// and the GR/LLGR stale sweeps) must route through here so the index
    /// never dangles.
    fn remove_vpn_entry(&mut self, key: &VpnRibRouteKey) -> bool {
        self.remove_vpn_entry_with_checkpoint(key, &mut || {})
    }

    /// [`Self::remove_vpn_entry`] with checkpoints around path-index removal.
    fn remove_vpn_entry_with_checkpoint(
        &mut self,
        key: &VpnRibRouteKey,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        // A removed key can no longer carry a locally-injected LLGR_STALE tag.
        if !self.vpn_llgr_stale_local_tags.is_empty() {
            self.vpn_llgr_stale_local_tags.remove(key);
        }
        if key.path_id != 0 {
            return self
                .vpn_routes
                .discard_with_checkpoint(&key.nlri_key, key.path_id, checkpoint);
        }
        #[cfg(test)]
        path_index_lookups::record();
        checkpoint();
        let handle = self.vpn_zero.remove_slot(&self.vpn_routes.routes, key);
        checkpoint();
        handle.is_some_and(|slot| self.vpn_routes.discard_handle(slot))
    }

    /// Iterate the VPN routes stored for one RD+prefix identity across all
    /// Add-Path path IDs (the SAFI 128 analog of `iter_prefix`).
    pub fn iter_vpn_for_nlri<'a>(
        &'a self,
        nlri_key: &'a rustbgpd_wire::VpnRouteKey,
    ) -> impl Iterator<Item = &'a VpnRibRoute> + 'a {
        #[cfg(test)]
        FAMILY_TABLE_VISITS.set(FAMILY_TABLE_VISITS.get() + 1);
        // A received Add-Path ID may itself be zero. Yield it first even
        // when this NLRI has nonzero siblings, without sorting or copying.
        let zero = if self.vpn_zero.is_empty() {
            None
        } else {
            self.get_vpn(&VpnRibRouteKey {
                nlri_key: *nlri_key,
                path_id: 0,
            })
        };
        let siblings =
            (!self.vpn_routes.index.is_empty()).then(|| self.vpn_routes.iter_key(nlri_key));
        zero.into_iter().chain(siblings.into_iter().flatten())
    }

    /// Withdraw all VPN routes from this Adj-RIB-In.
    ///
    /// Not on the GR path: VPN spans two family tuples ((`Ipv4`, `MplsVpn`)
    /// and (`Ipv6`, `MplsVpn`)), so GR entry prunes per tuple rather than
    /// clearing the table. A tuple the peer advertised for GR is retained by
    /// `mark_stale_vpn`, then either promotes via `promote_to_llgr_stale_vpn` or
    /// is swept by `sweep_stale_vpn` / `sweep_stale_family_vpn` when its
    /// deadline fires. A tuple outside the peer's GR capability is withdrawn
    /// key by key at GR entry instead. This whole-table clear stays available
    /// for dropping every VPN route at once, and clears the locally-injected
    /// `LLGR_STALE` tags with them.
    pub fn withdraw_all_vpn(&mut self) -> Vec<VpnRibRouteKey> {
        let keys: Vec<_> = self.vpn_routes.iter().map(VpnRibRoute::key).collect();
        self.vpn_zero.clear();
        self.vpn_routes.clear();
        self.vpn_llgr_stale_local_tags.clear();
        keys
    }

    /// Look up a VPN route by RD + prefix + path-id key.
    #[must_use]
    pub fn get_vpn(&self, key: &VpnRibRouteKey) -> Option<&VpnRibRoute> {
        if key.path_id != 0 {
            return self.vpn_routes.get(&key.nlri_key, key.path_id);
        }
        #[cfg(test)]
        path_index_lookups::record();
        self.vpn_zero
            .lookup(&self.vpn_routes.routes, key)
            .map(|(_, route)| route)
    }

    /// Iterate over all VPN routes in this Adj-RIB-In.
    pub fn iter_vpn(&self) -> impl Iterator<Item = &VpnRibRoute> {
        self.vpn_routes.iter().inspect(|_| {
            #[cfg(test)]
            crate::manager::grouped_move_work::count("vpn route iter visits", 1);
        })
    }

    /// Every allocated VPN slot, vacancies included, so a checkpointed walk
    /// can yield between holes of a sparse table.
    pub(crate) fn iter_vpn_slots(&self) -> impl Iterator<Item = Option<&VpnRibRoute>> {
        self.vpn_routes.iter_slots()
    }

    /// Return the number of VPN routes stored.
    #[must_use]
    pub fn vpn_len(&self) -> usize {
        self.vpn_routes.len()
    }

    // --- VPN GR/LLGR stale handling (RFC 4724 + RFC 9494) ---
    //
    // Follows the EVPN pattern: VpnRibRoute attributes are
    // Arc<AttrSet>, so community injection goes through
    // copy-on-write `AttrSet::edit` to preserve the intern-table sharing invariant.
    //
    // Unlike EVPN, VPN spans two family tuples — (Ipv4, MplsVpn) and
    // (Ipv6, MplsVpn) — which the GR capability lists separately, so every
    // helper filters by the exact tuple via VpnRibRoute::afi_safi().

    /// Mark VPN routes of the given family tuple as stale (RFC 4724 §4.2
    /// helper retention on session drop).
    ///
    /// With neither LLGR nor the RFC 8538 N bit, remove previously GR-stale
    /// routes and return their keys for withdrawal. LLGR-stale routes stay in
    /// LLGR.
    pub fn mark_stale_vpn(&mut self, family: (Afi, Safi)) -> Vec<VpnRibRouteKey> {
        self.mark_stale_vpn_with_checkpoint(family, false, &mut || {})
    }

    /// [`Self::mark_stale_vpn`] checkpointing every slot visited (vacancies
    /// included) and each removal.
    pub(crate) fn mark_stale_vpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<VpnRibRouteKey> {
        if family.1 != Safi::MplsVpn {
            return Vec::new();
        }
        let deleted = if retain_gr_stale {
            Vec::new()
        } else {
            self.sweep_stale_family_vpn_with_checkpoint(family, false, checkpoint)
        };
        // LLGR-stale routes are retained as-is (RFC 9494: consecutive resets
        // neither delete nor re-mark them; the original deadline governs).
        self.vpn_routes
            .for_each_mut_with_checkpoint(checkpoint, |route| {
                if route.afi_safi() == family && !route.status.is_llgr_stale() {
                    route.is_stale = true;
                }
            });
        deleted
    }

    /// Clear the stale flag on VPN routes of the given family tuple (both
    /// `is_stale` and `is_llgr_stale`), stripping any locally-injected
    /// `LLGR_STALE` community. Peer-originated `LLGR_STALE` communities are
    /// preserved. Called when the session re-establishes (RFC 4724 §4.1).
    pub fn clear_stale_vpn(&mut self, family: (Afi, Safi)) {
        self.clear_stale_vpn_with_checkpoint(family, false, &mut || {});
    }

    /// Clear the GR and LLGR stale flags, or with `llgr_only` just the
    /// LLGR flag, checkpointing every slot visited (vacancies included),
    /// each local community cleanup and scratch retirement.
    pub(crate) fn clear_stale_vpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr_only: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<VpnRibRouteKey> {
        if family.1 != Safi::MplsVpn {
            return Vec::new();
        }
        let tags = &self.vpn_llgr_stale_local_tags;
        let mut clear_local_llgr = Vec::with_capacity(tags.len());
        checkpoint();
        self.vpn_routes
            .for_each_mut_with_checkpoint(checkpoint, |route| {
                if route.afi_safi() == family {
                    if !llgr_only {
                        route.is_stale = false;
                    }
                    route.status.set_llgr_stale(false);
                    if !tags.is_empty() {
                        let key = route.key();
                        if tags.contains_key(&key) {
                            clear_local_llgr.push(key);
                        }
                    }
                }
            });
        self.clear_local_llgr_stale_vpn_community(&clear_local_llgr, checkpoint);
        let cleared = clear_local_llgr.clone();
        retire_llgr_keys(clear_local_llgr, checkpoint);
        cleared
    }

    /// Remove all stale VPN routes (both tuples), returning their keys.
    /// Timer-expiry purge (RFC 4724 §4.1: stale routes deleted when the
    /// restart timer expires or `EoR` sweeps).
    #[cfg(test)]
    pub fn sweep_stale_vpn(&mut self) -> Vec<VpnRibRouteKey> {
        let stale: Vec<VpnRibRouteKey> = self
            .vpn_routes
            .iter()
            .filter(|r| r.is_stale)
            .map(VpnRibRoute::key)
            .collect();
        for key in &stale {
            self.remove_vpn_entry(key);
        }
        stale
    }

    /// Remove stale VPN routes of the given family tuple, returning their
    /// keys. Used when a family was in GR but not in the peer's LLGR
    /// capability.
    #[cfg(test)]
    pub fn sweep_stale_family_vpn(&mut self, family: (Afi, Safi)) -> Vec<VpnRibRouteKey> {
        self.sweep_stale_family_vpn_with_checkpoint(family, false, &mut || {})
    }

    /// GR-stale, or with `llgr` LLGR-stale, VPN removal with checkpoints.
    pub(crate) fn sweep_stale_family_vpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<VpnRibRouteKey> {
        if family.1 != Safi::MplsVpn {
            return Vec::new();
        }
        checkpoint();
        let mut stale: Vec<VpnRibRouteKey> =
            Vec::with_capacity(self.retained_family_len(family, llgr));
        checkpoint();
        stale.extend(
            self.vpn_routes
                .iter_slots()
                .inspect(|_| checkpoint())
                .flatten()
                .filter(|r| {
                    (if llgr {
                        r.status.is_llgr_stale()
                    } else {
                        r.is_stale
                    }) && r.afi_safi() == family
                })
                .map(VpnRibRoute::key),
        );
        for key in &stale {
            checkpoint();
            self.remove_vpn_entry_with_checkpoint(key, checkpoint);
            checkpoint();
        }
        checkpoint();
        stale
    }

    /// Promote GR-stale VPN routes of the given family tuple to LLGR-stale
    /// (RFC 9494 §4.2/§4.3).
    ///
    /// - Routes with `NO_LLGR` community are removed (must not enter LLGR).
    /// - Remaining stale routes: `is_stale=false`, `is_llgr_stale=true`,
    ///   `LLGR_STALE` community added via `AttrSet::edit`.
    ///
    /// Returns keys affected (for best-path recalc).
    pub fn promote_to_llgr_stale_vpn(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) -> Vec<VpnRibRouteKey> {
        self.promote_to_llgr_stale_vpn_with_checkpoint(family, attr_intern, &mut || {})
    }

    pub(crate) fn promote_to_llgr_stale_vpn_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<VpnRibRouteKey> {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        if family.1 != Safi::MplsVpn {
            return Vec::new();
        }
        checkpoint();
        let capacity = self.gr_stale_family_len(family);
        let mut no_llgr_keys: Vec<VpnRibRouteKey> = Vec::new();
        checkpoint();
        for route in self.vpn_routes.iter_slots() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if route.is_stale
                && route.afi_safi() == family
                && route.communities().contains(&COMMUNITY_NO_LLGR)
            {
                if no_llgr_keys.is_empty() {
                    no_llgr_keys.reserve_exact(capacity);
                    checkpoint();
                }
                no_llgr_keys.push(route.key());
            }
        }
        let mut affected = Vec::with_capacity(capacity);
        checkpoint();
        for key in &no_llgr_keys {
            checkpoint();
            affected.push(key.clone());
            self.vpn_llgr_stale_local_tags.remove(key);
            self.remove_vpn_entry_with_checkpoint(key, checkpoint);
            checkpoint();
        }
        // Walk slots, not routes, so vacancies of a sparse slab yield too.
        let PathSlab { routes, counts, .. } = &mut self.vpn_routes;
        for route in routes.iter_slots_mut() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if route.is_stale && route.afi_safi() == family {
                let before = route.retention();
                route.is_stale = false;
                route.status.set_llgr_stale(true);
                counts.shift(before, route.retention());
                checkpoint();
                if AttrSet::edit(&mut route.attributes, add_llgr_stale_community) {
                    self.vpn_llgr_stale_local_tags.insert(route.key(), ());
                }
                checkpoint();
                attr_intern.intern(&mut route.attributes);
                checkpoint();
                affected.push(route.key());
            }
        }
        retire_llgr_keys(no_llgr_keys, checkpoint);
        affected
    }

    /// Remove all LLGR-stale VPN routes, returning their keys
    /// (RFC 9494 §4.3: LLGR timer expiry).
    #[cfg(test)]
    pub fn sweep_llgr_stale_vpn(&mut self) -> Vec<VpnRibRouteKey> {
        let stale: Vec<VpnRibRouteKey> = self
            .vpn_routes
            .iter()
            .filter(|r| r.status.is_llgr_stale())
            .map(VpnRibRoute::key)
            .collect();
        for key in &stale {
            self.remove_vpn_entry(key);
        }
        stale
    }

    /// Remove LLGR-stale VPN routes of the given family tuple, returning
    /// their keys. `EoR` during the LLGR phase deletes what was not
    /// re-advertised (RFC 4724 §4.1 via RFC 9494 §4.2).
    #[cfg(test)]
    pub fn sweep_llgr_stale_family_vpn(&mut self, family: (Afi, Safi)) -> Vec<VpnRibRouteKey> {
        self.sweep_stale_family_vpn_with_checkpoint(family, true, &mut || {})
    }

    /// Clear the LLGR-stale flag on VPN routes of the given family tuple,
    /// stripping only locally-injected `LLGR_STALE` communities. Called when
    /// `EoR` is received during the LLGR phase (RFC 9494 §4.2).
    pub fn clear_llgr_stale_vpn(&mut self, family: (Afi, Safi)) {
        self.clear_stale_vpn_with_checkpoint(family, true, &mut || {});
    }

    /// Insert or replace a labeled-unicast route.
    ///
    /// Returns `true` if an existing route at the same prefix + path-id was
    /// replaced (RFC 8277 §2.3 implicit-replace: a relabel of the same prefix
    /// lands on the same key). A replacement may strand the previous route's
    /// interned attribute set; labeled batch callers run
    /// [`crate::attr_intern::AttrInternTable::gc`] once after any replacement
    /// or real withdrawal, after Loc-RIB recomputation has dropped any
    /// selected-route clone.
    pub fn insert_labeled(&mut self, route: LabeledRibRoute) -> bool {
        let key = route.key();
        // Mirror unicast `insert` / `insert_vpn`: a re-advertised key drops
        // any record that *we* locally injected LLGR_STALE on its prior
        // version, so a later EoR never strips a peer-originated community.
        if !self.labeled_llgr_stale_local_tags.is_empty() {
            self.labeled_llgr_stale_local_tags.remove(&key);
        }
        self.labeled_routes.insert(key.prefix, key.path_id, route)
    }

    /// Withdraw a labeled-unicast route. Returns `true` if it existed.
    pub fn withdraw_labeled(&mut self, key: &LabeledRibRouteKey) -> bool {
        self.remove_labeled_entry(key)
    }

    /// Shared labeled removal: drops the route, its slab slot and index
    /// entry, and its locally-injected LLGR tag. Every labeled removal path
    /// (withdraw and the GR/LLGR stale sweeps) must route through here so
    /// the index never dangles.
    fn remove_labeled_entry(&mut self, key: &LabeledRibRouteKey) -> bool {
        self.remove_labeled_entry_with_checkpoint(key, &mut || {})
    }

    /// [`Self::remove_labeled_entry`] with checkpoints around path-index removal.
    fn remove_labeled_entry_with_checkpoint(
        &mut self,
        key: &LabeledRibRouteKey,
        checkpoint: &mut impl FnMut(),
    ) -> bool {
        // A removed key can no longer carry a locally-injected LLGR_STALE tag.
        if !self.labeled_llgr_stale_local_tags.is_empty() {
            self.labeled_llgr_stale_local_tags.remove(key);
        }
        self.labeled_routes
            .discard_with_checkpoint(&key.prefix, key.path_id, checkpoint)
    }

    /// Iterate the labeled routes stored for one prefix identity across all
    /// Add-Path path IDs (the SAFI 4 analog of `iter_vpn_for_nlri`).
    pub fn iter_labeled_for_prefix<'a>(
        &'a self,
        prefix: &'a Prefix,
    ) -> impl Iterator<Item = &'a LabeledRibRoute> + 'a {
        #[cfg(test)]
        FAMILY_TABLE_VISITS.set(FAMILY_TABLE_VISITS.get() + 1);
        self.labeled_routes.iter_key(prefix)
    }

    /// Withdraw all labeled-unicast routes from this Adj-RIB-In.
    pub fn withdraw_all_labeled(&mut self) -> Vec<LabeledRibRouteKey> {
        let keys: Vec<_> = self
            .labeled_routes
            .iter()
            .map(LabeledRibRoute::key)
            .collect();
        self.labeled_routes.clear();
        self.labeled_llgr_stale_local_tags.clear();
        keys
    }

    /// Look up a labeled route by prefix + path-id key.
    #[must_use]
    pub fn get_labeled(&self, key: &LabeledRibRouteKey) -> Option<&LabeledRibRoute> {
        self.labeled_routes.get(&key.prefix, key.path_id)
    }

    /// Iterate over all labeled routes in this Adj-RIB-In.
    pub fn iter_labeled(&self) -> impl Iterator<Item = &LabeledRibRoute> {
        self.labeled_routes.iter()
    }

    /// Every allocated labeled slot, vacancies included, so a checkpointed
    /// walk can yield between holes of a sparse table.
    pub(crate) fn iter_labeled_slots(&self) -> impl Iterator<Item = Option<&LabeledRibRoute>> {
        self.labeled_routes.iter_slots()
    }

    /// Return the number of labeled routes stored.
    #[must_use]
    pub fn labeled_len(&self) -> usize {
        self.labeled_routes.len()
    }

    // --- Labeled-unicast GR/LLGR stale handling (RFC 4724 + RFC 9494) ---
    //
    // Follows the VPN pattern: LabeledRibRoute attributes are
    // Arc<AttrSet>, so community injection goes through
    // copy-on-write `AttrSet::edit` to preserve the intern-table sharing invariant.
    //
    // Like VPN, labeled-unicast spans two family tuples — (Ipv4,
    // LabeledUnicast) and (Ipv6, LabeledUnicast) — which the GR capability
    // lists separately, so every helper filters by the exact tuple via
    // LabeledRibRoute::afi_safi().

    /// Mark labeled routes of the given family tuple as stale (RFC 4724 §4.2
    /// helper retention on session drop).
    ///
    /// With neither LLGR nor the RFC 8538 N bit, remove previously GR-stale
    /// routes and return their keys for withdrawal. LLGR-stale routes stay in
    /// LLGR.
    pub fn mark_stale_labeled(&mut self, family: (Afi, Safi)) -> Vec<LabeledRibRouteKey> {
        self.mark_stale_labeled_with_checkpoint(family, false, &mut || {})
    }

    /// [`Self::mark_stale_labeled`] checkpointing every slot visited
    /// (vacancies included) and each removal.
    pub(crate) fn mark_stale_labeled_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<LabeledRibRouteKey> {
        if family.1 != Safi::LabeledUnicast {
            return Vec::new();
        }
        let deleted = if retain_gr_stale {
            Vec::new()
        } else {
            self.sweep_stale_family_labeled_with_checkpoint(family, false, checkpoint)
        };
        // LLGR-stale routes are retained as-is (RFC 9494: consecutive resets
        // neither delete nor re-mark them; the original deadline governs).
        self.labeled_routes
            .for_each_mut_with_checkpoint(checkpoint, |route| {
                if route.afi_safi() == family && !route.is_llgr_stale {
                    route.is_stale = true;
                }
            });
        deleted
    }

    /// Clear the stale flag on labeled routes of the given family tuple (both
    /// `is_stale` and `is_llgr_stale`), stripping any locally-injected
    /// `LLGR_STALE` community. Peer-originated `LLGR_STALE` communities are
    /// preserved. Called when the session re-establishes (RFC 4724 §4.1).
    pub fn clear_stale_labeled(&mut self, family: (Afi, Safi)) {
        self.clear_stale_labeled_with_checkpoint(family, false, &mut || {});
    }

    /// Clear the GR and LLGR stale flags, or with `llgr_only` just the
    /// LLGR flag, checkpointing every slot visited (vacancies included),
    /// each local community cleanup and scratch retirement.
    pub(crate) fn clear_stale_labeled_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr_only: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        if family.1 != Safi::LabeledUnicast {
            return;
        }
        let tags = &self.labeled_llgr_stale_local_tags;
        let mut clear_local_llgr = Vec::with_capacity(tags.len());
        checkpoint();
        self.labeled_routes
            .for_each_mut_with_checkpoint(checkpoint, |route| {
                if route.afi_safi() == family {
                    if !llgr_only {
                        route.is_stale = false;
                    }
                    route.is_llgr_stale = false;
                    if !tags.is_empty() {
                        let key = route.key();
                        if tags.contains_key(&key) {
                            clear_local_llgr.push(key);
                        }
                    }
                }
            });
        self.clear_local_llgr_stale_labeled_community(&clear_local_llgr, checkpoint);
        retire_llgr_keys(clear_local_llgr, checkpoint);
    }

    /// Remove all stale labeled routes (both tuples), returning their keys.
    /// Timer-expiry purge (RFC 4724 §4.1: stale routes deleted when the
    /// restart timer expires or `EoR` sweeps).
    #[cfg(test)]
    pub fn sweep_stale_labeled(&mut self) -> Vec<LabeledRibRouteKey> {
        let stale: Vec<LabeledRibRouteKey> = self
            .labeled_routes
            .iter()
            .filter(|r| r.is_stale)
            .map(LabeledRibRoute::key)
            .collect();
        for key in &stale {
            self.remove_labeled_entry(key);
        }
        stale
    }

    /// Remove stale labeled routes of the given family tuple, returning their
    /// keys. Used when a family was in GR but not in the peer's LLGR
    /// capability.
    #[cfg(test)]
    pub fn sweep_stale_family_labeled(&mut self, family: (Afi, Safi)) -> Vec<LabeledRibRouteKey> {
        self.sweep_stale_family_labeled_with_checkpoint(family, false, &mut || {})
    }

    /// GR-stale, or with `llgr` LLGR-stale, labeled removal with checkpoints.
    pub(crate) fn sweep_stale_family_labeled_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<LabeledRibRouteKey> {
        if family.1 != Safi::LabeledUnicast {
            return Vec::new();
        }
        checkpoint();
        let mut stale: Vec<LabeledRibRouteKey> =
            Vec::with_capacity(self.retained_family_len(family, llgr));
        checkpoint();
        stale.extend(
            self.labeled_routes
                .iter_slots()
                .inspect(|_| checkpoint())
                .flatten()
                .filter(|r| {
                    (if llgr { r.is_llgr_stale } else { r.is_stale }) && r.afi_safi() == family
                })
                .map(LabeledRibRoute::key),
        );
        for key in &stale {
            checkpoint();
            self.remove_labeled_entry_with_checkpoint(key, checkpoint);
            checkpoint();
        }
        checkpoint();
        stale
    }

    /// Promote GR-stale labeled routes of the given family tuple to
    /// LLGR-stale (RFC 9494 §4.2/§4.3).
    ///
    /// - Routes with `NO_LLGR` community are removed (must not enter LLGR).
    /// - Remaining stale routes: `is_stale=false`, `is_llgr_stale=true`,
    ///   `LLGR_STALE` community added via `AttrSet::edit`.
    ///
    /// Returns keys affected (for best-path recalc).
    pub fn promote_to_llgr_stale_labeled(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) -> Vec<LabeledRibRouteKey> {
        self.promote_to_llgr_stale_labeled_with_checkpoint(family, attr_intern, &mut || {})
    }

    pub(crate) fn promote_to_llgr_stale_labeled_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<LabeledRibRouteKey> {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        if family.1 != Safi::LabeledUnicast {
            return Vec::new();
        }
        checkpoint();
        let capacity = self.gr_stale_family_len(family);
        let mut no_llgr_keys: Vec<LabeledRibRouteKey> = Vec::new();
        checkpoint();
        for route in self.labeled_routes.iter_slots() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if route.is_stale
                && route.afi_safi() == family
                && route.communities().contains(&COMMUNITY_NO_LLGR)
            {
                if no_llgr_keys.is_empty() {
                    no_llgr_keys.reserve_exact(capacity);
                    checkpoint();
                }
                no_llgr_keys.push(route.key());
            }
        }
        let mut affected = Vec::with_capacity(capacity);
        checkpoint();
        for key in &no_llgr_keys {
            checkpoint();
            affected.push(*key);
            self.labeled_llgr_stale_local_tags.remove(key);
            self.remove_labeled_entry_with_checkpoint(key, checkpoint);
            checkpoint();
        }
        // Walk slots, not routes, so vacancies of a sparse slab yield too.
        let PathSlab { routes, counts, .. } = &mut self.labeled_routes;
        for route in routes.iter_slots_mut() {
            checkpoint();
            let Some(route) = route else {
                continue;
            };
            if route.is_stale && route.afi_safi() == family {
                let before = route.retention();
                route.is_stale = false;
                route.is_llgr_stale = true;
                counts.shift(before, route.retention());
                checkpoint();
                if AttrSet::edit(&mut route.attributes, add_llgr_stale_community) {
                    self.labeled_llgr_stale_local_tags.insert(route.key(), ());
                }
                checkpoint();
                attr_intern.intern(&mut route.attributes);
                checkpoint();
                affected.push(route.key());
            }
        }
        retire_llgr_keys(no_llgr_keys, checkpoint);
        affected
    }

    /// Remove all LLGR-stale labeled routes, returning their keys
    /// (RFC 9494 §4.3: LLGR timer expiry).
    #[cfg(test)]
    pub fn sweep_llgr_stale_labeled(&mut self) -> Vec<LabeledRibRouteKey> {
        let stale: Vec<LabeledRibRouteKey> = self
            .labeled_routes
            .iter()
            .filter(|r| r.is_llgr_stale)
            .map(LabeledRibRoute::key)
            .collect();
        for key in &stale {
            self.remove_labeled_entry(key);
        }
        stale
    }

    /// Remove LLGR-stale labeled routes of the given family tuple, returning
    /// their keys. `EoR` during the LLGR phase deletes what was not
    /// re-advertised (RFC 4724 §4.1 via RFC 9494 §4.2).
    #[cfg(test)]
    pub fn sweep_llgr_stale_family_labeled(
        &mut self,
        family: (Afi, Safi),
    ) -> Vec<LabeledRibRouteKey> {
        self.sweep_stale_family_labeled_with_checkpoint(family, true, &mut || {})
    }

    /// Clear the LLGR-stale flag on labeled routes of the given family tuple,
    /// stripping only locally-injected `LLGR_STALE` communities. Called when
    /// `EoR` is received during the LLGR phase (RFC 9494 §4.2).
    pub fn clear_llgr_stale_labeled(&mut self, family: (Afi, Safi)) {
        self.clear_stale_labeled_with_checkpoint(family, true, &mut || {});
    }

    /// Insert or replace an RT-Constrain route.
    ///
    /// Returns `true` if an existing route at the same NLRI + path-id was
    /// replaced. A replacement may strand the previous route's interned
    /// attribute set; RTC batch callers run
    /// [`crate::attr_intern::AttrInternTable::gc`] once after any replacement
    /// or real withdrawal, after Loc-RIB recomputation has dropped any
    /// selected-route clone.
    pub fn insert_rtc(&mut self, route: RtcRibRoute) -> bool {
        let key = route.key();
        // Mirror unicast `insert` / `insert_evpn`: a re-advertised key drops
        // any record that *we* locally injected LLGR_STALE on its prior
        // version, so a later EoR never strips a peer-originated community.
        if !self.rtc_llgr_stale_local_tags.is_empty() {
            self.rtc_llgr_stale_local_tags.remove(&key);
        }
        self.rtc_routes.insert(key, route).is_some()
    }

    /// Withdraw an RTC route. Returns `true` if it existed.
    pub fn withdraw_rtc(&mut self, key: &RtcRibRouteKey) -> bool {
        // A withdrawn key can no longer carry a locally-injected LLGR_STALE tag.
        if !self.rtc_llgr_stale_local_tags.is_empty() {
            self.rtc_llgr_stale_local_tags.remove(key);
        }
        self.rtc_routes.remove(key).is_some()
    }

    /// Withdraw all RTC routes from this Adj-RIB-In.
    ///
    /// Unlike the VPN and BGP-LS whole-table clears, this one is still on the
    /// GR path. RTC has a single family tuple (AFI 1 / SAFI 132), so
    /// clearing the table and pruning that one tuple are the same operation:
    /// GR entry calls this helper exactly when the peer did NOT advertise GR
    /// for RTC, and the returned keys drive the recompute that withdraws the
    /// uncovered VPN routes downstream. When the peer DID advertise it, the
    /// routes are instead retained by `mark_stale_rtc`, then either promote
    /// via `promote_to_llgr_stale_rtc` or are swept by `sweep_stale_rtc` /
    /// `sweep_stale_family_rtc` when the deadline fires. Dropping the
    /// locally-injected `LLGR_STALE` tags here keeps a later retention cycle
    /// from resurrecting a tag for a key this peer no longer advertises.
    #[cfg(test)]
    pub fn withdraw_all_rtc(&mut self) -> Vec<RtcRibRouteKey> {
        let keys: Vec<_> = self.rtc_routes.keys().cloned().collect();
        self.rtc_routes.clear();
        self.rtc_llgr_stale_local_tags.clear();
        keys
    }

    /// Look up an RTC route by NLRI + path-id key.
    #[must_use]
    pub fn get_rtc(&self, key: &RtcRibRouteKey) -> Option<&RtcRibRoute> {
        self.rtc_routes.get(key)
    }

    /// Iterate over all RTC routes in this Adj-RIB-In.
    pub fn iter_rtc(&self) -> impl Iterator<Item = &RtcRibRoute> {
        self.rtc_routes.values()
    }

    /// Return the number of RTC routes stored.
    #[must_use]
    pub fn rtc_len(&self) -> usize {
        self.rtc_routes.len()
    }

    // --- RTC GR/LLGR stale handling (RFC 4724 + RFC 9494) ---
    //
    // Follows the EVPN pattern: RtcRibRoute attributes are
    // Arc<AttrSet>, so community injection goes through
    // copy-on-write `AttrSet::edit` to preserve the intern-table sharing invariant.
    //
    // Like EVPN, RTC has a single family tuple (Ipv4, RtConstrain), so family
    // match checks reduce to direct equality.

    /// Mark all RTC routes as stale if `family == (Ipv4, RtConstrain)`
    /// (RFC 4724 §4.2 helper retention on session drop).
    ///
    /// With neither LLGR nor the RFC 8538 N bit, remove previously GR-stale
    /// routes and return their keys for withdrawal. LLGR-stale routes stay in
    /// LLGR.
    pub fn mark_stale_rtc(&mut self, family: (Afi, Safi)) -> Vec<RtcRibRouteKey> {
        self.mark_stale_rtc_with_checkpoint(family, false, &mut || {})
    }

    /// [`Self::mark_stale_rtc`] checkpointing every visited route, removal and
    /// marked route.
    pub(crate) fn mark_stale_rtc_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<RtcRibRouteKey> {
        if family != RtcRibRouteKey::afi_safi() {
            return Vec::new();
        }
        let deleted = if retain_gr_stale {
            Vec::new()
        } else {
            self.sweep_stale_family_rtc_with_checkpoint(family, false, checkpoint)
        };
        // LLGR-stale routes are retained as-is (RFC 9494: consecutive resets
        // neither delete nor re-mark them; the original deadline governs).
        self.rtc_routes
            .for_each_mut_with_checkpoint(checkpoint, |_, route| {
                if !route.is_llgr_stale {
                    route.is_stale = true;
                }
            });
        deleted
    }

    /// Clear the stale flag on RTC routes (both `is_stale` and
    /// `is_llgr_stale`), stripping any locally-injected `LLGR_STALE`
    /// community. Peer-originated `LLGR_STALE` communities are preserved.
    /// Called when the session re-establishes (RFC 4724 §4.1).
    pub fn clear_stale_rtc(&mut self, family: (Afi, Safi)) {
        self.clear_stale_rtc_with_checkpoint(family, false, &mut || {});
    }

    /// Clear the GR and LLGR stale flags, or with `llgr_only` just the
    /// LLGR flag, checkpointing every visited route, each local community
    /// cleanup and scratch retirement.
    pub(crate) fn clear_stale_rtc_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr_only: bool,
        checkpoint: &mut impl FnMut(),
    ) {
        if family != RtcRibRouteKey::afi_safi() {
            return;
        }
        let mut clear_local_llgr = Vec::with_capacity(self.rtc_llgr_stale_local_tags.len());
        checkpoint();
        self.rtc_routes
            .for_each_mut_with_checkpoint(checkpoint, |key, route| {
                if !llgr_only {
                    route.is_stale = false;
                }
                route.is_llgr_stale = false;
                if self.rtc_llgr_stale_local_tags.contains_key(key) {
                    clear_local_llgr.push(key.clone());
                }
            });
        self.clear_local_llgr_stale_rtc_community(&clear_local_llgr, checkpoint);
        retire_llgr_keys(clear_local_llgr, checkpoint);
    }

    /// Remove all stale RTC routes, returning their keys. Timer-expiry purge
    /// (RFC 4724 §4.1: stale routes deleted when the restart timer expires or
    /// `EoR` sweeps).
    #[cfg(test)]
    pub fn sweep_stale_rtc(&mut self) -> Vec<RtcRibRouteKey> {
        self.sweep_stale_family_rtc_with_checkpoint(RtcRibRouteKey::afi_safi(), false, &mut || {})
    }

    /// Remove stale RTC routes if `family == (Ipv4, RtConstrain)`. Used when
    /// a family was in GR but not in the peer's LLGR capability.
    #[cfg(test)]
    pub fn sweep_stale_family_rtc(&mut self, family: (Afi, Safi)) -> Vec<RtcRibRouteKey> {
        self.sweep_stale_family_rtc_with_checkpoint(family, false, &mut || {})
    }

    /// GR-stale, or with `llgr` LLGR-stale, RTC removal with checkpoints.
    pub(crate) fn sweep_stale_family_rtc_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<RtcRibRouteKey> {
        if family != RtcRibRouteKey::afi_safi() {
            return Vec::new();
        }
        checkpoint();
        let mut stale: Vec<RtcRibRouteKey> =
            Vec::with_capacity(self.retained_family_len(family, llgr));
        checkpoint();
        stale.extend(
            self.rtc_routes
                .iter()
                .inspect(|_| checkpoint())
                .filter(|(_, r)| if llgr { r.is_llgr_stale } else { r.is_stale })
                .map(|(k, _)| k.clone()),
        );
        for key in &stale {
            checkpoint();
            self.rtc_llgr_stale_local_tags.remove(key);
            self.rtc_routes.remove(key);
            checkpoint();
        }
        checkpoint();
        stale
    }

    /// Promote GR-stale RTC routes to LLGR-stale (RFC 9494 §4.2/§4.3).
    ///
    /// - Routes with `NO_LLGR` community are removed (must not enter LLGR).
    /// - Remaining stale routes: `is_stale=false`, `is_llgr_stale=true`,
    ///   `LLGR_STALE` community added via `AttrSet::edit`.
    ///
    /// Returns keys affected (for best-path recalc).
    pub fn promote_to_llgr_stale_rtc(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) -> Vec<RtcRibRouteKey> {
        self.promote_to_llgr_stale_rtc_with_checkpoint(family, attr_intern, &mut || {})
    }

    pub(crate) fn promote_to_llgr_stale_rtc_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<RtcRibRouteKey> {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        if family != RtcRibRouteKey::afi_safi() {
            return Vec::new();
        }
        checkpoint();
        let capacity = self.gr_stale_family_len(family);
        let mut no_llgr_keys: Vec<RtcRibRouteKey> = Vec::new();
        checkpoint();
        for (_, route) in self.rtc_routes.iter() {
            checkpoint();
            if route.is_stale && route.communities().contains(&COMMUNITY_NO_LLGR) {
                if no_llgr_keys.is_empty() {
                    no_llgr_keys.reserve_exact(capacity);
                    checkpoint();
                }
                no_llgr_keys.push(route.key());
            }
        }
        let mut affected = Vec::with_capacity(capacity);
        checkpoint();
        for key in &no_llgr_keys {
            checkpoint();
            affected.push(key.clone());
            self.rtc_llgr_stale_local_tags.remove(key);
            self.rtc_routes.remove(key);
            checkpoint();
        }
        self.rtc_routes.for_each_mut(|_, route| {
            checkpoint();
            if route.is_stale {
                route.is_stale = false;
                route.is_llgr_stale = true;
                checkpoint();
                if AttrSet::edit(&mut route.attributes, add_llgr_stale_community) {
                    self.rtc_llgr_stale_local_tags.insert(route.key(), ());
                }
                checkpoint();
                attr_intern.intern(&mut route.attributes);
                checkpoint();
                affected.push(route.key());
            }
        });
        retire_llgr_keys(no_llgr_keys, checkpoint);
        affected
    }

    /// Remove all LLGR-stale RTC routes, returning their keys
    /// (RFC 9494 §4.3: LLGR timer expiry).
    #[cfg(test)]
    pub fn sweep_llgr_stale_rtc(&mut self) -> Vec<RtcRibRouteKey> {
        self.sweep_stale_family_rtc_with_checkpoint(RtcRibRouteKey::afi_safi(), true, &mut || {})
    }

    /// Remove LLGR-stale RTC routes if `family == (Ipv4, RtConstrain)`,
    /// returning their keys. `EoR` during the LLGR phase deletes what was
    /// not re-advertised (RFC 4724 §4.1 via RFC 9494 §4.2).
    #[cfg(test)]
    pub fn sweep_llgr_stale_family_rtc(&mut self, family: (Afi, Safi)) -> Vec<RtcRibRouteKey> {
        if family != RtcRibRouteKey::afi_safi() {
            return Vec::new();
        }
        self.sweep_llgr_stale_rtc()
    }

    /// Clear the LLGR-stale flag on RTC routes, stripping only
    /// locally-injected `LLGR_STALE` communities. Called when `EoR` is
    /// received during the LLGR phase (RFC 9494 §4.2).
    pub fn clear_llgr_stale_rtc(&mut self, family: (Afi, Safi)) {
        self.clear_stale_rtc_with_checkpoint(family, true, &mut || {});
    }

    /// Return the number of `FlowSpec` routes stored.
    #[must_use]
    pub fn flowspec_len(&self) -> usize {
        self.flowspec_routes.len()
    }

    /// Global (SAFI 133) `FlowSpec` routes stored per AFI as `[IPv4, IPv6]`.
    /// VPN rules (SAFI 134) are not counted.
    #[must_use]
    pub fn flowspec_lens(&self) -> [usize; 2] {
        self.flowspec_counts[0]
    }

    /// Global and VPN `FlowSpec` counts, each ordered as `[IPv4, IPv6]`.
    pub(crate) fn flowspec_family_lens(&self) -> [[usize; 2]; 2] {
        self.flowspec_counts
    }

    /// Mark `FlowSpec` routes matching the given address family as stale.
    ///
    /// With neither LLGR nor the RFC 8538 N bit, remove previously GR-stale
    /// routes and return their keys for withdrawal. LLGR-stale routes stay in
    /// LLGR.
    pub fn mark_stale_flowspec(&mut self, family: (Afi, Safi)) -> Vec<FlowSpecKey> {
        self.mark_stale_flowspec_with_checkpoint(family, false, &mut || {})
    }

    /// [`Self::mark_stale_flowspec`] checkpointing every visited route, removal and
    /// marked route.
    pub(crate) fn mark_stale_flowspec_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        retain_gr_stale: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<FlowSpecKey> {
        if !matches!(family.1, Safi::FlowSpec | Safi::FlowSpecVpn) {
            return Vec::new();
        }
        let deleted = if retain_gr_stale {
            Vec::new()
        } else {
            self.sweep_stale_flowspec_family_with_checkpoint(family, false, checkpoint)
        };
        // LLGR-stale routes are retained as-is (RFC 9494: consecutive resets
        // neither delete nor re-mark them; the original deadline governs).
        self.flowspec_routes
            .for_each_mut_with_checkpoint(checkpoint, |_, route| {
                if route.family() == family && !route.is_llgr_stale {
                    route.is_stale = true;
                }
            });
        deleted
    }

    /// Remove all stale `FlowSpec` routes, returning their rules.
    #[cfg(test)]
    pub fn sweep_stale_flowspec(&mut self) -> Vec<FlowSpecKey> {
        let stale: Vec<FlowSpecRouteKey> = self
            .flowspec_routes
            .iter()
            .filter(|(_, r)| r.is_stale)
            .map(|(k, _)| k.clone())
            .collect();
        let mut rules = Vec::new();
        for key in &stale {
            rules.push(key.selection_key());
            self.withdraw_flowspec(key);
        }
        rules
    }

    /// Clear all `FlowSpec` routes.
    pub fn clear_flowspec(&mut self) {
        self.flowspec_routes.clear();
        self.flowspec_counts = [[0; 2]; 2];
        self.flowspec_add_path_seen = false;
        self.flowspec_llgr_stale_local_tags.clear();
    }

    /// Clear the stale flag on `FlowSpec` routes matching the given family.
    pub fn clear_stale_flowspec(&mut self, family: (Afi, Safi)) {
        self.clear_stale_flowspec_with_checkpoint(family, &mut || {});
    }

    /// [`Self::clear_stale_flowspec`] with a checkpoint per visited route.
    pub(crate) fn clear_stale_flowspec_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        checkpoint: &mut impl FnMut(),
    ) {
        if !matches!(family.1, Safi::FlowSpec | Safi::FlowSpecVpn) {
            return;
        }
        self.flowspec_routes
            .for_each_mut_with_checkpoint(checkpoint, |_, route| {
                if route.family() == family {
                    route.is_stale = false;
                    route.is_llgr_stale = false;
                }
            });
    }

    /// Remove stale `FlowSpec` routes for a specific family, returning their rules.
    #[cfg(test)]
    pub fn sweep_stale_flowspec_family(&mut self, family: (Afi, Safi)) -> Vec<FlowSpecKey> {
        self.sweep_stale_flowspec_family_with_checkpoint(family, false, &mut || {})
    }

    /// GR-stale, or with `llgr` LLGR-stale, `FlowSpec` removal with
    /// checkpoints.
    pub(crate) fn sweep_stale_flowspec_family_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        llgr: bool,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<FlowSpecKey> {
        if !matches!(family.1, Safi::FlowSpec | Safi::FlowSpecVpn) {
            return Vec::new();
        }
        checkpoint();
        let mut stale: Vec<FlowSpecRouteKey> =
            Vec::with_capacity(self.retained_family_len(family, llgr));
        checkpoint();
        stale.extend(
            self.flowspec_routes
                .iter()
                .inspect(|_| checkpoint())
                .filter(|(_, r)| {
                    (if llgr { r.is_llgr_stale } else { r.is_stale }) && r.family() == family
                })
                .map(|(k, _)| k.clone()),
        );
        let mut rules = Vec::with_capacity(stale.len());
        checkpoint();
        for key in &stale {
            checkpoint();
            rules.push(key.selection_key());
            self.withdraw_flowspec(key);
            checkpoint();
        }
        retire_llgr_keys(stale, checkpoint);
        rules
    }

    /// Promote GR-stale `FlowSpec` routes to LLGR-stale for the given family.
    ///
    /// Routes with `NO_LLGR` community are removed. Remaining stale routes
    /// get `is_stale=false`, `is_llgr_stale=true`, `LLGR_STALE` community added.
    ///
    /// Returns rules affected (for best-path recalc).
    pub fn promote_to_llgr_stale_flowspec(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) -> Vec<FlowSpecKey> {
        self.promote_to_llgr_stale_flowspec_with_checkpoint(family, attr_intern, &mut || {})
    }

    pub(crate) fn promote_to_llgr_stale_flowspec_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> Vec<FlowSpecKey> {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        if !matches!(family.1, Safi::FlowSpec | Safi::FlowSpecVpn) {
            return Vec::new();
        }
        checkpoint();
        let capacity = self.gr_stale_family_len(family);
        let mut no_llgr_keys: Vec<FlowSpecRouteKey> = Vec::new();
        checkpoint();
        for (_, route) in self.flowspec_routes.iter() {
            checkpoint();
            if route.is_stale
                && route.family() == family
                && route.attributes.iter().any(|attr| {
                    attr.communities()
                        .is_some_and(|values| values.contains(&COMMUNITY_NO_LLGR))
                })
            {
                if no_llgr_keys.is_empty() {
                    no_llgr_keys.reserve_exact(capacity);
                    checkpoint();
                }
                no_llgr_keys.push(route.key());
            }
        }
        let mut affected = Vec::with_capacity(capacity);
        checkpoint();
        for key in &no_llgr_keys {
            checkpoint();
            affected.push(key.selection_key());
            self.withdraw_flowspec(key);
            checkpoint();
        }
        self.flowspec_routes.for_each_mut(|_, route| {
            checkpoint();
            if route.is_stale && route.family() == family {
                route.is_stale = false;
                route.is_llgr_stale = true;
                checkpoint();
                if AttrSet::edit(&mut route.attributes, add_llgr_stale_community) {
                    self.flowspec_llgr_stale_local_tags.insert(route.key(), ());
                }
                checkpoint();
                // Rules that shared one set before the edit share it again.
                attr_intern.intern(&mut route.attributes);
                checkpoint();
                affected.push(route.selection_key());
            }
        });
        retire_llgr_keys(no_llgr_keys, checkpoint);
        affected
    }

    /// Remove all LLGR-stale `FlowSpec` routes, returning their rules.
    #[cfg(test)]
    pub fn sweep_llgr_stale_flowspec(&mut self) -> Vec<FlowSpecKey> {
        let stale: Vec<FlowSpecRouteKey> = self
            .flowspec_routes
            .iter()
            .filter(|(_, r)| r.is_llgr_stale)
            .map(|(k, _)| k.clone())
            .collect();
        let mut rules = Vec::new();
        for key in &stale {
            rules.push(key.selection_key());
            self.withdraw_flowspec(key);
        }
        rules
    }

    /// Remove LLGR-stale `FlowSpec` routes for a specific family, returning
    /// their rules. `EoR` during the LLGR phase deletes what was not
    /// re-advertised (RFC 4724 §4.1 via RFC 9494 §4.2).
    #[cfg(test)]
    pub fn sweep_llgr_stale_flowspec_family(&mut self, family: (Afi, Safi)) -> Vec<FlowSpecKey> {
        self.sweep_stale_flowspec_family_with_checkpoint(family, true, &mut || {})
    }

    /// Clear the LLGR-stale flag on `FlowSpec` routes matching the given family.
    pub fn clear_llgr_stale_flowspec(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
    ) {
        self.clear_llgr_stale_flowspec_with_checkpoint(family, attr_intern, &mut || {});
    }

    /// [`Self::clear_llgr_stale_flowspec`] checkpointing every visited
    /// route, each local community cleanup and scratch retirement.
    pub(crate) fn clear_llgr_stale_flowspec_with_checkpoint(
        &mut self,
        family: (Afi, Safi),
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) {
        if !matches!(family.1, Safi::FlowSpec | Safi::FlowSpecVpn) {
            return;
        }
        let mut clear_local_llgr = Vec::with_capacity(self.flowspec_llgr_stale_local_tags.len());
        checkpoint();
        self.flowspec_routes
            .for_each_mut_with_checkpoint(checkpoint, |_, route| {
                if route.family() == family {
                    route.is_llgr_stale = false;
                    let key = route.key();
                    if self.flowspec_llgr_stale_local_tags.contains_key(&key) {
                        clear_local_llgr.push(key);
                    }
                }
            });
        self.clear_local_llgr_stale_flowspec_community(&clear_local_llgr, attr_intern, checkpoint);
        retire_llgr_keys(clear_local_llgr, checkpoint);
    }

    fn clear_local_llgr_stale_community(
        &mut self,
        keys: &[(Prefix, u32)],
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            if let Some(handle) = self.route_handle(&key.0, key.1)
                && let Some(route) = self.routes.get_mut(handle)
            {
                remove_llgr_stale_community(route);
            }
            self.llgr_stale_local_tags.remove(key);
        }
    }

    fn clear_local_llgr_stale_flowspec_community(
        &mut self,
        keys: &[FlowSpecRouteKey],
        attr_intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            self.flowspec_routes.update(key, |route| {
                AttrSet::edit(&mut route.attributes, remove_llgr_stale_community_attrs);
                // Rules that shared one set before the edit share it again.
                attr_intern.intern(&mut route.attributes);
            });
            self.flowspec_llgr_stale_local_tags.remove(key);
        }
    }

    fn clear_local_llgr_stale_evpn_community(
        &mut self,
        keys: &[EvpnRouteKey],
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            self.evpn_routes.update(key, |route| {
                AttrSet::edit(&mut route.attributes, remove_llgr_stale_community_attrs);
            });
            self.evpn_llgr_stale_local_tags.remove(key);
        }
    }

    fn clear_local_llgr_stale_bgpls_community(
        &mut self,
        keys: &[BgpLsRouteKey],
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            self.bgpls_routes.update(key, |route| {
                AttrSet::edit(&mut route.attributes, remove_llgr_stale_community_attrs);
            });
            self.bgpls_llgr_stale_local_tags.remove(key);
        }
    }

    fn clear_local_llgr_stale_vpn_community(
        &mut self,
        keys: &[VpnRibRouteKey],
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            let clear = |route: &mut VpnRibRoute| {
                AttrSet::edit(&mut route.attributes, remove_llgr_stale_community_attrs);
            };
            if key.path_id == 0 {
                if let Some(route) = self.vpn_zero.lookup_mut(&mut self.vpn_routes.routes, key) {
                    clear(route);
                }
            } else {
                self.vpn_routes.update(&key.nlri_key, key.path_id, clear);
            }
            self.vpn_llgr_stale_local_tags.remove(key);
        }
    }

    fn clear_local_llgr_stale_labeled_community(
        &mut self,
        keys: &[LabeledRibRouteKey],
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            self.labeled_routes
                .update(&key.prefix, key.path_id, |route| {
                    AttrSet::edit(&mut route.attributes, remove_llgr_stale_community_attrs);
                });
            self.labeled_llgr_stale_local_tags.remove(key);
        }
    }

    fn clear_local_llgr_stale_rtc_community(
        &mut self,
        keys: &[RtcRibRouteKey],
        checkpoint: &mut impl FnMut(),
    ) {
        for key in keys {
            checkpoint();
            self.rtc_routes.update(key, |route| {
                AttrSet::edit(&mut route.attributes, remove_llgr_stale_community_attrs);
            });
            self.rtc_llgr_stale_local_tags.remove(key);
        }
    }
}

fn retire_llgr_keys<T>(mut keys: Vec<T>, checkpoint: &mut impl FnMut()) {
    checkpoint();
    if std::mem::needs_drop::<T>() {
        while let Some(key) = keys.pop() {
            drop(key);
            checkpoint();
        }
    }
    drop(keys);
    checkpoint();
}

/// One pointer per peer: the table header would add 40 bytes to every peer,
/// while the set is almost always absent.
type InheritedRows = Option<Box<std::collections::HashMap<(Prefix, u32), u32>>>;

/// Mark one route GR-stale, unless it is long-lived stale already. With
/// `inherit`, first file one that was stale before under that generation.
fn mark_unicast_route(
    route: &mut Route,
    inherit: Option<u32>,
    inherited: &mut InheritedRows,
    stale: &mut StaleCounters,
) {
    if let Some(generation) = inherit
        && (route.is_stale || route.status.is_llgr_stale())
    {
        inherited
            .get_or_insert_default()
            .entry((route.prefix, route.path_id))
            .or_insert(generation);
    }
    if !route.status.is_llgr_stale() {
        let before = route.retention();
        route.is_stale = true;
        stale.shift(before, route.retention());
    }
}

/// Make one GR-stale unicast route LLGR-stale and tag it.
fn promote_unicast_route(
    route: &mut Route,
    stale: &mut StaleCounters,
    local_tags: &mut ShardedMap<(Prefix, u32), ()>,
    attr_intern: &mut crate::attr_intern::AttrInternTable,
    checkpoint: &mut impl FnMut(),
) {
    let before = route.retention();
    route.is_stale = false;
    route.status.set_llgr_stale(true);
    stale.shift(before, route.retention());
    checkpoint();
    if AttrSet::edit(&mut route.attributes, add_llgr_stale_community) {
        local_tags.insert((route.prefix, route.path_id), ());
    }
    checkpoint();
    attr_intern.intern(&mut route.attributes);
    checkpoint();
}

/// Add `LLGR_STALE`, mutating an existing canonical or Partial COMMUNITIES
/// attribute in place. Returns whether this call added the value.
fn add_llgr_stale_community(attrs: &mut Vec<PathAttribute>) -> bool {
    use rustbgpd_wire::COMMUNITY_LLGR_STALE;
    if let Some(communities) = attrs.iter_mut().find_map(PathAttribute::communities_mut) {
        if communities.contains(&COMMUNITY_LLGR_STALE) {
            false
        } else {
            communities.push(COMMUNITY_LLGR_STALE);
            true
        }
    } else {
        attrs.push(PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE]));
        true
    }
}

/// Remove the `LLGR_STALE` community from a route's attributes, if present.
fn remove_llgr_stale_community(route: &mut Route) {
    AttrSet::edit(&mut route.attributes, remove_llgr_stale_community_attrs);
}

fn remove_llgr_stale_community_attrs(attrs: &mut Vec<PathAttribute>) {
    use rustbgpd_wire::COMMUNITY_LLGR_STALE;
    for attr in attrs.iter_mut() {
        if let Some(comms) = attr.communities_mut() {
            comms.retain(|&c| c != COMMUNITY_LLGR_STALE);
        }
    }
    attrs.retain(|attr| {
        attr.communities()
            .is_none_or(|communities| !communities.is_empty())
    });
}

/// Check whether a route's prefix matches an AFI/SAFI family.
fn route_matches_family(route: &Route, family: (Afi, Safi)) -> bool {
    family.1 == Safi::Unicast
        && matches!(
            (&route.prefix, family.0),
            (Prefix::V4(_), Afi::Ipv4) | (Prefix::V6(_), Afi::Ipv6)
        )
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Instant;

    use rustbgpd_wire::{
        Afi, COMMUNITY_LLGR_STALE, FlowSpecRule, Ipv4Prefix, Ipv6Prefix, LabeledNlri,
        MplsLabelEntry, Origin, PathAttribute, RouteDistinguisher, RtcNlri, Safi, VpnNlri,
        VpnPrefix,
    };

    use super::*;

    use crate::route::BgpLsFamily;
    use crate::test_support::{make_flowspec_route, make_route, make_v6_route};

    thread_local! {
        static PATH_COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static PATH_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static FLOW_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    // Count actual value visits below both the public iterator and gauge reads.
    impl StaleTracked<FlowSpecRouteKey, FlowSpecRoute> {
        pub(super) fn values(&self) -> impl Iterator<Item = &FlowSpecRoute> {
            self.map
                .values()
                .inspect(|_| FLOW_ROWS.set(FLOW_ROWS.get() + 1))
        }
    }

    #[test]
    fn single_flowspec_change_publishes_counts_without_reading_other_rows() {
        let addr = Ipv4Addr::new(10, 0, 0, 1);
        let mut rib = AdjRibIn::new(PeerId::from_addr(addr.into()));
        for paths in [8, 128] {
            for path_id in 1..=paths {
                let mut route = make_flowspec_route(addr);
                route.path_id = path_id;
                rib.insert_flowspec(route);
            }
            let rule = make_flowspec_route(addr);
            let key = rule.key();
            FLOW_ROWS.set(0);
            assert!(!rib.insert_flowspec(rule));
            assert_eq!(rib.flowspec_lens(), [paths as usize + 1, 0]);
            assert!(rib.withdraw_flowspec(&key));
            assert_eq!(rib.flowspec_lens(), [paths as usize, 0]);
            assert_eq!(FLOW_ROWS.get(), 0, "{paths} retained paths");
        }
    }

    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, Eq)]
    pub(super) struct CountedPathId(u32);

    // Counted by hand: a derived `eq` would let a linear `==` scan score zero.
    impl PartialEq for CountedPathId {
        fn eq(&self, other: &Self) -> bool {
            PATH_COMPARISONS.with(|count| count.set(count.get() + 1));
            self.0 == other.0
        }
    }

    impl Ord for CountedPathId {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            PATH_COMPARISONS.with(|count| count.set(count.get() + 1));
            self.0.cmp(&other.0)
        }
    }

    impl PartialOrd for CountedPathId {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    impl From<u32> for CountedPathId {
        fn from(value: u32) -> Self {
            Self(value)
        }
    }

    impl From<CountedPathId> for u32 {
        fn from(value: CountedPathId) -> Self {
            value.0
        }
    }

    fn path_comparisons() -> usize {
        PATH_COMPARISONS.with(|count| count.replace(0))
    }

    pub(super) fn take_path_visits() -> usize {
        PATH_VISITS.with(|count| count.replace(0))
    }

    pub(super) fn record_path_visit() {
        PATH_VISITS.with(|count| count.set(count.get() + 1));
    }

    #[test]
    fn covered_cursor_seeks_without_revisiting_prior_paths() {
        let (base, _, _) = crowded_path_routes(0);
        let prefix = base.prefix;
        let mut rib = AdjRibIn::new(base.peer);
        for id in (0..4096).map(|id| id * 10).chain([u32::MAX]) {
            let mut route = base.clone();
            route.path_id = id;
            rib.insert(route);
        }
        PATH_VISITS.with(|count| count.set(0));
        path_comparisons();
        let page: Vec<_> = rib
            .iter_covered_from(prefix, Some((prefix, 38390)))
            .take(256)
            .collect();
        assert_eq!(page.len(), 256);
        assert_eq!(page[0].1.path_id, 38400);
        assert_eq!(page[255].1.path_id, 40950);
        assert_eq!(
            PATH_VISITS.with(std::cell::Cell::get),
            256,
            "continuation must not walk discarded siblings"
        );
        assert!(
            path_comparisons() <= 8 * 12,
            "continuation must seek in logarithmic work"
        );
        let last = rib
            .iter_covered_from(prefix, Some(page[255].0))
            .next()
            .unwrap();
        assert_eq!(last.1.path_id, u32::MAX);
        assert!(rib.iter_covered_from(prefix, Some(last.0)).next().is_none());
    }

    #[test]
    fn path_index_promotes_replaces_and_collapses() {
        let mut paths = PathIndex::default();
        assert_eq!(paths.get(7), None);
        assert_eq!(paths.remove(7), None);
        for id in [7, 1, 9] {
            assert_eq!(paths.insert(id, id + 100), None);
        }
        assert_eq!(
            paths.iter().collect::<Vec<_>>(),
            vec![(1, 101), (7, 107), (9, 109)]
        );
        assert_eq!(paths.insert(7, 700), Some(107));
        assert_eq!(paths.get(7), Some(700));
        assert_eq!(paths.remove(8), None);
        assert_eq!(paths.remove(1), Some(101));
        assert_eq!(paths.remove(9), Some(109));
        // Like the `SmallVec` it replaced, a vector keeps its capacity, so a
        // flapping second path does not reallocate.
        assert!(matches!(&paths, PathIndex::Small(v) if v.len() == 1 && v.capacity() == 4));
        assert_eq!(paths.insert(7, 701), Some(700));
        assert_eq!(paths.remove(7), Some(701));
        assert!(paths.is_empty());
        assert_eq!(paths.insert(7, 702), None);
        assert!(matches!(paths, PathIndex::One(7, 702)));
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(std::mem::size_of::<PathIndex<u32>>(), 24);
            assert_eq!(std::mem::size_of::<PathIndex<()>>(), 24);
            assert_eq!(std::mem::size_of::<SmallVec<[(u32, u32); 1]>>(), 24);
            assert_eq!(std::mem::size_of::<SmallVec<[u32; 1]>>(), 24);
        }
    }

    #[test]
    fn path_index_iteration_seeks_and_stays_exhausted_in_each_tier() {
        for count in [0_u32, 1, 2, 16, 17, 4096] {
            let mut paths = PathIndex::default();
            for id in (0..count).rev() {
                paths.insert(id * 2, id);
            }
            for after in [None, Some(0), Some(15), Some(32), Some(u32::MAX)] {
                let expected: Vec<_> = (0..count)
                    .filter(|id| after.is_none_or(|after| id * 2 > after))
                    .map(|id| (id * 2, id))
                    .collect();
                let mut iter = paths.iter_after(after);
                if count <= 16 {
                    // Paging uses this lower bound to reserve once.
                    assert_eq!(iter.size_hint(), (expected.len(), Some(expected.len())));
                }
                for path in expected {
                    assert_eq!(iter.next(), Some(path));
                }
                assert_eq!(iter.next(), None);
                assert_eq!(iter.next(), None);
                assert_eq!(iter.size_hint().0, 0);
            }
        }
    }

    #[test]
    fn path_index_tiers_grow_like_smallvec_and_switch_with_hysteresis() {
        let mut paths = PathIndex::default();
        let mut capacities = Vec::new();
        for id in (0..16).rev() {
            paths.insert(id * 2, id);
            if let PathIndex::Small(v) = &paths {
                capacities.push(v.capacity());
            }
        }
        // The parent `SmallVec<[_; 1]>` spilled to 2, then doubled.
        assert_eq!(
            capacities,
            [2, 4, 4, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16]
        );
        assert_eq!(
            paths.iter_after(Some(25)).collect::<Vec<_>>(),
            [(26, 13), (28, 14), (30, 15)]
        );
        assert_eq!(paths.insert(1, 99), None);
        assert!(matches!(&paths, PathIndex::Many(tree) if tree.len() == 17));
        for _ in 0..4 {
            assert_eq!(paths.remove(1), Some(99));
            assert!(matches!(&paths, PathIndex::Many(tree) if tree.len() == 16));
            assert_eq!(paths.insert(1, 99), None);
        }
        let ids: Vec<u32> = paths.iter().map(|(id, _)| id).collect();
        for &id in &ids[..8] {
            assert!(paths.remove(id).is_some());
        }
        assert!(matches!(&paths, PathIndex::Many(tree) if tree.len() == 9));
        assert!(paths.remove(ids[8]).is_some());
        assert!(matches!(&paths, PathIndex::Small(v) if v.len() == 8 && v.capacity() == 8));
        assert_eq!(paths.iter().map(|(id, _)| id).collect::<Vec<_>>(), ids[9..]);
        for &id in &ids[..8] {
            assert_eq!(paths.insert(id, 0), None);
        }
        assert!(matches!(&paths, PathIndex::Small(v) if v.len() == 16));
        assert_eq!(paths.get(ids[0]), Some(0));
        assert_eq!(paths.get(3), None);
    }

    fn crowded_path_routes(path_id: u32) -> (Route, VpnRibRoute, LabeledRibRoute) {
        let mut unicast = make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
            Ipv4Addr::new(10, 0, 0, 1),
        );
        let mut vpn = make_vpn_route(vpn_nlri([192, 0, 2, 0], 24, 100), 1);
        let mut labeled = make_labeled_route(labeled_nlri([192, 0, 2, 0], 24, 100), 1);
        unicast.path_id = path_id;
        vpn.path_id = path_id;
        labeled.path_id = path_id;
        (unicast, vpn, labeled)
    }

    #[test]
    fn vpn_zero_collisions_preserve_siblings_through_sweep_and_reuse() {
        use crate::fast_hash::evpn::collisions::MASK;
        MASK.set(0);
        let mut rib = AdjRibIn::new(PeerId::LOCAL);
        let route = |n, id, label| {
            let mut r = make_vpn_route(vpn_nlri([10, 0, n, 0], 24, label), 1);
            r.path_id = id;
            r
        };
        let ids = |rib: &AdjRibIn, n| {
            rib.iter_vpn_for_nlri(&route(n, 0, 100).nlri.key())
                .map(|r| r.path_id)
                .collect::<Vec<_>>()
        };
        for n in 0..32 {
            for id in [u32::MAX, 0, 3] {
                assert!(!rib.insert_vpn(route(n, id, 100)));
            }
        }
        assert!(rib.insert_vpn(route(2, 0, 200)));
        assert_eq!(ids(&rib, 2), [0, 3, u32::MAX]);
        assert_eq!(
            rib.get_vpn(&route(2, 0, 100).key()).unwrap().nlri,
            route(2, 0, 200).nlri
        );
        assert_eq!(
            rib.get_vpn(&route(3, 0, 100).key()).unwrap().nlri,
            route(3, 0, 100).nlri
        );
        assert!(rib.withdraw_vpn(&route(2, 0, 100).key()));
        assert!(!rib.insert_vpn(route(33, 0, 100)));
        assert!(!rib.withdraw_vpn(&route(2, 0, 100).key()));
        assert_eq!(ids(&rib, 2), [3, u32::MAX]);
        assert_eq!(ids(&rib, 33), [0]);
        let family = (Afi::Ipv4, Safi::MplsVpn);
        rib.mark_stale_vpn(family);
        assert!(rib.insert_vpn(route(3, 3, 200)));
        assert!(rib.insert_vpn(route(33, 0, 200)));
        assert_eq!(rib.sweep_stale_family_vpn(family).len(), 94);
        assert_eq!(ids(&rib, 3), [3]);
        assert_eq!(ids(&rib, 33), [0]);
        assert_eq!(rib.gr_stale_family_len(family), 0);
        assert_eq!(rib.withdraw_all_vpn().len(), 2);
        assert!(!rib.insert_vpn(route(3, 0, 300)));
        assert_eq!(ids(&rib, 3), [0]);
        drop(rib);
        MASK.set(u32::MAX);
    }

    #[test]
    fn crowded_path_indexes_bound_actual_comparisons() {
        for n in [1024_u32, 2048, 4096] {
            let mut rib = AdjRibIn::new(PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
            // Fixed before execution: eight comparisons per binary-tree level,
            // per operation, across three indexes. Wall time is not a gate.
            let budget = 24 * n as usize * (u32::BITS - (n - 1).leading_zeros()) as usize;
            path_comparisons();
            for id in 0..n {
                let (unicast, vpn, labeled) = crowded_path_routes(id);
                assert!(!rib.insert(unicast));
                assert!(!rib.insert_vpn(vpn));
                assert!(!rib.insert_labeled(labeled));
            }
            let insert = path_comparisons();
            assert!(insert <= budget, "insert N={n}: {insert} > {budget}");
            for id in 0..n {
                let (unicast, vpn, labeled) = crowded_path_routes(id);
                assert!(rib.insert(unicast));
                assert!(rib.insert_vpn(vpn));
                assert!(rib.insert_labeled(labeled));
            }
            let replace = path_comparisons();
            assert!(replace <= budget, "replace N={n}: {replace} > {budget}");
            let (unicast, vpn, labeled) = crowded_path_routes(0);
            for id in 0..n {
                assert!(rib.get(&unicast.prefix, id).is_some());
                assert!(
                    rib.get_vpn(&VpnRibRouteKey {
                        nlri_key: vpn.nlri.key(),
                        path_id: id,
                    })
                    .is_some()
                );
                assert!(
                    rib.labeled_routes
                        .index
                        .get(&labeled.nlri.key())
                        .unwrap()
                        .get(id)
                        .is_some()
                );
            }
            let lookup = path_comparisons();
            assert!(lookup <= budget, "lookup N={n}: {lookup} > {budget}");
            for _ in 0..n {
                assert!(rib.get(&unicast.prefix, n).is_none());
                assert!(
                    rib.get_vpn(&VpnRibRouteKey {
                        nlri_key: vpn.nlri.key(),
                        path_id: n,
                    })
                    .is_none()
                );
                assert_eq!(
                    rib.labeled_routes
                        .index
                        .get(&labeled.nlri.key())
                        .unwrap()
                        .get(n),
                    None
                );
            }
            let absent = path_comparisons();
            assert!(absent <= budget, "absent N={n}: {absent} > {budget}");
            for id in (0..n).rev() {
                let (unicast, vpn, labeled) = crowded_path_routes(id);
                assert!(rib.withdraw(&unicast.prefix, id));
                assert!(rib.withdraw_vpn(&vpn.key()));
                assert!(rib.withdraw_labeled(&labeled.key()));
            }
            let remove = path_comparisons();
            assert!(remove <= budget, "remove N={n}: {remove} > {budget}");
            assert!(rib.prefix_index.get(&unicast.prefix).is_none());
            assert!(rib.vpn_zero.is_empty() && rib.vpn_routes.index.is_empty());
            assert!(rib.labeled_routes.index.is_empty());
            eprintln!(
                "PATH_INDEX N={n} budget={budget} insert={insert} replace={replace} lookup={lookup} absent={absent} remove={remove}"
            );
        }
    }

    #[test]
    fn source_departure_retires_holes_and_add_path_siblings_before_releasing_conflicts() {
        let peer = Ipv4Addr::new(10, 0, 0, 1);
        let mut rib = AdjRibIn::new(PeerId::from_ipv4(peer));
        let key = crowded_path_routes(0).0.prefix;
        for id in 0..10 {
            rib.insert(crowded_path_routes(id).0);
        }
        for id in 5..10 {
            assert!(rib.withdraw(&key, id));
        }
        assert!(rib.needs_paged_unicast_retirement(5));
        assert!(rib.only_unicast_retirement());
        let mut retired = Vec::new();
        for page in 0..4 {
            let mut affected = std::collections::HashSet::new();
            let mut visits = 0;
            assert!(!rib.retire_unicast_departure_page(
                3,
                usize::MAX,
                &mut affected,
                &mut retired,
                |_| 0,
                || visits += 1,
            ));
            assert_eq!(visits, if page == 3 { 1 } else { 3 });
            assert_eq!(affected.contains(&key), page == 3);
            assert!(rib.has_departing_prefix(&key));
        }
        assert!(rib.retire_unicast_departure_page(
            3,
            usize::MAX,
            &mut std::collections::HashSet::new(),
            &mut retired,
            |_| 0,
            || {}
        ));
        assert!(!rib.has_departing_prefix(&key));
        assert_eq!(retired, [key]);
    }

    #[test]
    fn source_departure_retains_exact_conflicts_across_ordered_dual_stack_pages() {
        use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};
        let v4 = |len| Prefix::V4(Ipv4Prefix::new("10.0.0.0".parse().unwrap(), len));
        let v6 = |len| Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), len));
        let keys = [v6(48), v4(16), v6(32), v4(8)];
        let mut rib = AdjRibIn::new(PeerId::from_ipv4(Ipv4Addr::LOCALHOST));
        for key in keys {
            let mut route = crowded_path_routes(0).0;
            route.prefix = key;
            rib.insert(route);
        }
        let mut retired = Vec::new();
        let mut done = false;
        while !done {
            done = rib.retire_unicast_departure_page(
                1,
                usize::MAX,
                &mut std::collections::HashSet::new(),
                &mut retired,
                |_| 0,
                || {},
            );
            for key in keys {
                assert!(rib.has_departing_prefix(&key) || retired.binary_search(&key).is_ok());
            }
            for other in [v4(24), v6(64)] {
                assert!(
                    !rib.has_departing_prefix(&other) && retired.binary_search(&other).is_err()
                );
            }
        }
        assert_eq!(retired, [v4(8), v4(16), v6(32), v6(48)]);
        eprintln!(
            "sorted conflict inventory uses {} bytes per prefix",
            std::mem::size_of::<Prefix>()
        );
    }

    #[test]
    fn source_departure_candidate_budget_stops_early_without_losing_or_repeating_slots() {
        use rustbgpd_wire::Ipv4Prefix;
        let peer = Ipv4Addr::new(10, 0, 0, 1);
        let mut rib = AdjRibIn::new(PeerId::from_ipv4(peer));
        let mut expected = std::collections::BTreeSet::new();
        for idx in 0..10u32 {
            let pfx = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(0x0a00_0000 + (idx << 8)),
                24,
            ));
            expected.insert(pfx);
            for path_id in 0..=u32::from(idx % 3 == 0) {
                let mut route = crowded_path_routes(path_id).0;
                route.prefix = pfx;
                rib.insert(route);
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut count_calls: std::collections::BTreeMap<Prefix, usize> =
            std::collections::BTreeMap::new();
        let mut retired = Vec::new();
        let mut slot_pages = 0usize;
        let mut done = false;
        while !done {
            let mut affected = std::collections::HashSet::new();
            let before_slots_done = rib.routes.retirement_finished();
            done = rib.retire_unicast_departure_page(
                10,
                64,
                &mut affected,
                &mut retired,
                |pfx| {
                    *count_calls.entry(*pfx).or_default() += 1;
                    30
                },
                || {},
            );
            if !before_slots_done {
                slot_pages += 1;
                assert!(
                    affected.len() <= 3,
                    "candidate budget 64 with 30/prefix must stop at 3 prefixes, got {}",
                    affected.len()
                );
            }
            for pfx in affected {
                assert!(seen.insert(pfx), "repeated prefix {pfx}");
            }
        }
        assert!(
            slot_pages >= 4,
            "expected multiple slot pages, got {slot_pages}"
        );
        assert_eq!(seen, expected);
        // Point 4: only the last retiring slot of each prefix prices it, once.
        assert_eq!(count_calls.len(), expected.len());
        assert!(
            count_calls.values().all(|&n| n == 1),
            "every prefix must be counted once on its last slot: {count_calls:?}"
        );
        assert_eq!(retired.len(), expected.len());
        assert!(retired.iter().all(|pfx| !rib.has_departing_prefix(pfx)));
        let retired_set: std::collections::BTreeSet<_> = retired.into_iter().collect();
        assert_eq!(retired_set, expected);
    }

    #[test]
    fn source_departure_leaves_retained_non_unicast_slabs_on_their_retirement_path() {
        let addr = Ipv4Addr::new(10, 0, 0, 1);
        let mut rib = AdjRibIn::new(PeerId::from_ipv4(addr));
        let key = insert_evpn_imet(&mut rib, addr, 1, vec![]);
        assert!(rib.withdraw_evpn(&key));
        assert!(!rib.only_unicast_retirement());
        assert!(rib.only_paged_families(0), "a departure has EVPN pages");
        let (_, vpn, labeled) = crowded_path_routes(0);
        let mut rib = AdjRibIn::new(PeerId::from_ipv4(addr));
        let key = vpn.key();
        rib.insert_vpn(vpn);
        assert!(rib.withdraw_vpn(&key));
        assert!(!rib.only_unicast_retirement());
        assert!(rib.only_paged_families(0), "a departure has VPN pages");
        let mut rib = AdjRibIn::new(PeerId::from_ipv4(addr));
        let key = labeled.key();
        rib.insert_labeled(labeled);
        assert!(rib.withdraw_labeled(&key));
        assert!(!rib.only_paged_families(0));
        assert!(rib.only_paged_families(1), "its slot fits into one turn");
    }

    #[test]
    fn crowded_path_index_retirement_checkpoints_each_entry() {
        for count in [1, 16] {
            let mut paths = PathIndex::default();
            for id in 0..count {
                paths.insert(id, ());
            }
            let mut visits = 0;
            paths.retire_with(&mut || visits += 1);
            assert_eq!(visits, 0, "a {count}-path entry frees in one step");
        }
        let mut paths = PathIndex::default();
        for id in 0..4096 {
            paths.insert(id, ());
        }
        let mut visits = 0;
        paths.retire_with(&mut || visits += 1);
        assert_eq!(visits, 4096);

        let mut rib = AdjRibIn::new(PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        for id in 0..4096 {
            let (unicast, vpn, labeled) = crowded_path_routes(id);
            rib.insert(unicast);
            rib.insert_vpn(vpn);
            rib.insert_labeled(labeled);
        }
        let mut visits = 0;
        rib.retire_with(&mut || visits += 1);
        assert!(
            visits >= 9 * 4096,
            "route and crowded index entries must both checkpoint: {visits}"
        );
    }

    #[test]
    fn crowded_path_indexes_clear_after_gr_llgr_and_full_clear() {
        for llgr in [false, true] {
            let mut rib = AdjRibIn::new(PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
            for id in 0..16 {
                let (mut unicast, mut vpn, mut labeled) = crowded_path_routes(id);
                unicast.is_stale = !llgr;
                unicast.status.set_llgr_stale(llgr);
                vpn.is_stale = !llgr;
                vpn.status.set_llgr_stale(llgr);
                labeled.is_stale = !llgr;
                labeled.is_llgr_stale = llgr;
                rib.insert(unicast);
                rib.insert_vpn(vpn);
                rib.insert_labeled(labeled);
            }
            rib.sweep_stale_family_with_checkpoint((Afi::Ipv4, Safi::Unicast), llgr, &mut || {});
            rib.sweep_stale_family_vpn_with_checkpoint(
                (Afi::Ipv4, Safi::MplsVpn),
                llgr,
                &mut || {},
            );
            rib.sweep_stale_family_labeled_with_checkpoint(
                (Afi::Ipv4, Safi::LabeledUnicast),
                llgr,
                &mut || {},
            );
            assert!(rib.prefix_index.iter_from(None).next().is_none());
            assert!(rib.vpn_zero.is_empty() && rib.vpn_routes.index.is_empty());
            assert!(rib.labeled_routes.index.is_empty());
            for id in 0..16 {
                let (unicast, vpn, labeled) = crowded_path_routes(id);
                rib.insert(unicast);
                rib.insert_vpn(vpn);
                rib.insert_labeled(labeled);
            }
            rib.clear();
            assert!(rib.prefix_index.iter_from(None).next().is_none());
            assert!(rib.vpn_zero.is_empty() && rib.vpn_routes.index.is_empty());
            assert!(rib.labeled_routes.index.is_empty());
        }
    }

    #[test]
    fn ordered_paths_preserve_source_and_path_ties_after_replacement() {
        let (base, _, _) = crowded_path_routes(0);
        let mut rib = AdjRibIn::new(base.peer);
        for (id, peer) in [(9, 2), (7, 1), (1, 2), (3, 1)] {
            let mut route = base.clone();
            route.path_id = id;
            route.peer = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, peer));
            rib.insert(route);
        }
        let mut expected: Vec<_> = rib.iter().map(route_query_key).collect();
        expected.sort_unstable();
        assert_eq!(
            rib.iter_ordered_from(None)
                .map(route_query_key)
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(
            rib.iter_ordered_from(Some(expected[1]))
                .map(route_query_key)
                .collect::<Vec<_>>(),
            expected[2..]
        );
        let best = rib
            .iter_prefix(&base.prefix)
            .min_by(|a, b| {
                crate::best_path::best_path_cmp(a, b, crate::best_path::ValidationRanking::Off)
            })
            .unwrap();
        assert_eq!(best.path_id, 3);
        let mut replacement = base;
        replacement.path_id = 3;
        rib.insert(replacement);
        assert_eq!(
            rib.iter_prefix(&expected[0].0)
                .min_by(|a, b| crate::best_path::best_path_cmp(
                    a,
                    b,
                    crate::best_path::ValidationRanking::Off
                ))
                .unwrap()
                .path_id,
            3
        );
    }

    #[test]
    fn foreign_source_routes_track_replacement_withdrawal_and_clear() {
        let (base, _, _) = crowded_path_routes(0);
        let owner = base.peer;
        let foreign = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 2));
        let mut rib = AdjRibIn::new(owner);
        let mut route = base.clone();
        route.path_id = 7;
        route.peer = foreign;
        rib.insert(route);
        assert_eq!(rib.foreign_source_routes, 1);

        let mut replacement = base.clone();
        replacement.path_id = 7;
        rib.insert(replacement);
        assert_eq!(rib.foreign_source_routes, 0);

        let mut withdrawn = base.clone();
        withdrawn.path_id = 9;
        withdrawn.peer = foreign;
        rib.insert(withdrawn.clone());
        assert!(rib.withdraw(&withdrawn.prefix, withdrawn.path_id));
        assert_eq!(rib.foreign_source_routes, 0);

        let mut cleared = base.clone();
        cleared.path_id = 11;
        cleared.peer = foreign;
        rib.insert(cleared);
        assert_eq!(rib.foreign_source_routes, 1);
        rib.clear();
        assert_eq!(rib.foreign_source_routes, 0);
    }

    fn insert_llgr_bound_routes(
        rib: &mut AdjRibIn,
        index: u32,
        stale: bool,
        llgr: bool,
        attributes: Vec<PathAttribute>,
    ) {
        let peer = Ipv4Addr::new(10, 0, 0, 1);
        let addr = Ipv4Addr::from(0x0a00_0000 + index);
        let attrs = AttrSet::new(attributes.clone());
        let mut route = make_route(Ipv4Prefix::new(addr, 32), peer);
        route.attributes = Arc::clone(&attrs);
        route.is_stale = stale;
        route.status.set_llgr_stale(llgr);
        rib.insert(route);

        let mut route = make_flowspec_route(peer);
        route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(addr, 32)),
        )];
        route.attributes = AttrSet::new(attributes.clone());
        route.is_stale = stale;
        route.is_llgr_stale = llgr;
        rib.insert_flowspec(route);

        let key = insert_evpn_imet(rib, peer, index, attributes);
        rib.evpn_routes.update(&key, |route| {
            route.is_stale = stale;
            route.is_llgr_stale = llgr;
        });

        let mut nlri = bgpls_nlri(0);
        nlri.payload = index.to_be_bytes().to_vec().into();
        let mut route = make_bgpls_route(BgpLsFamily::LinkState, nlri, 1);
        route.attributes = Arc::clone(&attrs);
        route.is_stale = stale;
        route.is_llgr_stale = llgr;
        rib.insert_bgpls(route);

        let mut route = make_vpn_route(vpn_nlri(addr.octets(), 32, 100), 1);
        route.attributes = Arc::clone(&attrs);
        route.is_stale = stale;
        route.status.set_llgr_stale(llgr);
        rib.insert_vpn(route);

        let mut route = make_labeled_route(labeled_nlri(addr.octets(), 32, 100), 1);
        route.attributes = Arc::clone(&attrs);
        route.is_stale = stale;
        route.is_llgr_stale = llgr;
        rib.insert_labeled(route);

        let mut route = make_rtc_route(rtc_nlri(index), 1);
        route.attributes = attrs;
        route.is_stale = stale;
        route.is_llgr_stale = llgr;
        rib.insert_rtc(route);
    }

    fn llgr_tag_shape(rib: &AdjRibIn) -> [(usize, usize); 7] {
        [
            (
                rib.llgr_stale_local_tags.len(),
                rib.llgr_stale_local_tags.capacity(),
            ),
            (
                rib.flowspec_llgr_stale_local_tags.len(),
                rib.flowspec_llgr_stale_local_tags.capacity(),
            ),
            (
                rib.evpn_llgr_stale_local_tags.len(),
                rib.evpn_llgr_stale_local_tags.capacity(),
            ),
            (
                rib.bgpls_llgr_stale_local_tags.len(),
                rib.bgpls_llgr_stale_local_tags.capacity(),
            ),
            (
                rib.vpn_llgr_stale_local_tags.len(),
                rib.vpn_llgr_stale_local_tags.capacity(),
            ),
            (
                rib.labeled_llgr_stale_local_tags.len(),
                rib.labeled_llgr_stale_local_tags.capacity(),
            ),
            (
                rib.rtc_llgr_stale_local_tags.len(),
                rib.rtc_llgr_stale_local_tags.capacity(),
            ),
        ]
    }

    fn promote_llgr_bound_family(
        rib: &mut AdjRibIn,
        index: usize,
        intern: &mut crate::attr_intern::AttrInternTable,
        checkpoint: &mut impl FnMut(),
    ) -> usize {
        match index {
            0 => rib
                .promote_to_llgr_stale_with_checkpoint(
                    (Afi::Ipv4, Safi::Unicast),
                    intern,
                    checkpoint,
                )
                .len(),
            1 => rib
                .promote_to_llgr_stale_flowspec_with_checkpoint(
                    (Afi::Ipv4, Safi::FlowSpec),
                    intern,
                    checkpoint,
                )
                .len(),
            2 => rib
                .promote_to_llgr_stale_evpn_with_checkpoint(
                    (Afi::L2Vpn, Safi::Evpn),
                    intern,
                    checkpoint,
                )
                .len(),
            3 => rib
                .promote_to_llgr_stale_bgpls_with_checkpoint(
                    (Afi::BgpLs, Safi::BgpLs),
                    intern,
                    checkpoint,
                )
                .len(),
            4 => rib
                .promote_to_llgr_stale_vpn_with_checkpoint(
                    (Afi::Ipv4, Safi::MplsVpn),
                    intern,
                    checkpoint,
                )
                .len(),
            5 => rib
                .promote_to_llgr_stale_labeled_with_checkpoint(
                    (Afi::Ipv4, Safi::LabeledUnicast),
                    intern,
                    checkpoint,
                )
                .len(),
            6 => rib
                .promote_to_llgr_stale_rtc_with_checkpoint(
                    (Afi::Ipv4, Safi::RtConstrain),
                    intern,
                    checkpoint,
                )
                .len(),
            _ => unreachable!("fixture has seven tables"),
        }
    }

    #[test]
    fn llgr_promoters_checkpoint_excluded_routes_removal_intern_and_retirement() {
        let mut rib = AdjRibIn::new(PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 1).into()));
        for index in 0..5 {
            let attributes = match index {
                1 | 4 => vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])],
                2 => vec![PathAttribute::Communities(vec![
                    rustbgpd_wire::COMMUNITY_NO_LLGR,
                ])],
                _ => vec![],
            };
            insert_llgr_bound_routes(&mut rib, index, index < 3, index == 4, attributes);
        }
        let mut intern = crate::attr_intern::AttrInternTable::new();
        let owned_scratch = [
            std::mem::needs_drop::<(Prefix, u32)>(),
            std::mem::needs_drop::<FlowSpecRouteKey>(),
            std::mem::needs_drop::<EvpnRouteKey>(),
            std::mem::needs_drop::<BgpLsRouteKey>(),
            std::mem::needs_drop::<VpnRibRouteKey>(),
            std::mem::needs_drop::<LabeledRibRouteKey>(),
            std::mem::needs_drop::<RtcRibRouteKey>(),
        ];
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for (index, owned) in owned_scratch.into_iter().enumerate() {
            let mut visits = 0;
            assert_eq!(
                promote_llgr_bound_family(&mut rib, index, &mut intern, &mut || visits += 1),
                3
            );
            // Allocation edges, both scans, two removal edges, mutation
            // and interning edges for two promoted rows, plus owned-key drops.
            let promotion_edges = 3;
            // The unicast, EVPN, VPN and labeled slabs' second scan also
            // visits the slot vacated by the removed NO_LLGR row.
            let vacated = usize::from(matches!(index, 0 | 2 | 4 | 5));
            // Unicast, VPN and labeled removals checkpoint before and after
            // the logarithmic Add-Path index operation.
            let indexed = 2 * usize::from(matches!(index, 0 | 4 | 5));
            observed.push((index, visits));
            expected.push((
                index,
                6 + 5 + 2 + 4 + 2 * promotion_edges + usize::from(owned) + vacated + indexed,
            ));
            assert_eq!(
                llgr_tag_shape(&rib)[index].0,
                1,
                "only the locally added community is tagged"
            );
        }
        assert_eq!(
            observed, expected,
            "every family must checkpoint both scans, mutation and cleanup"
        );
        assert_eq!(rib.retained_stale_count(), 21);
        assert_eq!(
            rib.maintained_stale_route_counts(),
            rib.scanned_stale_route_counts()
        );
        assert_eq!(
            intern.len(),
            1,
            "promoted attribute sets remain interned across families"
        );
    }

    #[test]
    fn llgr_production_promoters_bound_all_local_tag_growth() {
        let mut rib = AdjRibIn::new(PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 1).into()));
        let mut intern = crate::attr_intern::AttrInternTable::new();
        let mut inserted = 0;
        let mut growth = Vec::new();
        let mut previous = [(0_usize, 0_usize); 7];
        for count in [0, 14_336, 14_337, 28_672, 28_673, 32_768] {
            for index in inserted..count {
                insert_llgr_bound_routes(&mut rib, index, true, false, vec![]);
            }
            for family in 0..7 {
                assert_eq!(
                    promote_llgr_bound_family(&mut rib, family, &mut intern, &mut || {}),
                    usize::try_from(count - inserted).unwrap()
                );
            }
            let shape = llgr_tag_shape(&rib);
            for (index, (len, capacity)) in shape.into_iter().enumerate() {
                assert_eq!(len, usize::try_from(count).unwrap());
                if matches!(count, 14_337 | 28_673)
                    && capacity.saturating_sub(previous[index].1) > crate::fast_hash::SHARD_SPLIT_AT
                {
                    growth.push((index, previous[index].1, capacity));
                }
            }
            assert_eq!(rib.retained_stale_count(), u64::from(count) * 7);
            previous = shape;
            inserted = count;
        }
        assert!(
            growth.is_empty(),
            "one local tag rehashed beyond one shard in these tables: {growth:?}"
        );
    }

    /// `unicast_lens` reads the RPKI buckets; this pins that every stored
    /// path identity is counted once in its own AFI.
    #[test]
    fn unicast_lens_split_paths_by_afi() {
        let mut rib = AdjRibIn::new(PeerId::from_addr("192.0.2.1".parse().unwrap()));
        let v4 = Prefix::V4(Ipv4Prefix::new(std::net::Ipv4Addr::new(10, 0, 0, 0), 8));
        let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
        for (prefix, path_id) in [(v4, 0), (v6, 1), (v6, 2), (v6, 2)] {
            rib.insert(crate::test_support::make_route_with_path_id(
                prefix, path_id,
            ));
        }
        assert_eq!(rib.unicast_lens(), [1, 2]);
        assert!(rib.withdraw(&v6, 1));
        assert_eq!(rib.unicast_lens(), [1, 1]);
        assert_eq!(rib.unicast_lens().iter().sum::<usize>(), rib.len());
    }

    #[test]
    fn llgr_stale_mutation_preserves_partial_and_removes_empty_state() {
        let other = 0x0001_0002;
        let mut attrs = vec![PathAttribute::CommunitiesPartial(vec![other])];
        assert!(add_llgr_stale_community(&mut attrs));
        assert!(!add_llgr_stale_community(&mut attrs));
        assert!(matches!(
            attrs.as_slice(),
            [PathAttribute::CommunitiesPartial(values)]
                if values == &[other, COMMUNITY_LLGR_STALE]
        ));

        remove_llgr_stale_community_attrs(&mut attrs);
        assert_eq!(attrs, vec![PathAttribute::CommunitiesPartial(vec![other])]);

        let mut only_stale = vec![PathAttribute::CommunitiesPartial(vec![
            COMMUNITY_LLGR_STALE,
        ])];
        remove_llgr_stale_community_attrs(&mut only_stale);
        assert_eq!(only_stale.len(), 0);
    }

    fn bgpls_nlri(payload_suffix: u8) -> rustbgpd_wire::bgpls::BgpLsNlri {
        let bytes = [0xfd, 0xe8, 0, 3, 0xaa, 0xbb, payload_suffix];
        rustbgpd_wire::bgpls::decode_bgpls_nlri(&bytes)
            .expect("fixture BGP-LS NLRI decodes")
            .pop()
            .expect("fixture contains one NLRI")
    }

    fn bgpls_vpn_nlri(payload_suffix: u8) -> rustbgpd_wire::bgpls::BgpLsNlri {
        let bytes = [
            0xfd,
            0xe8,
            0,
            11, // 8-byte RD + 3-byte opaque payload
            0,
            0,
            0xfd,
            0xe8,
            0,
            0,
            0,
            42,
            0xaa,
            0xbb,
            payload_suffix,
        ];
        rustbgpd_wire::bgpls::decode_bgpls_vpn_nlri(&bytes)
            .expect("fixture BGP-LS VPN NLRI decodes")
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

    #[test]
    fn insert_and_get() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));

        rib.insert(route);
        assert_eq!(rib.len(), 1);
        assert!(rib.get(&Prefix::V4(prefix), 0).is_some());
    }

    #[test]
    fn rpki_path_counts_follow_insert_replace_withdraw_clear_and_revalidation() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
        let v6 = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 48);

        let mut v4_path0 = make_route(v4, Ipv4Addr::new(10, 0, 0, 1));
        v4_path0.validation_state = RpkiValidation::NotFound;
        assert!(!rib.insert(v4_path0));

        let mut v4_path1 = make_route(v4, Ipv4Addr::new(10, 0, 0, 1));
        v4_path1.path_id = 1;
        v4_path1.validation_state = RpkiValidation::Valid;
        assert!(!rib.insert(v4_path1));

        let mut v6_path = make_v6_route(v6, "2001:db8::1".parse().unwrap());
        v6_path.validation_state = RpkiValidation::Invalid;
        assert!(!rib.insert(v6_path));

        assert_eq!(
            rib.rpki_validation_counts(),
            vec![
                (
                    (Afi::Ipv4, Safi::Unicast),
                    RpkiValidationCounts {
                        invalid: 0,
                        valid: 1,
                        not_found: 1,
                    },
                ),
                (
                    (Afi::Ipv6, Safi::Unicast),
                    RpkiValidationCounts {
                        invalid: 1,
                        valid: 0,
                        not_found: 0,
                    },
                ),
            ]
        );

        let mut replacement = make_route(v4, Ipv4Addr::new(10, 0, 0, 1));
        replacement.validation_state = RpkiValidation::Valid;
        assert!(rib.insert(replacement));
        assert_eq!(rib.rpki_counts_v4.valid, 2);
        assert_eq!(rib.rpki_counts_v4.not_found, 0);

        let mut changed = Vec::new();
        assert_eq!(
            rib.revalidate_prefix(
                &Prefix::V4(v4),
                |r| (RpkiValidation::Invalid, r.aspa_state),
                |prefix| changed.push(prefix),
            ),
            2
        );
        assert_eq!(changed, vec![Prefix::V4(v4), Prefix::V4(v4)]);
        assert_eq!(rib.rpki_counts_v4.invalid, 2);
        assert!(rib.withdraw(&Prefix::V4(v4), 1));
        assert_eq!(rib.rpki_counts_v4.invalid, 1);

        changed.clear();
        assert_eq!(
            [Prefix::V4(v4), Prefix::V6(v6)]
                .iter()
                .map(|p| rib.revalidate_prefix(
                    p,
                    |r| (RpkiValidation::Valid, r.aspa_state),
                    |prefix| changed.push(prefix),
                ))
                .sum::<u64>(),
            2
        );
        assert_eq!(changed.len(), 2);
        assert_eq!(rib.rpki_counts_v4.valid, 1);
        assert_eq!(rib.rpki_counts_v6.valid, 1);

        rib.clear();
        assert_eq!(rib.rpki_validation_counts().len(), 0);
    }

    #[test]
    fn accounted_route_mutation_preserves_rpki_counts_and_withdrawal() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
        let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        route.validation_state = RpkiValidation::NotFound;
        assert!(!rib.insert(route));

        rib.for_each_route_mut_accounting_rpki(|route| {
            route.validation_state = RpkiValidation::Valid;
        });

        assert_eq!(
            rib.rpki_validation_counts(),
            vec![(
                (Afi::Ipv4, Safi::Unicast),
                RpkiValidationCounts {
                    invalid: 0,
                    valid: 1,
                    not_found: 0,
                },
            )]
        );
        assert!(rib.withdraw(&Prefix::V4(prefix), 0));
        assert_eq!(rib.rpki_validation_counts().len(), 0);
    }

    #[test]
    #[should_panic(expected = "whole-route mutation must preserve indexed route identity")]
    fn accounted_route_mutation_rejects_identity_changes() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
        assert!(!rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1))));

        rib.for_each_route_mut_accounting_rpki(|route| {
            route.path_id = 1;
        });
    }

    #[test]
    fn vpn_insert_get_replace_withdraw_round_trip() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = VpnRibRouteKey {
            nlri_key: nlri.key(),
            path_id: 0,
        };

        assert!(!rib.insert_vpn(make_vpn_route(nlri.clone(), 1)));
        assert_eq!(rib.vpn_len(), 1);
        assert_eq!(rib.iter_vpn().count(), 1);
        assert_eq!(
            rib.get_vpn(&key).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );

        // Same RD + prefix + path_id replaces in place.
        assert!(rib.insert_vpn(make_vpn_route(nlri, 2)));
        assert_eq!(rib.vpn_len(), 1, "same key should replace");
        assert_eq!(
            rib.get_vpn(&key).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );

        assert!(rib.withdraw_vpn(&key));
        assert_eq!(rib.vpn_len(), 0);
        assert!(!rib.withdraw_vpn(&key));
    }

    #[test]
    fn vpn_withdraw_all_returns_keys_and_empties_table() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let a = vpn_nlri([10, 0, 1, 0], 24, 100);
        let b = vpn_nlri([10, 0, 2, 0], 24, 200);
        rib.insert_vpn(make_vpn_route(a.clone(), 1));
        rib.insert_vpn(make_vpn_route(b.clone(), 1));
        assert_eq!(rib.vpn_len(), 2);

        let mut keys = rib.withdraw_all_vpn();
        keys.sort_by_key(|k| k.nlri_key.prefix.to_string());
        assert_eq!(
            keys,
            vec![
                VpnRibRouteKey {
                    nlri_key: a.key(),
                    path_id: 0
                },
                VpnRibRouteKey {
                    nlri_key: b.key(),
                    path_id: 0
                },
            ]
        );
        assert_eq!(rib.vpn_len(), 0);
    }

    #[test]
    fn vpn_insert_reports_replacement_for_intern_gc() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let mut intern = crate::attr_intern::AttrInternTable::new();
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);

        let mut first = make_vpn_route(nlri.clone(), 1);
        intern.intern(&mut first.attributes);
        assert!(!rib.insert_vpn(first));
        assert_eq!(intern.len(), 1);

        let mut replacement = make_vpn_route(nlri, 2);
        replacement.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Egp)]);
        intern.intern(&mut replacement.attributes);

        assert!(rib.insert_vpn(replacement));
        assert_eq!(
            intern.len(),
            2,
            "replacement strands the previous interned attribute set before GC"
        );

        intern.gc();
        assert_eq!(intern.len(), 1);
    }

    #[test]
    fn vpn_storage_is_isolated_from_unicast_index() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 9, 0], 24, 100), 1));

        assert_eq!(rib.vpn_len(), 1);
        assert_eq!(rib.len(), 0, "VPN storage must not touch unicast count");

        rib.clear();
        assert_eq!(rib.vpn_len(), 0);
        assert!(rib.is_empty());
    }

    fn rtc_nlri(local_admin: u32) -> RtcNlri {
        // 2-octet-AS RT:65001:<local_admin>, origin AS 65001, full /96.
        let rt = 0x0002_FDE9_0000_0000_u64 | u64::from(local_admin);
        RtcNlri::new(65001, rt, 96).unwrap()
    }

    fn make_rtc_route(nlri: RtcNlri, peer_oct: u8) -> RtcRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        RtcRibRoute {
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

    #[test]
    fn rtc_insert_get_replace_withdraw_round_trip() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = rtc_nlri(100);
        let key = RtcRibRouteKey { nlri, path_id: 0 };

        assert!(!rib.insert_rtc(make_rtc_route(nlri, 1)));
        assert_eq!(rib.rtc_len(), 1);
        assert_eq!(rib.iter_rtc().count(), 1);
        assert_eq!(
            rib.get_rtc(&key).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );

        // Same NLRI + path_id replaces in place.
        assert!(rib.insert_rtc(make_rtc_route(nlri, 2)));
        assert_eq!(rib.rtc_len(), 1, "same key should replace");
        assert_eq!(
            rib.get_rtc(&key).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );

        assert!(rib.withdraw_rtc(&key));
        assert_eq!(rib.rtc_len(), 0);
        assert!(!rib.withdraw_rtc(&key));
    }

    #[test]
    fn rtc_withdraw_all_returns_keys_and_empties_table() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let a = rtc_nlri(100);
        let b = rtc_nlri(200);
        rib.insert_rtc(make_rtc_route(a, 1));
        rib.insert_rtc(make_rtc_route(b, 1));
        assert_eq!(rib.rtc_len(), 2);

        let mut keys = rib.withdraw_all_rtc();
        keys.sort_by_key(|k| k.nlri.route_target_bits);
        assert_eq!(
            keys,
            vec![
                RtcRibRouteKey {
                    nlri: a,
                    path_id: 0
                },
                RtcRibRouteKey {
                    nlri: b,
                    path_id: 0
                },
            ]
        );
        assert_eq!(rib.rtc_len(), 0);
    }

    #[test]
    fn rtc_insert_reports_replacement_for_intern_gc() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let mut intern = crate::attr_intern::AttrInternTable::new();
        let nlri = rtc_nlri(100);

        let mut first = make_rtc_route(nlri, 1);
        intern.intern(&mut first.attributes);
        assert!(!rib.insert_rtc(first));
        assert_eq!(intern.len(), 1);

        let mut replacement = make_rtc_route(nlri, 2);
        replacement.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Egp)]);
        intern.intern(&mut replacement.attributes);

        assert!(rib.insert_rtc(replacement));
        assert_eq!(
            intern.len(),
            2,
            "replacement strands the previous interned attribute set before GC"
        );

        intern.gc();
        assert_eq!(intern.len(), 1);
    }

    #[test]
    fn rtc_storage_is_isolated_from_unicast_and_vpn_tables() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        rib.insert_rtc(make_rtc_route(rtc_nlri(100), 1));

        assert_eq!(rib.rtc_len(), 1);
        assert_eq!(rib.len(), 0, "RTC storage must not touch unicast count");
        assert_eq!(rib.vpn_len(), 0, "RTC storage must not touch VPN table");
        assert_eq!(rib.bgpls_len(), 0, "RTC storage must not touch BGP-LS");

        rib.clear();
        assert_eq!(rib.rtc_len(), 0);
        assert!(rib.is_empty());
    }

    #[test]
    fn withdraw_returns_true_if_present() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));

        assert!(rib.withdraw(&Prefix::V4(prefix), 0));
        assert_eq!(rib.len(), 0);
    }

    #[test]
    fn withdraw_returns_false_if_absent() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

        assert!(!rib.withdraw(&Prefix::V4(prefix), 0));
    }

    #[test]
    fn clear_removes_all() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        rib.insert(make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8),
            Ipv4Addr::new(10, 0, 0, 1),
        ));
        rib.insert(make_route(
            Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 12),
            Ipv4Addr::new(10, 0, 0, 1),
        ));
        assert_eq!(rib.len(), 2);

        rib.clear();
        assert!(rib.is_empty());
    }

    #[test]
    fn bgpls_insert_replace_withdraw_preserves_opaque_key() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = bgpls_nlri(1);
        let key = BgpLsRouteKey {
            family: BgpLsFamily::LinkState,
            nlri: nlri.key(),
            path_id: 0,
        };

        assert!(!rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, nlri.clone(), 1)));
        assert_eq!(rib.bgpls_len(), 1);
        assert_eq!(rib.iter_bgpls().count(), 1);
        assert_eq!(
            rib.get_bgpls(&key).unwrap().nlri.payload.as_ref(),
            &[0xaa, 0xbb, 1]
        );

        assert!(rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, nlri, 2)));
        assert_eq!(rib.bgpls_len(), 1, "same opaque key should replace");
        assert_eq!(
            rib.get_bgpls(&key).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );

        assert!(rib.withdraw_bgpls(&key));
        assert_eq!(rib.bgpls_len(), 0);
        assert!(!rib.withdraw_bgpls(&key));
    }

    #[test]
    fn bgpls_base_and_vpn_keys_are_distinct() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let base = bgpls_nlri(7);
        let vpn = bgpls_vpn_nlri(7);
        let base_key = BgpLsRouteKey {
            family: BgpLsFamily::LinkState,
            nlri: base.key(),
            path_id: 0,
        };
        let vpn_key = BgpLsRouteKey {
            family: BgpLsFamily::LinkStateVpn,
            nlri: vpn.key(),
            path_id: 0,
        };

        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, base, 1));
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkStateVpn, vpn, 2));

        assert_eq!(rib.bgpls_len(), 2);
        assert_ne!(base_key, vpn_key);
        assert!(rib.get_bgpls(&base_key).is_some());
        assert!(rib.get_bgpls(&vpn_key).is_some());
    }

    #[test]
    fn bgpls_insert_reports_replacement_for_intern_gc() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let mut intern = crate::attr_intern::AttrInternTable::new();
        let nlri = bgpls_nlri(8);

        let mut first = make_bgpls_route(BgpLsFamily::LinkState, nlri.clone(), 1);
        intern.intern(&mut first.attributes);
        assert!(!rib.insert_bgpls(first));
        assert_eq!(intern.len(), 1);

        let mut replacement = make_bgpls_route(BgpLsFamily::LinkState, nlri, 2);
        replacement.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Egp)]);
        intern.intern(&mut replacement.attributes);

        assert!(rib.insert_bgpls(replacement));
        assert_eq!(
            intern.len(),
            2,
            "replacement strands the previous interned attribute set before GC"
        );

        intern.gc();
        assert_eq!(intern.len(), 1);
    }

    #[test]
    fn bgpls_clear_removes_routes_and_keeps_unicast_index_isolated() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        rib.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(9), 1));

        assert_eq!(rib.bgpls_len(), 1);
        assert_eq!(rib.len(), 0, "BGP-LS storage must not touch unicast count");

        rib.clear();
        assert_eq!(rib.bgpls_len(), 0);
        assert!(rib.is_empty());
    }

    #[test]
    fn mark_stale_by_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!rib.get(&Prefix::V4(prefix), 0).unwrap().is_stale);

        rib.mark_stale((Afi::Ipv4, Safi::Unicast));
        assert!(rib.get(&Prefix::V4(prefix), 0).unwrap().is_stale);
    }

    #[test]
    fn mark_stale_ignores_wrong_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));

        rib.mark_stale((Afi::Ipv6, Safi::Unicast));
        assert!(!rib.get(&Prefix::V4(prefix), 0).unwrap().is_stale);
    }

    #[test]
    fn clear_stale_by_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));

        rib.mark_stale((Afi::Ipv4, Safi::Unicast));
        assert!(rib.get(&Prefix::V4(prefix), 0).unwrap().is_stale);

        rib.clear_stale((Afi::Ipv4, Safi::Unicast));
        assert!(!rib.get(&Prefix::V4(prefix), 0).unwrap().is_stale);
    }

    #[test]
    fn sweep_stale_removes_stale_routes() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let p1 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let p2 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
        rib.insert(make_route(p1, Ipv4Addr::new(10, 0, 0, 1)));
        rib.insert(make_route(p2, Ipv4Addr::new(10, 0, 0, 1)));

        rib.mark_stale((Afi::Ipv4, Safi::Unicast));
        // Insert a fresh (non-stale) route for p2
        rib.insert(make_route(p2, Ipv4Addr::new(10, 0, 0, 1)));

        let swept = rib.sweep_stale();
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0], Prefix::V4(p1));
        assert_eq!(rib.len(), 1); // p2 remains
    }

    #[test]
    fn mark_stale_consecutive_restart_deletes_gr_stale_and_retains_llgr_stale() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let gr_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let llgr_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);

        // First cycle: one route goes GR-stale, then GR expiry promotes it
        // to LLGR-stale (real promotion path — injects the community).
        rib.insert(make_route(llgr_prefix, Ipv4Addr::new(10, 0, 0, 1)));
        rib.mark_stale((Afi::Ipv4, Safi::Unicast));
        rib.promote_to_llgr_stale(
            (Afi::Ipv4, Safi::Unicast),
            &mut crate::attr_intern::AttrInternTable::new(),
        );

        // Reconnect re-advertises a second prefix (not the first); the
        // session drops again, marking the fresh route GR-stale.
        rib.insert(make_route(gr_prefix, Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(rib.mark_stale((Afi::Ipv4, Safi::Unicast)).len(), 0);

        // N retains both. Without N, GR-stale routes are deleted while
        // LLGR-stale routes keep their flags and community.
        assert_eq!(
            rib.mark_stale_with_checkpoint((Afi::Ipv4, Safi::Unicast), true, None, &mut || {}),
            []
        );
        let deleted = rib.mark_stale((Afi::Ipv4, Safi::Unicast));
        assert_eq!(deleted, vec![Prefix::V4(gr_prefix)]);
        assert_eq!(rib.len(), 1);
        // The secondary prefix index is maintained through the deletion.
        assert_eq!(rib.iter_prefix(&Prefix::V4(gr_prefix)).count(), 0);
        let retained = rib.get(&Prefix::V4(llgr_prefix), 0).unwrap();
        assert!(retained.status.is_llgr_stale());
        assert!(!retained.is_stale, "LLGR-stale must not be re-marked");
        assert!(
            retained
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
            "retained LLGR-stale route keeps its LLGR_STALE community"
        );
    }

    /// Transport's `apply_llgr_stale_export_form` detects LLGR staleness by
    /// scanning for the `LLGR_STALE` community (the superset — it also
    /// catches routes tagged by an upstream helper). That is only safe for
    /// locally promoted routes if every mutation path keeps the
    /// `is_llgr_stale` flag and the community coupled: flag set ⇒ community
    /// present. This walks the full lifecycle and asserts the invariant
    /// after every step (LAN-191).
    #[test]
    fn llgr_stale_flag_implies_community_across_mutations() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let family = (Afi::Ipv4, Safi::Unicast);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

        let assert_coupled = |rib: &AdjRibIn, step: &str| {
            for route in rib.iter() {
                assert!(
                    !route.status.is_llgr_stale()
                        || route
                            .communities()
                            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
                    "flag set without LLGR_STALE community after {step}"
                );
            }
        };

        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));
        assert_coupled(&rib, "insert");

        rib.mark_stale(family); // session drop
        assert_coupled(&rib, "mark_stale");

        rib.promote_to_llgr_stale(family, &mut crate::attr_intern::AttrInternTable::new()); // GR timer expiry
        assert_coupled(&rib, "promote_to_llgr_stale");
        assert!(rib.iter().any(|r| r.status.is_llgr_stale()));

        rib.mark_stale(family); // consecutive reset: LLGR-stale retained
        assert_coupled(&rib, "mark_stale on LLGR-stale");
        assert!(rib.iter().any(|r| r.status.is_llgr_stale()));

        // Re-advertisement replaces the entry, clearing the flag with the
        // (locally added) community gone from the fresh attributes.
        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));
        assert_coupled(&rib, "re-advertisement insert");
        assert!(rib.iter().all(|r| !r.status.is_llgr_stale()));

        // Second cycle ending in End-of-RIB hygiene: both clear paths drop
        // the flag together with the locally injected community.
        rib.mark_stale(family);
        rib.promote_to_llgr_stale(family, &mut crate::attr_intern::AttrInternTable::new());
        rib.clear_llgr_stale(family);
        assert_coupled(&rib, "clear_llgr_stale");
        assert!(rib.iter().all(|r| !r.status.is_llgr_stale()));

        rib.mark_stale(family);
        rib.promote_to_llgr_stale(family, &mut crate::attr_intern::AttrInternTable::new());
        rib.clear_stale(family);
        assert_coupled(&rib, "clear_stale");
        assert!(rib.iter().all(|r| !r.status.is_llgr_stale()));
    }

    /// End-of-RIB recomputes only what the stale clears return, so each
    /// clear must report every route it changes (a stale flag or the local
    /// `LLGR_STALE` community) and nothing else, including other families.
    #[test]
    fn stale_clears_return_exactly_the_routes_they_change() {
        let family = (Afi::Ipv4, Safi::Unicast);
        let fresh = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let gr_stale = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
        let llgr_stale = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
        let setup = || {
            let mut rib = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
            for prefix in [gr_stale, llgr_stale] {
                rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));
            }
            rib.mark_stale(family);
            let mut interned = crate::attr_intern::AttrInternTable::new();
            let promoted = rib.promote_to_llgr_stale(family, &mut interned);
            assert_eq!(promoted.len(), 2);
            rib.mark_stale(family);
            // Re-advertised routes arrive clean; one GR-stale route of the
            // other family must not be reported by an IPv4 clear.
            rib.insert(make_route(fresh, Ipv4Addr::new(10, 0, 0, 1)));
            rib.insert(make_route(gr_stale, Ipv4Addr::new(10, 0, 0, 1)));
            let mut v6 = make_route(fresh, Ipv4Addr::new(10, 0, 0, 1));
            v6.prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
            rib.insert(v6);
            rib.mark_stale((Afi::Ipv6, Safi::Unicast));
            rib.mark_stale(family);
            rib
        };
        let sorted = |mut prefixes: Vec<Prefix>| {
            prefixes.sort_unstable();
            prefixes
        };

        // `gr_stale` and `fresh` are GR-stale; `llgr_stale` is LLGR-stale
        // with the local community.
        let mut rib = setup();
        let mut expected = vec![
            Prefix::V4(fresh),
            Prefix::V4(gr_stale),
            Prefix::V4(llgr_stale),
        ];
        expected.sort_unstable();
        assert_eq!(sorted(rib.clear_stale(family)), expected);
        assert!(
            rib.clear_stale(family).is_empty(),
            "a second clear changes nothing"
        );

        let mut rib = setup();
        assert_eq!(
            rib.clear_llgr_stale(family),
            vec![Prefix::V4(llgr_stale)],
            "only the LLGR-stale route changes"
        );
        assert_eq!(rib.clear_llgr_stale(family).len(), 0);

        // A route still carrying the local community is changed by either
        // clear even without a stale flag.
        for clear_llgr in [false, true] {
            let mut rib = setup();
            for route in rib.routes.iter_mut() {
                route.is_stale = false;
                route.status.set_llgr_stale(false);
            }
            let changed = if clear_llgr {
                rib.clear_llgr_stale(family)
            } else {
                rib.clear_stale(family)
            };
            assert_eq!(changed, vec![Prefix::V4(llgr_stale)]);
        }
    }

    /// End `family` one prefix at a time, as the pages of a large End-of-RIB
    /// do, and compare with `whole`, where it ended at once.
    fn assert_pages_finish_alike(
        mut paged: AdjRibIn,
        whole: &AdjRibIn,
        family: (Afi, Safi),
        changed: &[Prefix],
    ) {
        let mut prefixes: Vec<_> = (paged.routes.iter())
            .filter(|route| route_matches_family(route, family))
            .map(|route| route.prefix)
            .collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        let mut finish = |prefix: &Prefix| {
            paged.finish_prefix_stale(prefix, true, true, &mut |_| {}, &mut || {})
        };
        let mut first = prefixes.clone();
        first.retain(&mut finish);
        assert_eq!(first, changed, "{family:?}");
        assert!(!prefixes.iter().any(finish), "a second pass is a no-op");
        let rows = |rib: &AdjRibIn| {
            let mut rows: Vec<_> = rib.iter().map(|route| format!("{route:?}")).collect();
            rows.sort();
            (rows, rib.llgr_stale_local_tags.len())
        };
        assert_eq!(rows(&paged), rows(whole), "{family:?}");
    }

    #[test]
    fn finish_gr_family_matches_separate_sweeps_and_clear() {
        let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
        let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
        let peer = Ipv4Addr::new(10, 0, 0, 1);
        let paths = [0, 7, 11, 23, 31, 41];
        // Both setups describe the same received routes: a wall-clock stamp
        // taken separately for each would make the row snapshot depend on how
        // much time passed between the two calls.
        let received_at = std::time::Instant::now();
        let setup =
            || {
                let mut rib = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(peer)));
                for prefix in [v4, v6] {
                    for path_id in paths {
                        let mut route = make_route(Ipv4Prefix::new(peer, 32), peer);
                        route.received_at = crate::route::ReceivedAt::from_instant(received_at);
                        route.prefix = prefix;
                        route.path_id = path_id;
                        route.is_stale = matches!(path_id, 0 | 11);
                        route.status.set_llgr_stale(matches!(path_id, 7 | 11));
                        route.validation_state = match path_id {
                            0 | 23 => RpkiValidation::Valid,
                            7 | 31 => RpkiValidation::Invalid,
                            _ => RpkiValidation::NotFound,
                        };
                        if matches!(path_id, 7 | 11 | 31 | 41) {
                            route.attributes = AttrSet::new(vec![
                                PathAttribute::CommunitiesPartial(vec![123, COMMUNITY_LLGR_STALE]),
                            ]);
                        }
                        rib.insert(route);
                        // Path 31 exercises retained local-tag cleanup without a
                        // stale flag; path 41 carries an upstream community.
                        if matches!(path_id, 7 | 11 | 31) {
                            rib.llgr_stale_local_tags.insert((prefix, path_id), ());
                        }
                    }
                }
                rib
            };
        for family in [
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::L2Vpn, Safi::Evpn),
        ] {
            let mut expected = setup();
            let mut actual = setup();
            let mut expected_changed = expected.sweep_stale_family(family);
            expected_changed.extend(expected.sweep_llgr_stale_family(family));
            expected_changed.extend(expected.clear_stale(family));
            let mut actual_changed = actual.finish_gr_family(family);
            expected_changed.sort_unstable();
            actual_changed.sort_unstable();
            assert_eq!(actual_changed, expected_changed, "{family:?}");
            assert_eq!(actual.len(), expected.len());
            assert_eq!(
                actual.rpki_validation_counts(),
                expected.rpki_validation_counts()
            );
            assert_eq!(
                actual
                    .llgr_stale_local_tags
                    .keys()
                    .collect::<std::collections::HashSet<_>>(),
                expected
                    .llgr_stale_local_tags
                    .keys()
                    .collect::<std::collections::HashSet<_>>()
            );
            for prefix in [v4, v6] {
                assert_eq!(
                    actual.iter_prefix(&prefix).count(),
                    expected.iter_prefix(&prefix).count()
                );
                for path_id in paths {
                    let snapshot = |rib: &AdjRibIn| {
                        rib.get(&prefix, path_id).map(|route| {
                            (
                                route.is_stale,
                                route.status.is_llgr_stale(),
                                route.validation_state,
                                route.attributes.iter().cloned().collect::<Vec<_>>(),
                            )
                        })
                    };
                    assert_eq!(
                        snapshot(&actual),
                        snapshot(&expected),
                        "{family:?} {prefix:?}/{path_id}"
                    );
                }
            }
            assert!(
                actual.finish_gr_family(family).is_empty(),
                "second EoR is a no-op"
            );
            actual_changed.dedup();
            assert_pages_finish_alike(setup(), &actual, family, &actual_changed);
        }
    }

    #[test]
    fn sweep_llgr_stale_family_scopes_to_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32);
        rib.insert(make_route(v4, Ipv4Addr::new(10, 0, 0, 1)));
        rib.insert(make_v6_route(
            v6,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        ));
        rib.for_each_route_mut_accounting_rpki(|route| {
            route.status.set_llgr_stale(true);
        });

        let swept = rib.sweep_llgr_stale_family((Afi::Ipv4, Safi::Unicast));
        assert_eq!(swept, vec![Prefix::V4(v4)]);
        assert_eq!(rib.len(), 1, "v6 LLGR-stale route must survive a v4 sweep");
        assert!(rib.get(&Prefix::V6(v6), 0).unwrap().status.is_llgr_stale());
    }

    #[test]
    fn insert_replaces_existing() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));
        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 2)));

        assert_eq!(rib.len(), 1);
        assert_eq!(
            rib.get(&Prefix::V4(prefix), 0).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[test]
    fn withdraw_families_except_removes_non_matching() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let v6 = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32);

        rib.insert(make_route(v4, Ipv4Addr::new(10, 0, 0, 1)));
        rib.insert(make_v6_route(
            v6,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        ));
        assert_eq!(rib.len(), 2);

        // Keep only IPv4 — IPv6 should be withdrawn
        let removed = rib.withdraw_families_except(&[(Afi::Ipv4, Safi::Unicast)]);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0], Prefix::V6(v6));
        assert_eq!(rib.len(), 1);
        assert!(rib.get(&Prefix::V4(v4), 0).is_some());
        assert!(rib.get(&Prefix::V6(v6), 0).is_none());
    }

    #[test]
    fn withdraw_families_except_keeps_all_when_matching() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        rib.insert(make_route(v4, Ipv4Addr::new(10, 0, 0, 1)));

        let removed =
            rib.withdraw_families_except(&[(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]);
        assert_eq!(removed.len(), 0);
        assert_eq!(rib.len(), 1);
    }

    #[test]
    fn insert_same_prefix_different_path_ids() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

        let mut r1 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        r1.path_id = 1;
        let mut r2 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 2));
        r2.path_id = 2;

        rib.insert(r1);
        rib.insert(r2);
        assert_eq!(rib.len(), 2);

        assert!(rib.get(&Prefix::V4(prefix), 1).is_some());
        assert!(rib.get(&Prefix::V4(prefix), 2).is_some());
        assert!(rib.get(&Prefix::V4(prefix), 0).is_none());
    }

    #[test]
    fn take_route_moves_only_selected_path_and_cleans_indexes() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let mut selected = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        selected.path_id = 1;
        selected.validation_state = RpkiValidation::Valid;
        let attributes = selected.attributes.clone();
        let mut other = selected.clone();
        other.path_id = 2;
        other.validation_state = RpkiValidation::Invalid;
        rib.insert(selected);
        rib.insert(other);
        rib.llgr_stale_local_tags
            .insert((Prefix::V4(prefix), 1), ());

        let taken = rib.take_route(&Prefix::V4(prefix), 1).unwrap();
        assert_eq!(taken.path_id, 1);
        assert!(Arc::ptr_eq(&taken.attributes, &attributes));
        assert_eq!(rib.rpki_counts_v4.valid, 0);
        assert_eq!(rib.rpki_counts_v4.invalid, 1);
        assert!(
            !rib.llgr_stale_local_tags
                .contains_key(&(Prefix::V4(prefix), 1))
        );
        assert_eq!(rib.iter_prefix(&Prefix::V4(prefix)).count(), 1);
        assert!(rib.take_route(&Prefix::V4(prefix), 1).is_none());
        assert!(rib.take_route(&Prefix::V4(prefix), 2).is_some());
        assert!(rib.prefix_index.get(&Prefix::V4(prefix)).is_none());
        assert!(rib.is_empty());
        assert_eq!(rib.rpki_counts_v4.invalid, 0);
    }

    #[test]
    fn withdraw_specific_path_id() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);

        let mut r1 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        r1.path_id = 1;
        let mut r2 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 2));
        r2.path_id = 2;

        rib.insert(r1);
        rib.insert(r2);

        assert!(rib.withdraw(&Prefix::V4(prefix), 1));
        assert_eq!(rib.len(), 1);
        assert!(rib.get(&Prefix::V4(prefix), 1).is_none());
        assert!(rib.get(&Prefix::V4(prefix), 2).is_some());
    }

    #[test]
    fn iter_prefix_yields_all_path_ids() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let other = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);

        let mut r1 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        r1.path_id = 1;
        let mut r2 = make_route(prefix, Ipv4Addr::new(10, 0, 0, 2));
        r2.path_id = 2;
        rib.insert(r1);
        rib.insert(r2);
        rib.insert(make_route(other, Ipv4Addr::new(10, 0, 0, 3)));

        let routes: Vec<_> = rib.iter_prefix(&Prefix::V4(prefix)).collect();
        assert_eq!(routes.len(), 2);
    }

    #[test]
    fn clear_llgr_stale_preserves_peer_originated_llgr_stale_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

        let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        route.status.set_llgr_stale(true);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE]));
        });
        rib.insert(route);

        rib.clear_llgr_stale((Afi::Ipv4, Safi::Unicast));
        let route = rib.get(&Prefix::V4(prefix), 0).unwrap();
        assert!(!route.status.is_llgr_stale());
        assert!(route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn clear_llgr_stale_removes_locally_added_llgr_stale_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

        let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        route.is_stale = true;
        rib.insert(route);

        rib.promote_to_llgr_stale(
            (Afi::Ipv4, Safi::Unicast),
            &mut crate::attr_intern::AttrInternTable::new(),
        );
        assert!(
            rib.get(&Prefix::V4(prefix), 0)
                .unwrap()
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );

        rib.clear_llgr_stale((Afi::Ipv4, Safi::Unicast));
        let route = rib.get(&Prefix::V4(prefix), 0).unwrap();
        assert!(!route.status.is_llgr_stale());
        assert!(!route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn clear_llgr_stale_flowspec_removes_locally_added_llgr_stale_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);

        let mut route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
        route.is_stale = true;
        rib.insert_flowspec(route);

        rib.promote_to_llgr_stale_flowspec(
            (Afi::Ipv4, Safi::FlowSpec),
            &mut crate::attr_intern::AttrInternTable::new(),
        );
        let route = rib.iter_flowspec().next().unwrap();
        assert!(route.is_llgr_stale);
        assert!(route.attributes.iter().any(
            |a| matches!(a, PathAttribute::Communities(c) if c.contains(&COMMUNITY_LLGR_STALE))
        ));

        rib.clear_llgr_stale_flowspec(
            (Afi::Ipv4, Safi::FlowSpec),
            &mut crate::attr_intern::AttrInternTable::new(),
        );
        let route = rib.iter_flowspec().next().unwrap();
        assert!(!route.is_llgr_stale);
        assert!(!route.attributes.iter().any(
            |a| matches!(a, PathAttribute::Communities(c) if c.contains(&COMMUNITY_LLGR_STALE))
        ));
    }

    /// LLGR promotion edits each rule's attributes copy-on-write; interning
    /// afterwards keeps rules that shared one set before on one set after.
    #[test]
    fn promote_to_llgr_stale_flowspec_keeps_shared_attributes_shared() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let shared = AttrSet::new(vec![PathAttribute::Communities(vec![1, 2, 3])]);
        for octet in 0..4 {
            let mut route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
            route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(192, 0, 2, octet),
                    32,
                )),
            )];
            route.attributes = Arc::clone(&shared);
            route.is_stale = true;
            rib.insert_flowspec(route);
        }
        let mut intern = crate::attr_intern::AttrInternTable::new();
        assert_eq!(
            rib.promote_to_llgr_stale_flowspec((Afi::Ipv4, Safi::FlowSpec), &mut intern)
                .len(),
            4
        );
        let first = Arc::clone(&rib.iter_flowspec().next().unwrap().attributes);
        assert!(first.iter().any(
            |a| matches!(a, PathAttribute::Communities(c) if c.contains(&COMMUNITY_LLGR_STALE))
        ));
        assert!(
            rib.iter_flowspec()
                .all(|route| Arc::ptr_eq(&route.attributes, &first))
        );
        // Every rule is tagged as locally marked, so End-of-RIB strips the
        // community from each of them, and they stay on one set.
        assert_eq!(rib.flowspec_llgr_stale_local_tags.len(), 4);
        drop(first);
        rib.clear_llgr_stale_flowspec((Afi::Ipv4, Safi::FlowSpec), &mut intern);
        assert!(rib.flowspec_llgr_stale_local_tags.is_empty());
        let first = Arc::clone(&rib.iter_flowspec().next().unwrap().attributes);
        assert_eq!(*first, vec![PathAttribute::Communities(vec![1, 2, 3])]);
        assert!(
            rib.iter_flowspec()
                .all(|route| !route.is_llgr_stale && Arc::ptr_eq(&route.attributes, &first))
        );
    }

    #[test]
    fn mark_stale_flowspec_consecutive_restart_deletes_gr_stale_and_retains_llgr_stale() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let llgr_route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
        let llgr_rule = llgr_route.rule.clone();
        let mut gr_route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
        gr_route.rule = FlowSpecRule {
            components: vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(198, 51, 100, 0),
                    24,
                )),
            )],
        };
        let gr_rule = gr_route.rule.clone();

        // First cycle: rule goes GR-stale, then promotes to LLGR-stale.
        rib.insert_flowspec(llgr_route);
        rib.mark_stale_flowspec((Afi::Ipv4, Safi::FlowSpec));
        rib.promote_to_llgr_stale_flowspec(
            (Afi::Ipv4, Safi::FlowSpec),
            &mut crate::attr_intern::AttrInternTable::new(),
        );

        // Only the second rule enters GR on the next reset.
        rib.insert_flowspec(gr_route);
        assert_eq!(
            rib.mark_stale_flowspec((Afi::Ipv4, Safi::FlowSpec)).len(),
            0
        );
        assert_eq!(
            rib.mark_stale_flowspec_with_checkpoint((Afi::Ipv4, Safi::FlowSpec), true, &mut || {}),
            []
        );
        let deleted = rib.mark_stale_flowspec((Afi::Ipv4, Safi::FlowSpec));
        assert_eq!(
            deleted,
            vec![FlowSpecKey {
                afi: Afi::Ipv4,
                rd: None,
                rule: gr_rule,
            }]
        );
        assert_eq!(rib.flowspec_len(), 1);
        let retained = rib
            .flowspec_routes
            .get(&FlowSpecRouteKey {
                afi: Afi::Ipv4,
                rd: None,
                rule: llgr_rule,
                path_id: 0,
            })
            .unwrap();
        assert!(retained.is_llgr_stale && !retained.is_stale);
        assert!(
            retained
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
    }

    /// Clearing the stale flag of one `FlowSpec` family leaves the other
    /// families' rules stale: global SAFI 133 and VPN SAFI 134 rules with the
    /// same components are told apart by their RD, and a non-FlowSpec
    /// family touches none of them.
    #[test]
    fn clear_stale_flowspec_scopes_to_the_exact_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        for rd in [
            None,
            Some(rustbgpd_wire::RouteDistinguisher([
                0, 0, 0xfb, 0xf4, 0, 0, 0, 40,
            ])),
        ] {
            let mut route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
            route.rd = rd;
            route.is_stale = true;
            rib.insert_flowspec(route);
        }
        let stale = |rib: &AdjRibIn| {
            let mut rows: Vec<_> = rib
                .iter_flowspec()
                .map(|route| (route.rd.is_some(), route.is_stale))
                .collect();
            rows.sort_unstable();
            rows
        };
        rib.clear_stale_flowspec((Afi::Ipv4, Safi::Unicast));
        assert_eq!(stale(&rib), [(false, true), (true, true)]);
        rib.clear_stale_flowspec((Afi::Ipv4, Safi::FlowSpecVpn));
        assert_eq!(stale(&rib), [(false, true), (true, false)]);
        rib.clear_stale_flowspec((Afi::Ipv4, Safi::FlowSpec));
        assert_eq!(stale(&rib), [(false, false), (true, false)]);
    }

    #[test]
    fn sweep_llgr_stale_flowspec_family_scopes_to_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let mut v4_route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
        v4_route.is_llgr_stale = true;
        let v4_rule = v4_route.rule.clone();
        let mut v6_route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
        v6_route.afi = Afi::Ipv6;
        v6_route.path_id = 1; // distinct key from the v4 fixture rule
        v6_route.is_llgr_stale = true;
        rib.insert_flowspec(v4_route);
        rib.insert_flowspec(v6_route);

        let swept = rib.sweep_llgr_stale_flowspec_family((Afi::Ipv4, Safi::FlowSpec));
        assert_eq!(
            swept,
            vec![FlowSpecKey {
                afi: Afi::Ipv4,
                rd: None,
                rule: v4_rule,
            }]
        );
        assert_eq!(
            rib.flowspec_len(),
            1,
            "v6 LLGR-stale rule must survive a v4 sweep"
        );
        assert!(rib.iter_flowspec().next().unwrap().is_llgr_stale);
    }

    #[test]
    fn interned_routes_share_one_arc_in_storage() {
        use rustbgpd_wire::Origin;

        use crate::attr_intern::AttrInternTable;

        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let mut intern = AttrInternTable::new();

        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(100),
        ];

        let p1 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let p2 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);
        let p3 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 3, 0), 24);

        for (prefix, set) in [
            (p1, attrs.clone()),
            (p2, attrs.clone()),
            (p3, attrs.clone()),
        ] {
            let mut route = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
            route.attributes = AttrSet::new(set);
            intern.intern(&mut route.attributes);
            rib.insert(route);
        }

        // All three routes should share the same Arc
        let a1 = &rib.get(&Prefix::V4(p1), 0).unwrap().attributes;
        let a2 = &rib.get(&Prefix::V4(p2), 0).unwrap().attributes;
        let a3 = &rib.get(&Prefix::V4(p3), 0).unwrap().attributes;
        assert!(Arc::ptr_eq(a1, a2));
        assert!(Arc::ptr_eq(a2, a3));

        // Only one unique entry in the intern table
        assert_eq!(intern.len(), 1);
    }

    #[test]
    fn gc_after_withdraw_removes_orphaned_intern_entries() {
        use rustbgpd_wire::Origin;

        use crate::attr_intern::AttrInternTable;

        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let mut intern = AttrInternTable::new();

        let p1 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24);
        let p2 = Ipv4Prefix::new(Ipv4Addr::new(192, 168, 2, 0), 24);

        let mut r1 = make_route(p1, Ipv4Addr::new(10, 0, 0, 1));
        r1.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
        intern.intern(&mut r1.attributes);
        let mut r2 = make_route(p2, Ipv4Addr::new(10, 0, 0, 1));
        r2.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Egp)]);
        intern.intern(&mut r2.attributes);

        rib.insert(r1);
        rib.insert(r2);
        assert_eq!(intern.len(), 2);

        // Withdraw p2 — its unique attrs become orphaned
        rib.withdraw(&Prefix::V4(p2), 0);
        assert_eq!(intern.len(), 2); // still there before GC

        intern.gc();
        assert_eq!(intern.len(), 1); // orphan cleaned up
    }

    #[test]
    fn evpn_insert_and_withdraw() {
        use rustbgpd_wire::{EthernetTagId, EvpnImet, EvpnRoute, EvpnRouteKey, RouteDistinguisher};
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);

        let rd = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]);
        let tag = EthernetTagId(100);
        let originator = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let imet = EvpnRoute::Imet(EvpnImet {
            rd,
            ethernet_tag: tag,
            originator_ip: originator,
        });
        let route = EvpnRibRoute {
            route: imet,
            next_hop: peer_ip.addr(),
            link_local_next_hop: None,
            peer: peer_ip,
            attributes: AttrSet::new(vec![]),
            received_at: Instant::now(),
            origin_type: crate::route::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
            is_stale: false,
            is_llgr_stale: false,
        };

        rib.insert_evpn(route);
        assert_eq!(rib.evpn_len(), 1);
        assert_eq!(rib.iter_evpn().count(), 1);

        let expected_key = EvpnRouteKey::Imet {
            rd,
            ethernet_tag: tag,
            originator_ip: originator,
        };
        assert!(rib.withdraw_evpn(&expected_key));
        assert_eq!(rib.evpn_len(), 0);
        assert!(
            !rib.withdraw_evpn(&expected_key),
            "second withdraw is no-op"
        );
    }

    // --- EVPN GR/LLGR stale handling tests (Gate 2) ---

    fn insert_evpn_imet(
        rib: &mut AdjRibIn,
        peer: Ipv4Addr,
        ethernet_tag: u32,
        attrs: Vec<PathAttribute>,
    ) -> rustbgpd_wire::EvpnRouteKey {
        use rustbgpd_wire::{EthernetTagId, EvpnImet, EvpnRoute, RouteDistinguisher};
        let route = EvpnRoute::Imet(EvpnImet {
            rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
            ethernet_tag: EthernetTagId(ethernet_tag),
            originator_ip: IpAddr::V4(peer),
        });
        let key = route.key();
        rib.insert_evpn(EvpnRibRoute {
            route,
            next_hop: IpAddr::V4(peer),
            link_local_next_hop: None,
            peer: PeerId::from_addr(IpAddr::V4(peer)),
            attributes: AttrSet::new(attrs),
            received_at: Instant::now(),
            origin_type: crate::route::RouteOrigin::Ibgp,
            peer_router_id: peer,
            is_stale: false,
            is_llgr_stale: false,
        });
        key
    }

    #[test]
    fn get_evpn_hit_miss_and_after_withdraw() {
        use rustbgpd_wire::{EthernetTagId, RouteDistinguisher};
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);
        let sibling = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 200, vec![]);

        let hit = rib.get_evpn(&key).expect("inserted key resolves");
        assert_eq!(hit.key(), key);

        let missing = EvpnRouteKey::Imet {
            rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
            ethernet_tag: EthernetTagId(999),
            originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        };
        assert!(rib.get_evpn(&missing).is_none());

        assert!(rib.withdraw_evpn(&key));
        assert!(rib.get_evpn(&key).is_none());
        assert!(rib.get_evpn(&sibling).is_some(), "sibling key survives");
    }

    #[test]
    fn evpn_live_iteration_uses_index_cardinality_after_sparse_withdrawals() {
        let peer = Ipv4Addr::new(10, 0, 0, 1);
        let mut rib = AdjRibIn::new(PeerId::from_addr(peer.into()));
        let keys: Vec<_> = (0..4096)
            .map(|tag| insert_evpn_imet(&mut rib, peer, tag, Vec::new()))
            .collect();
        let retained = [keys[0], keys[2048], keys[4095]];
        for key in &keys {
            if !retained.contains(key) {
                assert!(rib.withdraw_evpn(key));
            }
        }
        assert_eq!(rib.evpn_routes.routes.slot_count(), 4096);
        // The live hash index has exact remaining cardinality. This guards
        // the source boundary: a vacancy-filtered slab iterator cannot report
        // live cardinality and can scan thousands of slots inside one next().
        {
            let mut routes = rib.iter_evpn();
            let mut seen = std::collections::HashSet::new();
            for remaining in (1..=retained.len()).rev() {
                assert_eq!(routes.size_hint(), (remaining, Some(remaining)));
                assert!(seen.insert(routes.next().unwrap().key()));
            }
            assert_eq!(routes.size_hint(), (0, Some(0)));
            assert!(routes.next().is_none());
            assert_eq!(seen, retained.into_iter().collect());
        }
        for key in &retained {
            assert!(rib.withdraw_evpn(key));
        }
        assert_eq!(rib.iter_evpn().size_hint(), (0, Some(0)));
    }

    #[test]
    fn get_evpn_candidates_match_key_filter_scan_across_peers() {
        // Differential guard for the keyed candidate gathering in
        // `recompute_and_distribute_evpn`: per-rib `get_evpn` must return
        // exactly the routes the old `iter_evpn().filter(|r| r.key() == *key)`
        // full scan returned, for every key on a populated multi-peer set.
        let mut ribs = Vec::new();
        for i in 1..=3u8 {
            ribs.push(AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, i,
            )))));
        }
        // Same IMET identity (originator + tag) advertised by two peers,
        // plus a unique key per rib.
        insert_evpn_imet(&mut ribs[0], Ipv4Addr::new(10, 0, 0, 99), 100, vec![]);
        let shared = insert_evpn_imet(&mut ribs[1], Ipv4Addr::new(10, 0, 0, 99), 100, vec![]);
        insert_evpn_imet(&mut ribs[0], Ipv4Addr::new(10, 0, 0, 1), 200, vec![]);
        insert_evpn_imet(&mut ribs[2], Ipv4Addr::new(10, 0, 0, 3), 300, vec![]);

        let keys: std::collections::HashSet<EvpnRouteKey> = ribs
            .iter()
            .flat_map(|rib| rib.iter_evpn().map(EvpnRibRoute::key))
            .collect();
        assert_eq!(keys.len(), 3);

        for key in keys {
            let mut scanned: Vec<*const EvpnRibRoute> = ribs
                .iter()
                .flat_map(|rib| rib.iter_evpn().filter(|r| r.key() == key))
                .map(std::ptr::from_ref)
                .collect();
            let mut keyed: Vec<*const EvpnRibRoute> = ribs
                .iter()
                .filter_map(|rib| rib.get_evpn(&key))
                .map(std::ptr::from_ref)
                .collect();
            scanned.sort_unstable();
            keyed.sort_unstable();
            assert_eq!(scanned, keyed);
            assert_eq!(keyed.len(), if key == shared { 2 } else { 1 });
        }
    }

    #[test]
    fn mark_stale_evpn_tags_l2vpn_evpn_only() {
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);

        // Mix of unicast + EVPN routes
        rib.insert(make_route(
            Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
            Ipv4Addr::new(10, 0, 0, 1),
        ));
        let evpn_key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);

        // Non-EVPN family: EVPN routes stay non-stale
        rib.mark_stale_evpn((Afi::Ipv4, Safi::Unicast));
        assert!(!rib.iter_evpn().any(|r| r.is_stale));

        // EVPN family: EVPN routes become stale
        rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        assert!(rib.iter_evpn().all(|r| r.is_stale));

        // And unicast routes are untouched by mark_stale_evpn
        assert!(!rib.iter().any(|r| r.is_stale));

        // Sanity: the EVPN key is still present
        assert_eq!(rib.evpn_len(), 1);
        let _ = evpn_key;
    }

    #[test]
    fn mark_stale_evpn_consecutive_restart_deletes_gr_stale_and_retains_llgr_stale() {
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);

        // First cycle: one route goes GR-stale, then promotes to LLGR-stale.
        let llgr_key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 200, vec![]);
        rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        rib.promote_to_llgr_stale_evpn(
            (Afi::L2Vpn, Safi::Evpn),
            &mut crate::attr_intern::AttrInternTable::new(),
        );

        // Only the second route enters GR. A subsequent reset with N
        // retains both routes, and a reset without N keeps only LLGR.
        let gr_key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);
        assert_eq!(rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn)).len(), 0);
        assert_eq!(
            rib.mark_stale_evpn_with_checkpoint((Afi::L2Vpn, Safi::Evpn), true, &mut || {}),
            []
        );
        let deleted = rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        assert_eq!(deleted, vec![gr_key]);
        assert_eq!(rib.evpn_len(), 1);
        let retained = rib.evpn_routes.get(&llgr_key).unwrap();
        assert!(retained.is_llgr_stale && !retained.is_stale);
        assert!(
            retained
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn clear_stale_evpn_strips_local_llgr_community() {
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);

        // Stale → promote → LLGR_STALE community locally injected
        rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        rib.promote_to_llgr_stale_evpn(
            (Afi::L2Vpn, Safi::Evpn),
            &mut crate::attr_intern::AttrInternTable::new(),
        );
        let promoted = &rib.evpn_routes[&key];
        assert!(promoted.is_llgr_stale);
        assert!(promoted.communities().contains(&COMMUNITY_LLGR_STALE));

        // clear_stale strips both flags and the locally-injected community
        rib.clear_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        let route = &rib.evpn_routes[&key];
        assert!(!route.is_stale);
        assert!(!route.is_llgr_stale);
        assert!(!route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn clear_stale_evpn_preserves_peer_originated_llgr_community() {
        // Route arrives *already* carrying LLGR_STALE (peer injected it, e.g.
        // during its own LLGR window). Our clear_stale_evpn must not strip it.
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let peer_attrs = vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])];
        let key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, peer_attrs);

        // Mark stale without going through promotion — no local tag inserted.
        rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        assert!(rib.evpn_routes[&key].is_stale);

        rib.clear_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        let route = &rib.evpn_routes[&key];
        assert!(!route.is_stale);
        // Peer-originated LLGR_STALE community preserved.
        assert!(route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn insert_evpn_clears_llgr_stale_local_tag_on_readvertise() {
        // Regression: promotion injects LLGR_STALE locally and records the key
        // in evpn_llgr_stale_local_tags. If the peer RE-ADVERTISES the same key
        // during LLGR recovery, insert_evpn must drop that tag — otherwise the
        // subsequent EoR (clear_llgr_stale_evpn) strips a peer-originated
        // LLGR_STALE off the fresh route, mistaking it for our local injection.
        // (Unicast `insert` and FlowSpec `insert_flowspec` already clear their
        // stale tags on the same path.)
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);

        rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        rib.promote_to_llgr_stale_evpn(
            (Afi::L2Vpn, Safi::Evpn),
            &mut crate::attr_intern::AttrInternTable::new(),
        );
        assert!(
            rib.evpn_llgr_stale_local_tags.contains_key(&key),
            "promotion should record the local LLGR_STALE injection"
        );

        // Peer re-advertises the same key, itself carrying LLGR_STALE.
        let readvertised = insert_evpn_imet(
            &mut rib,
            Ipv4Addr::new(10, 0, 0, 1),
            100,
            vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])],
        );
        assert_eq!(readvertised, key);
        assert!(
            !rib.evpn_llgr_stale_local_tags.contains_key(&key),
            "re-advertise must clear the stale local tag"
        );

        // EoR: the peer-originated LLGR_STALE must survive.
        rib.clear_llgr_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        assert!(
            rib.evpn_routes[&key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE),
            "peer-originated LLGR_STALE was wrongly stripped from the re-advertised route"
        );
    }

    #[test]
    fn withdraw_evpn_clears_llgr_stale_local_tag() {
        // A withdrawn key can no longer carry a locally-injected LLGR_STALE
        // tag; leaving it set would mistag a later re-insert at the same key.
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);
        rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        rib.promote_to_llgr_stale_evpn(
            (Afi::L2Vpn, Safi::Evpn),
            &mut crate::attr_intern::AttrInternTable::new(),
        );
        assert!(rib.evpn_llgr_stale_local_tags.contains_key(&key));

        assert!(rib.withdraw_evpn(&key));
        assert!(
            !rib.evpn_llgr_stale_local_tags.contains_key(&key),
            "withdraw must clear the stale local tag"
        );
    }

    #[test]
    fn promote_to_llgr_stale_evpn_drops_no_llgr_routes() {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let keep_key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);
        let no_llgr_key = insert_evpn_imet(
            &mut rib,
            Ipv4Addr::new(10, 0, 0, 1),
            200,
            vec![PathAttribute::Communities(vec![COMMUNITY_NO_LLGR])],
        );

        rib.mark_stale_evpn((Afi::L2Vpn, Safi::Evpn));
        let affected = rib.promote_to_llgr_stale_evpn(
            (Afi::L2Vpn, Safi::Evpn),
            &mut crate::attr_intern::AttrInternTable::new(),
        );

        // NO_LLGR route removed entirely
        assert!(!rib.evpn_routes.contains_key(&no_llgr_key));
        // Other route promoted to LLGR-stale
        assert!(rib.evpn_routes[&keep_key].is_llgr_stale);
        assert!(
            rib.evpn_routes[&keep_key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        // Both keys should appear in affected (NO_LLGR drop + promotion)
        assert!(affected.contains(&keep_key));
        assert!(affected.contains(&no_llgr_key));
    }

    #[test]
    fn promote_to_llgr_stale_evpn_arc_make_mut_preserves_other_routes() {
        // Two routes share an Arc<AttrSet> — in production the
        // manager's global intern table produces this sharing (LAN-336).
        // Promoting one must only mutate that route's copy, not the shared
        // Arc — otherwise both routes would gain LLGR_STALE when only one
        // is being promoted.
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let key_a = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);
        let key_b = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 200, vec![]);
        // Share the allocation explicitly, as the intern table would.
        let shared = Arc::clone(&rib.evpn_routes[&key_a].attributes);
        rib.evpn_routes
            .update(&key_b, |route| route.attributes = shared);

        // Confirm they actually share the Arc pre-promotion
        let before_a = Arc::as_ptr(&rib.evpn_routes[&key_a].attributes);
        let before_b = Arc::as_ptr(&rib.evpn_routes[&key_b].attributes);
        assert_eq!(before_a, before_b, "routes must share the Arc");

        // Mark only route A stale, promote — route B must NOT gain LLGR_STALE
        rib.evpn_routes
            .update(&key_a, |route| route.is_stale = true);
        rib.promote_to_llgr_stale_evpn(
            (Afi::L2Vpn, Safi::Evpn),
            &mut crate::attr_intern::AttrInternTable::new(),
        );

        assert!(
            rib.evpn_routes[&key_a]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        assert!(
            !rib.evpn_routes[&key_b]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE),
            "route B was not stale — must not be mutated"
        );
    }

    #[test]
    fn sweep_stale_family_evpn_ignores_non_evpn_family() {
        let peer_ip = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer_ip);
        let key = insert_evpn_imet(&mut rib, Ipv4Addr::new(10, 0, 0, 1), 100, vec![]);
        rib.evpn_routes.update(&key, |route| route.is_stale = true);

        // Non-EVPN family: no-op
        let swept = rib.sweep_stale_family_evpn((Afi::Ipv4, Safi::Unicast));
        assert_eq!(swept.len(), 0);
        assert_eq!(rib.evpn_len(), 1);

        // EVPN family: sweeps the stale route
        let swept = rib.sweep_stale_family_evpn((Afi::L2Vpn, Safi::Evpn));
        assert_eq!(swept, vec![key]);
        assert_eq!(rib.evpn_len(), 0);
    }

    // --- VPN / BGP-LS / RTC GR/LLGR stale handling tests ---
    //
    // Mirror the EVPN suite above, plus the per-tuple scoping VPN and BGP-LS
    // need (each spans two (Afi, Safi) tuples the GR capability lists
    // separately) and the RFC 4724 consecutive-restart delete-on-remark.

    const VPN_V4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
    const VPN_V6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
    const LU_V4: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
    const LU_V6: (Afi, Safi) = (Afi::Ipv6, Safi::LabeledUnicast);
    const LS_BASE: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLs);
    const LS_VPN: (Afi, Safi) = (Afi::BgpLs, Safi::BgpLsVpn);
    const RTC_FAM: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);

    fn vpn_nlri_v6(seg: u16, len: u8, label: u32) -> VpnNlri {
        VpnNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher::new([0, 0, 0, 0, 0, 0, 0, 2]),
            prefix: VpnPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, seg, 0, 0, 0, 0, 0), len).unwrap(),
        }
    }

    fn insert_vpn_with(
        rib: &mut AdjRibIn,
        nlri: VpnNlri,
        attrs: Vec<PathAttribute>,
    ) -> VpnRibRouteKey {
        let mut route = make_vpn_route(nlri, 1);
        route.attributes = AttrSet::new(attrs);
        let key = route.key();
        rib.insert_vpn(route);
        key
    }

    fn insert_bgpls_with(
        rib: &mut AdjRibIn,
        family: BgpLsFamily,
        nlri: rustbgpd_wire::bgpls::BgpLsNlri,
        attrs: Vec<PathAttribute>,
    ) -> BgpLsRouteKey {
        let mut route = make_bgpls_route(family, nlri, 1);
        route.attributes = AttrSet::new(attrs);
        let key = route.key();
        rib.insert_bgpls(route);
        key
    }

    fn insert_rtc_with(
        rib: &mut AdjRibIn,
        nlri: RtcNlri,
        attrs: Vec<PathAttribute>,
    ) -> RtcRibRouteKey {
        let mut route = make_rtc_route(nlri, 1);
        route.attributes = AttrSet::new(attrs);
        let key = route.key();
        rib.insert_rtc(route);
        key
    }

    #[test]
    fn mark_stale_vpn_scopes_to_family_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4_key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);
        let v6_key = insert_vpn_with(&mut rib, vpn_nlri_v6(1, 48, 200), vec![]);

        // Wrong SAFI: no-op
        assert_eq!(rib.mark_stale_vpn((Afi::Ipv4, Safi::Unicast)).len(), 0);
        assert!(!rib.get_vpn(&v4_key).unwrap().is_stale);

        // VPNv4: only the v4-tuple route becomes stale
        assert_eq!(rib.mark_stale_vpn(VPN_V4).len(), 0);
        assert!(rib.get_vpn(&v4_key).unwrap().is_stale);
        assert!(
            !rib.get_vpn(&v6_key).unwrap().is_stale,
            "v6 tuple must be untouched"
        );
    }

    #[test]
    fn mark_stale_vpn_consecutive_restart_deletes_gr_stale_and_retains_llgr_stale() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);

        // First cycle: one route goes GR-stale, then promotes to LLGR-stale.
        let llgr_key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 2, 0], 24, 200), vec![]);
        rib.mark_stale_vpn(VPN_V4);
        rib.promote_to_llgr_stale_vpn(VPN_V4, &mut crate::attr_intern::AttrInternTable::new());

        // Only the second route enters GR. A subsequent reset with N
        // retains both routes, and a reset without N keeps only LLGR.
        let gr_key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);
        assert_eq!(rib.mark_stale_vpn(VPN_V4).len(), 0);
        assert_eq!(
            rib.mark_stale_vpn_with_checkpoint(VPN_V4, true, &mut || {}),
            []
        );
        let deleted = rib.mark_stale_vpn(VPN_V4);
        assert_eq!(deleted, vec![gr_key]);
        assert_eq!(rib.vpn_len(), 1);
        let retained = rib.get_vpn(&llgr_key).unwrap();
        assert!(retained.status.is_llgr_stale() && !retained.is_stale);
        assert!(
            retained
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn clear_stale_vpn_strips_local_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);

        rib.mark_stale_vpn(VPN_V4);
        rib.promote_to_llgr_stale_vpn(VPN_V4, &mut crate::attr_intern::AttrInternTable::new());
        let promoted = rib.get_vpn(&key).unwrap();
        assert!(promoted.status.is_llgr_stale());
        assert!(promoted.communities().contains(&COMMUNITY_LLGR_STALE));
        assert!(rib.vpn_llgr_stale_local_tags.contains_key(&key));

        rib.clear_stale_vpn(VPN_V4);
        let route = rib.get_vpn(&key).unwrap();
        assert!(!route.is_stale);
        assert!(!route.status.is_llgr_stale());
        assert!(!route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn clear_stale_vpn_preserves_peer_originated_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let peer_attrs = vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])];
        let key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), peer_attrs);

        rib.mark_stale_vpn(VPN_V4);
        rib.clear_stale_vpn(VPN_V4);
        let route = rib.get_vpn(&key).unwrap();
        assert!(!route.is_stale);
        assert!(route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn sweep_stale_family_vpn_sweeps_only_matching_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4_key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);
        let v6_key = insert_vpn_with(&mut rib, vpn_nlri_v6(1, 48, 200), vec![]);
        rib.mark_stale_vpn(VPN_V4);
        rib.mark_stale_vpn(VPN_V6);

        let swept = rib.sweep_stale_family_vpn(VPN_V4);
        assert_eq!(swept, vec![v4_key]);
        assert_eq!(rib.vpn_len(), 1, "v6 stale route must survive a v4 sweep");

        // Whole-table sweep purges the remaining stale route.
        let swept = rib.sweep_stale_vpn();
        assert_eq!(swept, vec![v6_key]);
        assert_eq!(rib.vpn_len(), 0);
    }

    #[test]
    fn promote_to_llgr_stale_vpn_drops_no_llgr_and_scopes_to_tuple() {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let keep_key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);
        let no_llgr_key = insert_vpn_with(
            &mut rib,
            vpn_nlri([10, 0, 2, 0], 24, 200),
            vec![PathAttribute::Communities(vec![COMMUNITY_NO_LLGR])],
        );
        let v6_key = insert_vpn_with(&mut rib, vpn_nlri_v6(1, 48, 300), vec![]);

        rib.mark_stale_vpn(VPN_V4);
        rib.mark_stale_vpn(VPN_V6);
        let affected =
            rib.promote_to_llgr_stale_vpn(VPN_V4, &mut crate::attr_intern::AttrInternTable::new());

        // NO_LLGR route removed entirely (RFC 9494 §4.2)
        assert!(rib.get_vpn(&no_llgr_key).is_none());
        // Other v4 route promoted, community injected, local tag recorded
        assert!(rib.get_vpn(&keep_key).unwrap().status.is_llgr_stale());
        assert!(!rib.get_vpn(&keep_key).unwrap().is_stale);
        assert!(
            rib.get_vpn(&keep_key)
                .unwrap()
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        assert!(rib.vpn_llgr_stale_local_tags.contains_key(&keep_key));
        assert!(affected.contains(&keep_key));
        assert!(affected.contains(&no_llgr_key));
        // v6 tuple untouched: still GR-stale, not promoted
        assert!(rib.get_vpn(&v6_key).unwrap().is_stale);
        assert!(!rib.get_vpn(&v6_key).unwrap().status.is_llgr_stale());
        assert!(!affected.contains(&v6_key));

        // LLGR expiry sweep removes only the promoted route.
        let swept = rib.sweep_llgr_stale_vpn();
        assert_eq!(swept, vec![keep_key]);
        assert_eq!(rib.vpn_len(), 1);
    }

    #[test]
    fn insert_vpn_clears_llgr_stale_local_tag_on_readvertise() {
        // Regression mirror of insert_evpn_clears_llgr_stale_local_tag_on_readvertise:
        // a re-advertised key must drop our local-injection record so a later
        // EoR does not strip a peer-originated LLGR_STALE community.
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = insert_vpn_with(&mut rib, nlri.clone(), vec![]);

        rib.mark_stale_vpn(VPN_V4);
        rib.promote_to_llgr_stale_vpn(VPN_V4, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.vpn_llgr_stale_local_tags.contains_key(&key));

        // Peer re-advertises the same key, itself carrying LLGR_STALE.
        let readvertised = insert_vpn_with(
            &mut rib,
            nlri,
            vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])],
        );
        assert_eq!(readvertised, key);
        assert!(!rib.vpn_llgr_stale_local_tags.contains_key(&key));

        // EoR: the peer-originated LLGR_STALE must survive.
        rib.clear_llgr_stale_vpn(VPN_V4);
        assert!(
            rib.get_vpn(&key)
                .unwrap()
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn withdraw_vpn_clears_llgr_stale_local_tag() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);
        rib.mark_stale_vpn(VPN_V4);
        rib.promote_to_llgr_stale_vpn(VPN_V4, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.vpn_llgr_stale_local_tags.contains_key(&key));

        assert!(rib.withdraw_vpn(&key));
        assert!(!rib.vpn_llgr_stale_local_tags.contains_key(&key));
    }

    fn labeled_nlri(addr: [u8; 4], len: u8, label: u32) -> LabeledNlri {
        LabeledNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            prefix: rustbgpd_wire::Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(addr), len)),
        }
    }

    fn labeled_nlri_v6(seg: u16, len: u8, label: u32) -> LabeledNlri {
        LabeledNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            prefix: rustbgpd_wire::Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, seg, 0, 0, 0, 0, 0),
                len,
            )),
        }
    }

    #[test]
    fn labeled_key_index_grows_one_shard_per_insert() {
        crate::fast_hash::assert_growth_bounded(
            "Adj-RIB-In labeled key index",
            &mut AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))),
            |rib, i| {
                let addr = (0x0a00_0000 + (i << 8)).to_be_bytes();
                rib.insert_labeled(make_labeled_route(labeled_nlri(addr, 24, 100), 1));
            },
            |rib| rib.labeled_routes.index.capacity(),
        );
    }

    fn make_labeled_route(nlri: LabeledNlri, peer_oct: u8) -> LabeledRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        LabeledRibRoute {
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
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    fn insert_labeled_with(
        rib: &mut AdjRibIn,
        nlri: LabeledNlri,
        attrs: Vec<PathAttribute>,
    ) -> LabeledRibRouteKey {
        let mut route = make_labeled_route(nlri, 1);
        route.attributes = AttrSet::new(attrs);
        let key = route.key();
        rib.insert_labeled(route);
        key
    }

    #[test]
    fn labeled_insert_get_replace_withdraw_round_trip() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
        let key = LabeledRibRouteKey {
            prefix: nlri.key(),
            path_id: 0,
        };

        assert!(!rib.insert_labeled(make_labeled_route(nlri.clone(), 1)));
        assert_eq!(rib.labeled_len(), 1);
        assert_eq!(rib.iter_labeled().count(), 1);
        assert_eq!(
            rib.get_labeled(&key).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );

        // Same prefix with a *different label* is the same key (labels are
        // route data, not identity — RFC 8277 §2.3 implicit replace).
        let relabeled = labeled_nlri([10, 0, 1, 0], 24, 999);
        assert_eq!(
            LabeledRibRouteKey {
                prefix: relabeled.key(),
                path_id: 0
            },
            key
        );
        assert!(rib.insert_labeled(make_labeled_route(relabeled, 2)));
        assert_eq!(rib.labeled_len(), 1, "same key should replace");
        assert_eq!(
            rib.get_labeled(&key).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))
        );
        assert_eq!(rib.get_labeled(&key).unwrap().nlri.labels[0].label, 999);

        assert!(rib.withdraw_labeled(&key));
        assert_eq!(rib.labeled_len(), 0);
        assert!(!rib.withdraw_labeled(&key));
    }

    #[test]
    fn labeled_path_ids_are_distinct_keys_and_iterable_per_prefix() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);

        let mut path1 = make_labeled_route(nlri.clone(), 1);
        path1.path_id = 1;
        let mut path2 = make_labeled_route(nlri.clone(), 2);
        path2.path_id = 2;
        assert!(!rib.insert_labeled(path1));
        assert!(!rib.insert_labeled(path2), "distinct path_id is a new key");
        assert_eq!(rib.labeled_len(), 2);

        let prefix = nlri.key();
        let mut peers: Vec<_> = rib
            .iter_labeled_for_prefix(&prefix)
            .map(|r| r.peer.addr())
            .collect();
        peers.sort();
        assert_eq!(
            peers,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ]
        );

        // Removing one path leaves the other reachable via the index.
        assert!(rib.withdraw_labeled(&LabeledRibRouteKey { prefix, path_id: 1 }));
        assert_eq!(rib.iter_labeled_for_prefix(&prefix).count(), 1);
        assert!(rib.withdraw_labeled(&LabeledRibRouteKey { prefix, path_id: 2 }));
        assert_eq!(rib.iter_labeled_for_prefix(&prefix).count(), 0);
    }

    #[test]
    fn labeled_withdraw_all_returns_keys_and_empties_table() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let a = labeled_nlri([10, 0, 1, 0], 24, 100);
        let b = labeled_nlri([10, 0, 2, 0], 24, 200);
        rib.insert_labeled(make_labeled_route(a.clone(), 1));
        rib.insert_labeled(make_labeled_route(b.clone(), 1));
        assert_eq!(rib.labeled_len(), 2);

        let mut keys = rib.withdraw_all_labeled();
        keys.sort_by_key(|k| k.prefix.to_string());
        assert_eq!(
            keys,
            vec![
                LabeledRibRouteKey {
                    prefix: a.key(),
                    path_id: 0
                },
                LabeledRibRouteKey {
                    prefix: b.key(),
                    path_id: 0
                },
            ]
        );
        assert_eq!(rib.labeled_len(), 0);
    }

    #[test]
    fn labeled_insert_reports_replacement_for_intern_gc() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let mut intern = crate::attr_intern::AttrInternTable::new();
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);

        let mut first = make_labeled_route(nlri.clone(), 1);
        intern.intern(&mut first.attributes);
        assert!(!rib.insert_labeled(first));
        assert_eq!(intern.len(), 1);

        let mut replacement = make_labeled_route(nlri, 2);
        replacement.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Egp)]);
        intern.intern(&mut replacement.attributes);

        assert!(rib.insert_labeled(replacement));
        assert_eq!(
            intern.len(),
            2,
            "replacement strands the previous interned attribute set before GC"
        );

        intern.gc();
        assert_eq!(intern.len(), 1);
    }

    #[test]
    fn labeled_storage_is_isolated_from_unicast_and_vpn_tables() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);

        // Unicast route at the *same prefix* as the labeled route: the two
        // tables must not collide (ADR-0077 §2).
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 9, 0), 24);
        rib.insert(make_route(prefix, Ipv4Addr::new(10, 0, 0, 1)));
        rib.insert_labeled(make_labeled_route(labeled_nlri([10, 0, 9, 0], 24, 100), 1));
        rib.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 9, 0], 24, 100), 1));

        assert_eq!(rib.labeled_len(), 1);
        assert_eq!(rib.len(), 1, "labeled storage must not touch unicast count");
        assert_eq!(rib.vpn_len(), 1, "labeled storage must not touch VPN count");

        // Withdrawing the labeled route leaves unicast and VPN intact.
        let key = LabeledRibRouteKey {
            prefix: rustbgpd_wire::Prefix::V4(prefix),
            path_id: 0,
        };
        assert!(rib.withdraw_labeled(&key));
        assert_eq!(rib.len(), 1);
        assert_eq!(rib.vpn_len(), 1);

        rib.clear();
        assert_eq!(rib.labeled_len(), 0);
        assert!(rib.is_empty());
    }

    #[test]
    fn mark_stale_labeled_scopes_to_family_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4_key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        let v6_key = insert_labeled_with(&mut rib, labeled_nlri_v6(1, 48, 200), vec![]);

        // Wrong SAFI: no-op
        assert_eq!(rib.mark_stale_labeled((Afi::Ipv4, Safi::Unicast)).len(), 0);
        assert!(!rib.get_labeled(&v4_key).unwrap().is_stale);

        // IPv4 labeled: only the v4-tuple route becomes stale
        assert_eq!(rib.mark_stale_labeled(LU_V4).len(), 0);
        assert!(rib.get_labeled(&v4_key).unwrap().is_stale);
        assert!(
            !rib.get_labeled(&v6_key).unwrap().is_stale,
            "v6 tuple must be untouched"
        );
    }

    #[test]
    fn mark_stale_labeled_consecutive_restart_deletes_gr_stale_and_retains_llgr_stale() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);

        // First cycle: one route goes GR-stale, then promotes to LLGR-stale.
        let llgr_key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 2, 0], 24, 200), vec![]);
        rib.mark_stale_labeled(LU_V4);
        rib.promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());

        // Only the second route enters GR. A subsequent reset with N
        // retains both routes, and a reset without N keeps only LLGR.
        let gr_key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        assert_eq!(rib.mark_stale_labeled(LU_V4).len(), 0);
        assert_eq!(
            rib.mark_stale_labeled_with_checkpoint(LU_V4, true, &mut || {}),
            []
        );
        let deleted = rib.mark_stale_labeled(LU_V4);
        assert_eq!(deleted, vec![gr_key]);
        assert_eq!(rib.labeled_len(), 1);
        let retained = rib.get_labeled(&llgr_key).unwrap();
        assert!(retained.is_llgr_stale && !retained.is_stale);
        assert!(
            retained
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn clear_stale_labeled_strips_local_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);

        rib.mark_stale_labeled(LU_V4);
        rib.promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());
        let promoted = rib.get_labeled(&key).unwrap();
        assert!(promoted.is_llgr_stale);
        assert!(promoted.communities().contains(&COMMUNITY_LLGR_STALE));
        assert!(rib.labeled_llgr_stale_local_tags.contains_key(&key));

        rib.clear_stale_labeled(LU_V4);
        let route = rib.get_labeled(&key).unwrap();
        assert!(!route.is_stale);
        assert!(!route.is_llgr_stale);
        assert!(!route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn clear_stale_labeled_preserves_peer_originated_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let peer_attrs = vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])];
        let key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), peer_attrs);

        rib.mark_stale_labeled(LU_V4);
        rib.clear_stale_labeled(LU_V4);
        let route = rib.get_labeled(&key).unwrap();
        assert!(!route.is_stale);
        assert!(route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn sweep_stale_family_labeled_sweeps_only_matching_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4_key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        let v6_key = insert_labeled_with(&mut rib, labeled_nlri_v6(1, 48, 200), vec![]);
        rib.mark_stale_labeled(LU_V4);
        rib.mark_stale_labeled(LU_V6);

        let swept = rib.sweep_stale_family_labeled(LU_V4);
        assert_eq!(swept, vec![v4_key]);
        assert_eq!(
            rib.labeled_len(),
            1,
            "v6 stale route must survive a v4 sweep"
        );

        // Whole-table sweep purges the remaining stale route.
        let swept = rib.sweep_stale_labeled();
        assert_eq!(swept, vec![v6_key]);
        assert_eq!(rib.labeled_len(), 0);
    }

    #[test]
    fn promote_to_llgr_stale_labeled_drops_no_llgr_and_scopes_to_tuple() {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let keep_key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        let no_llgr_key = insert_labeled_with(
            &mut rib,
            labeled_nlri([10, 0, 2, 0], 24, 200),
            vec![PathAttribute::Communities(vec![COMMUNITY_NO_LLGR])],
        );
        let v6_key = insert_labeled_with(&mut rib, labeled_nlri_v6(1, 48, 300), vec![]);

        rib.mark_stale_labeled(LU_V4);
        rib.mark_stale_labeled(LU_V6);
        let affected = rib
            .promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());

        // NO_LLGR route removed entirely (RFC 9494 §4.2)
        assert!(rib.get_labeled(&no_llgr_key).is_none());
        // Other v4 route promoted, community injected, local tag recorded
        assert!(rib.get_labeled(&keep_key).unwrap().is_llgr_stale);
        assert!(!rib.get_labeled(&keep_key).unwrap().is_stale);
        assert!(
            rib.get_labeled(&keep_key)
                .unwrap()
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        assert!(rib.labeled_llgr_stale_local_tags.contains_key(&keep_key));
        assert!(affected.contains(&keep_key));
        assert!(affected.contains(&no_llgr_key));
        // v6 tuple untouched: still GR-stale, not promoted
        assert!(rib.get_labeled(&v6_key).unwrap().is_stale);
        assert!(!rib.get_labeled(&v6_key).unwrap().is_llgr_stale);
        assert!(!affected.contains(&v6_key));

        // LLGR expiry sweep removes only the promoted route; the family
        // variant is exercised by the EoR path below.
        let swept = rib.sweep_llgr_stale_labeled();
        assert_eq!(swept, vec![keep_key]);
        assert_eq!(rib.labeled_len(), 1);
    }

    #[test]
    fn sweep_llgr_stale_family_labeled_scopes_to_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let v4_key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        insert_labeled_with(&mut rib, labeled_nlri_v6(1, 48, 200), vec![]);
        rib.mark_stale_labeled(LU_V4);
        rib.mark_stale_labeled(LU_V6);
        rib.promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());
        rib.promote_to_llgr_stale_labeled(LU_V6, &mut crate::attr_intern::AttrInternTable::new());

        let swept = rib.sweep_llgr_stale_family_labeled(LU_V4);
        assert_eq!(swept, vec![v4_key]);
        assert_eq!(
            rib.labeled_len(),
            1,
            "v6 LLGR-stale route must survive a v4 EoR sweep"
        );
    }

    #[test]
    fn insert_labeled_clears_llgr_stale_local_tag_on_readvertise() {
        // Regression mirror of insert_vpn_clears_llgr_stale_local_tag_on_readvertise:
        // a re-advertised key must drop our local-injection record so a later
        // EoR does not strip a peer-originated LLGR_STALE community.
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
        let key = insert_labeled_with(&mut rib, nlri.clone(), vec![]);

        rib.mark_stale_labeled(LU_V4);
        rib.promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.labeled_llgr_stale_local_tags.contains_key(&key));

        // Peer re-advertises the same key, itself carrying LLGR_STALE.
        let readvertised = insert_labeled_with(
            &mut rib,
            nlri,
            vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])],
        );
        assert_eq!(readvertised, key);
        assert!(!rib.labeled_llgr_stale_local_tags.contains_key(&key));

        // EoR: the peer-originated LLGR_STALE must survive.
        rib.clear_llgr_stale_labeled(LU_V4);
        assert!(
            rib.get_labeled(&key)
                .unwrap()
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn withdraw_labeled_clears_llgr_stale_local_tag() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        rib.mark_stale_labeled(LU_V4);
        rib.promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.labeled_llgr_stale_local_tags.contains_key(&key));

        assert!(rib.withdraw_labeled(&key));
        assert!(!rib.labeled_llgr_stale_local_tags.contains_key(&key));
    }

    #[test]
    fn mark_stale_bgpls_scopes_to_family_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let base_key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);
        let vpn_key = insert_bgpls_with(
            &mut rib,
            BgpLsFamily::LinkStateVpn,
            bgpls_vpn_nlri(1),
            vec![],
        );

        // Non-BGP-LS family: no-op
        assert_eq!(rib.mark_stale_bgpls((Afi::Ipv4, Safi::Unicast)).len(), 0);
        assert!(!rib.bgpls_routes[&base_key].is_stale);

        // SAFI 71: only base link-state routes become stale
        assert_eq!(rib.mark_stale_bgpls(LS_BASE).len(), 0);
        assert!(rib.bgpls_routes[&base_key].is_stale);
        assert!(
            !rib.bgpls_routes[&vpn_key].is_stale,
            "SAFI 72 tuple must be untouched"
        );
    }

    #[test]
    fn mark_stale_bgpls_consecutive_restart_deletes_gr_stale_and_retains_llgr_stale() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);

        // First cycle: one route goes GR-stale, then promotes to LLGR-stale.
        let llgr_key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(2), vec![]);
        rib.mark_stale_bgpls(LS_BASE);
        rib.promote_to_llgr_stale_bgpls(LS_BASE, &mut crate::attr_intern::AttrInternTable::new());

        // Only the second route enters GR. A subsequent reset with N
        // retains both routes, and a reset without N keeps only LLGR.
        let gr_key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);
        assert_eq!(rib.mark_stale_bgpls(LS_BASE).len(), 0);
        assert_eq!(
            rib.mark_stale_bgpls_with_checkpoint(LS_BASE, true, &mut || {}),
            []
        );
        let deleted = rib.mark_stale_bgpls(LS_BASE);
        assert_eq!(deleted, vec![gr_key]);
        assert_eq!(rib.bgpls_len(), 1);
        let retained = rib.bgpls_routes.get(&llgr_key).unwrap();
        assert!(retained.is_llgr_stale && !retained.is_stale);
        assert!(
            retained
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn clear_stale_bgpls_strips_local_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);

        rib.mark_stale_bgpls(LS_BASE);
        rib.promote_to_llgr_stale_bgpls(LS_BASE, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.bgpls_routes[&key].is_llgr_stale);
        assert!(
            rib.bgpls_routes[&key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        assert!(rib.bgpls_llgr_stale_local_tags.contains_key(&key));

        rib.clear_stale_bgpls(LS_BASE);
        let route = &rib.bgpls_routes[&key];
        assert!(!route.is_stale);
        assert!(!route.is_llgr_stale);
        assert!(!route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn clear_stale_bgpls_preserves_peer_originated_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let peer_attrs = vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])];
        let key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), peer_attrs);

        rib.mark_stale_bgpls(LS_BASE);
        rib.clear_stale_bgpls(LS_BASE);
        let route = &rib.bgpls_routes[&key];
        assert!(!route.is_stale);
        assert!(route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn sweep_stale_family_bgpls_sweeps_only_matching_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let base_key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);
        let vpn_key = insert_bgpls_with(
            &mut rib,
            BgpLsFamily::LinkStateVpn,
            bgpls_vpn_nlri(1),
            vec![],
        );
        rib.mark_stale_bgpls(LS_BASE);
        rib.mark_stale_bgpls(LS_VPN);

        let swept = rib.sweep_stale_family_bgpls(LS_BASE);
        assert_eq!(swept, vec![base_key]);
        assert_eq!(
            rib.bgpls_len(),
            1,
            "SAFI 72 stale route must survive a SAFI 71 sweep"
        );

        let swept = rib.sweep_stale_bgpls();
        assert_eq!(swept, vec![vpn_key]);
        assert_eq!(rib.bgpls_len(), 0);
    }

    #[test]
    fn promote_to_llgr_stale_bgpls_drops_no_llgr_and_scopes_to_tuple() {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let keep_key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);
        let no_llgr_key = insert_bgpls_with(
            &mut rib,
            BgpLsFamily::LinkState,
            bgpls_nlri(2),
            vec![PathAttribute::Communities(vec![COMMUNITY_NO_LLGR])],
        );
        let vpn_key = insert_bgpls_with(
            &mut rib,
            BgpLsFamily::LinkStateVpn,
            bgpls_vpn_nlri(1),
            vec![],
        );

        rib.mark_stale_bgpls(LS_BASE);
        rib.mark_stale_bgpls(LS_VPN);
        let affected = rib
            .promote_to_llgr_stale_bgpls(LS_BASE, &mut crate::attr_intern::AttrInternTable::new());

        assert!(!rib.bgpls_routes.contains_key(&no_llgr_key));
        assert!(rib.bgpls_routes[&keep_key].is_llgr_stale);
        assert!(!rib.bgpls_routes[&keep_key].is_stale);
        assert!(
            rib.bgpls_routes[&keep_key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        assert!(rib.bgpls_llgr_stale_local_tags.contains_key(&keep_key));
        assert!(affected.contains(&keep_key));
        assert!(affected.contains(&no_llgr_key));
        // SAFI 72 tuple untouched: still GR-stale, not promoted
        assert!(rib.bgpls_routes[&vpn_key].is_stale);
        assert!(!rib.bgpls_routes[&vpn_key].is_llgr_stale);
        assert!(!affected.contains(&vpn_key));

        let swept = rib.sweep_llgr_stale_bgpls();
        assert_eq!(swept, vec![keep_key]);
        assert_eq!(rib.bgpls_len(), 1);
    }

    #[test]
    fn insert_bgpls_clears_llgr_stale_local_tag_on_readvertise() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = bgpls_nlri(1);
        let key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, nlri.clone(), vec![]);

        rib.mark_stale_bgpls(LS_BASE);
        rib.promote_to_llgr_stale_bgpls(LS_BASE, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.bgpls_llgr_stale_local_tags.contains_key(&key));

        let readvertised = insert_bgpls_with(
            &mut rib,
            BgpLsFamily::LinkState,
            nlri,
            vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])],
        );
        assert_eq!(readvertised, key);
        assert!(!rib.bgpls_llgr_stale_local_tags.contains_key(&key));

        rib.clear_llgr_stale_bgpls(LS_BASE);
        assert!(
            rib.bgpls_routes[&key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn withdraw_bgpls_clears_llgr_stale_local_tag() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);
        rib.mark_stale_bgpls(LS_BASE);
        rib.promote_to_llgr_stale_bgpls(LS_BASE, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.bgpls_llgr_stale_local_tags.contains_key(&key));

        assert!(rib.withdraw_bgpls(&key));
        assert!(!rib.bgpls_llgr_stale_local_tags.contains_key(&key));
    }

    #[test]
    fn mark_stale_rtc_scopes_to_family_tuple() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);

        // Non-RTC family: no-op
        assert_eq!(rib.mark_stale_rtc((Afi::Ipv4, Safi::Unicast)).len(), 0);
        assert!(!rib.rtc_routes[&key].is_stale);

        assert_eq!(rib.mark_stale_rtc(RTC_FAM).len(), 0);
        assert!(rib.rtc_routes[&key].is_stale);
    }

    #[test]
    fn mark_stale_rtc_consecutive_restart_deletes_gr_stale_and_retains_llgr_stale() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);

        // First cycle: one route goes GR-stale, then promotes to LLGR-stale.
        let llgr_key = insert_rtc_with(&mut rib, rtc_nlri(200), vec![]);
        rib.mark_stale_rtc(RTC_FAM);
        rib.promote_to_llgr_stale_rtc(RTC_FAM, &mut crate::attr_intern::AttrInternTable::new());

        // Only the second route enters GR. A subsequent reset with N
        // retains both routes, and a reset without N keeps only LLGR.
        let gr_key = insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);
        assert_eq!(rib.mark_stale_rtc(RTC_FAM).len(), 0);
        assert_eq!(
            rib.mark_stale_rtc_with_checkpoint(RTC_FAM, true, &mut || {}),
            []
        );
        let deleted = rib.mark_stale_rtc(RTC_FAM);
        assert_eq!(deleted, vec![gr_key]);
        assert_eq!(rib.rtc_len(), 1);
        let retained = rib.rtc_routes.get(&llgr_key).unwrap();
        assert!(retained.is_llgr_stale && !retained.is_stale);
        assert!(
            retained
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn clear_stale_rtc_strips_local_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);

        rib.mark_stale_rtc(RTC_FAM);
        rib.promote_to_llgr_stale_rtc(RTC_FAM, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.rtc_routes[&key].is_llgr_stale);
        assert!(
            rib.rtc_routes[&key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        assert!(rib.rtc_llgr_stale_local_tags.contains_key(&key));

        rib.clear_stale_rtc(RTC_FAM);
        let route = &rib.rtc_routes[&key];
        assert!(!route.is_stale);
        assert!(!route.is_llgr_stale);
        assert!(!route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn clear_stale_rtc_preserves_peer_originated_llgr_community() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let peer_attrs = vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])];
        let key = insert_rtc_with(&mut rib, rtc_nlri(100), peer_attrs);

        rib.mark_stale_rtc(RTC_FAM);
        rib.clear_stale_rtc(RTC_FAM);
        let route = &rib.rtc_routes[&key];
        assert!(!route.is_stale);
        assert!(route.communities().contains(&COMMUNITY_LLGR_STALE));
    }

    #[test]
    fn sweep_stale_family_rtc_ignores_non_rtc_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);
        rib.mark_stale_rtc(RTC_FAM);

        let swept = rib.sweep_stale_family_rtc((Afi::Ipv4, Safi::Unicast));
        assert_eq!(swept.len(), 0);
        assert_eq!(rib.rtc_len(), 1);

        let swept = rib.sweep_stale_family_rtc(RTC_FAM);
        assert_eq!(swept, vec![key]);
        assert_eq!(rib.rtc_len(), 0);
    }

    #[test]
    fn promote_to_llgr_stale_rtc_drops_no_llgr_routes() {
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let keep_key = insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);
        let no_llgr_key = insert_rtc_with(
            &mut rib,
            rtc_nlri(200),
            vec![PathAttribute::Communities(vec![COMMUNITY_NO_LLGR])],
        );

        rib.mark_stale_rtc(RTC_FAM);
        let affected =
            rib.promote_to_llgr_stale_rtc(RTC_FAM, &mut crate::attr_intern::AttrInternTable::new());

        assert!(!rib.rtc_routes.contains_key(&no_llgr_key));
        assert!(rib.rtc_routes[&keep_key].is_llgr_stale);
        assert!(!rib.rtc_routes[&keep_key].is_stale);
        assert!(
            rib.rtc_routes[&keep_key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
        assert!(rib.rtc_llgr_stale_local_tags.contains_key(&keep_key));
        assert!(affected.contains(&keep_key));
        assert!(affected.contains(&no_llgr_key));

        let swept = rib.sweep_llgr_stale_rtc();
        assert_eq!(swept, vec![keep_key]);
        assert_eq!(rib.rtc_len(), 0);
    }

    #[test]
    fn insert_rtc_clears_llgr_stale_local_tag_on_readvertise() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let nlri = rtc_nlri(100);
        let key = insert_rtc_with(&mut rib, nlri, vec![]);

        rib.mark_stale_rtc(RTC_FAM);
        rib.promote_to_llgr_stale_rtc(RTC_FAM, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.rtc_llgr_stale_local_tags.contains_key(&key));

        let readvertised = insert_rtc_with(
            &mut rib,
            nlri,
            vec![PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE])],
        );
        assert_eq!(readvertised, key);
        assert!(!rib.rtc_llgr_stale_local_tags.contains_key(&key));

        rib.clear_llgr_stale_rtc(RTC_FAM);
        assert!(
            rib.rtc_routes[&key]
                .communities()
                .contains(&COMMUNITY_LLGR_STALE)
        );
    }

    #[test]
    fn withdraw_rtc_clears_llgr_stale_local_tag() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        let key = insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);
        rib.mark_stale_rtc(RTC_FAM);
        rib.promote_to_llgr_stale_rtc(RTC_FAM, &mut crate::attr_intern::AttrInternTable::new());
        assert!(rib.rtc_llgr_stale_local_tags.contains_key(&key));

        assert!(rib.withdraw_rtc(&key));
        assert!(!rib.rtc_llgr_stale_local_tags.contains_key(&key));
    }

    #[test]
    fn clear_resets_llgr_stale_local_tags_for_vpn_bgpls_rtc() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);
        insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);
        insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);
        insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        rib.mark_stale_vpn(VPN_V4);
        rib.mark_stale_bgpls(LS_BASE);
        rib.mark_stale_rtc(RTC_FAM);
        rib.mark_stale_labeled(LU_V4);
        rib.promote_to_llgr_stale_vpn(VPN_V4, &mut crate::attr_intern::AttrInternTable::new());
        rib.promote_to_llgr_stale_bgpls(LS_BASE, &mut crate::attr_intern::AttrInternTable::new());
        rib.promote_to_llgr_stale_rtc(RTC_FAM, &mut crate::attr_intern::AttrInternTable::new());
        rib.promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());
        assert!(!rib.vpn_llgr_stale_local_tags.is_empty());
        assert!(!rib.bgpls_llgr_stale_local_tags.is_empty());
        assert!(!rib.rtc_llgr_stale_local_tags.is_empty());
        assert!(!rib.labeled_llgr_stale_local_tags.is_empty());

        rib.clear();
        assert!(rib.vpn_llgr_stale_local_tags.is_empty());
        assert!(rib.bgpls_llgr_stale_local_tags.is_empty());
        assert!(rib.rtc_llgr_stale_local_tags.is_empty());
        assert!(rib.labeled_llgr_stale_local_tags.is_empty());
    }

    #[test]
    fn withdraw_all_resets_llgr_stale_local_tags_per_family() {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut rib = AdjRibIn::new(peer);
        insert_vpn_with(&mut rib, vpn_nlri([10, 0, 1, 0], 24, 100), vec![]);
        insert_bgpls_with(&mut rib, BgpLsFamily::LinkState, bgpls_nlri(1), vec![]);
        insert_rtc_with(&mut rib, rtc_nlri(100), vec![]);
        insert_labeled_with(&mut rib, labeled_nlri([10, 0, 1, 0], 24, 100), vec![]);
        rib.mark_stale_vpn(VPN_V4);
        rib.mark_stale_bgpls(LS_BASE);
        rib.mark_stale_rtc(RTC_FAM);
        rib.mark_stale_labeled(LU_V4);
        rib.promote_to_llgr_stale_vpn(VPN_V4, &mut crate::attr_intern::AttrInternTable::new());
        rib.promote_to_llgr_stale_bgpls(LS_BASE, &mut crate::attr_intern::AttrInternTable::new());
        rib.promote_to_llgr_stale_rtc(RTC_FAM, &mut crate::attr_intern::AttrInternTable::new());
        rib.promote_to_llgr_stale_labeled(LU_V4, &mut crate::attr_intern::AttrInternTable::new());

        rib.withdraw_all_vpn();
        rib.withdraw_all_bgpls();
        rib.withdraw_all_rtc();
        rib.withdraw_all_labeled();
        assert!(rib.vpn_llgr_stale_local_tags.is_empty());
        assert!(rib.bgpls_llgr_stale_local_tags.is_empty());
        assert!(rib.rtc_llgr_stale_local_tags.is_empty());
        assert!(rib.labeled_llgr_stale_local_tags.is_empty());
    }

    /// LAN-335 slab-storage leak gate: withdraw must free the route's slab
    /// slot and re-insert must reuse it, so sustained insert/withdraw churn
    /// keeps the slot vector at the steady-state size instead of growing
    /// without bound.
    #[test]
    fn withdraw_reinsert_churn_reuses_slab_slots() {
        let mut rib = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        let prefixes: Vec<Ipv4Prefix> = (0..100u8)
            .map(|i| Ipv4Prefix::new(Ipv4Addr::new(10, 1, i, 0), 24))
            .collect();

        for cycle in 0..5 {
            for p in &prefixes {
                rib.insert(make_route(*p, Ipv4Addr::new(192, 0, 2, 1)));
            }
            assert_eq!(rib.len(), prefixes.len(), "cycle {cycle}");
            assert_eq!(
                rib.routes.slot_count(),
                prefixes.len(),
                "cycle {cycle}: churn must reuse freed slots, not grow the slab"
            );
            for p in &prefixes {
                assert!(rib.withdraw(&Prefix::V4(*p), 0), "cycle {cycle}");
            }
            assert!(rib.is_empty(), "cycle {cycle}");
        }
    }

    /// VPN and labeled storage against a shadow map of `(key, path_id)` to
    /// the route's observable state. After every step of a random sequence
    /// of the writes the manager performs (insert, replace with path-ID
    /// reuse, withdraw, GR mark, clears, sweeps, LLGR promotion, whole-table
    /// withdrawal and peer clear), every lookup, per-key iteration, length,
    /// full iteration and stale count must equal the model. Keys are filled
    /// past the path index's vector tier, so the ordered-tree tier and its
    /// demotion are exercised too.
    macro_rules! storage_model {
        (
            $module:ident,
            route: $route:ty,
            build: $build:expr,
            safi: $safi:expr,
            insert: $insert:ident,
            withdraw: $withdraw:ident,
            get: $get:ident,
            iter_key: $iter_key:ident,
            iter: $iter:ident,
            len: $len:ident,
            mark: $mark:ident,
            clear_stale: $clear_stale:ident,
            clear_llgr: $clear_llgr:ident,
            sweep_family: $sweep_family:ident,
            sweep_llgr_family: $sweep_llgr_family:ident,
            sweep_all: $sweep_all:ident,
            sweep_llgr_all: $sweep_llgr_all:ident,
            promote: $promote:ident,
            withdraw_all: $withdraw_all:ident $(,)?
        ) => {
            mod $module {
                use std::collections::{BTreeMap, HashSet};

                use proptest::prelude::*;
                use rustbgpd_wire::COMMUNITY_NO_LLGR;

                use super::*;

                /// `(IPv6, key, path ID)`.
                type Id = (bool, u8, u32);

                #[derive(Debug, Clone, Copy, PartialEq, Eq)]
                struct State {
                    stale: bool,
                    llgr: bool,
                    local_pref: u32,
                    no_llgr: bool,
                    /// `LLGR_STALE` added by promotion.
                    community: bool,
                }

                #[derive(Debug, Clone)]
                enum Op {
                    Insert { id: Id, stale: u8, local_pref: u32, no_llgr: bool },
                    /// Insert path IDs `0..count` of one key.
                    Fill { v6: bool, key: u8, count: u32, local_pref: u32 },
                    Withdraw(Id),
                    /// Withdraw path IDs `0..count` of one key.
                    Drain { v6: bool, key: u8, count: u32 },
                    Mark(bool),
                    ClearStale(bool),
                    ClearLlgr(bool),
                    SweepFamily(bool),
                    SweepLlgrFamily(bool),
                    SweepAll,
                    SweepLlgrAll,
                    Promote(bool),
                    WithdrawAll,
                    Clear,
                }

                fn id() -> impl Strategy<Value = Id> {
                    (any::<bool>(), 0u8..3, 0u32..24)
                }

                fn op() -> impl Strategy<Value = Op> {
                    let stale = prop_oneof![6 => Just(0u8), 1 => Just(1), 1 => Just(2)];
                    prop_oneof![
                        10 => (id(), stale, 1u32..4, any::<bool>()).prop_map(
                            |(id, stale, local_pref, no_llgr)| Op::Insert { id, stale, local_pref, no_llgr }
                        ),
                        2 => (any::<bool>(), 0u8..3, 1u32..24, 1u32..4).prop_map(
                            |(v6, key, count, local_pref)| Op::Fill { v6, key, count, local_pref }
                        ),
                        5 => id().prop_map(Op::Withdraw),
                        2 => (any::<bool>(), 0u8..3, 1u32..24)
                            .prop_map(|(v6, key, count)| Op::Drain { v6, key, count }),
                        2 => any::<bool>().prop_map(Op::Mark),
                        1 => any::<bool>().prop_map(Op::ClearStale),
                        1 => any::<bool>().prop_map(Op::ClearLlgr),
                        1 => any::<bool>().prop_map(Op::SweepFamily),
                        1 => any::<bool>().prop_map(Op::SweepLlgrFamily),
                        1 => Just(Op::SweepAll),
                        1 => Just(Op::SweepLlgrAll),
                        2 => any::<bool>().prop_map(Op::Promote),
                        1 => Just(Op::WithdrawAll),
                        1 => Just(Op::Clear),
                    ]
                }

                fn family(v6: bool) -> (Afi, Safi) {
                    (if v6 { Afi::Ipv6 } else { Afi::Ipv4 }, $safi)
                }

                fn route((v6, key, path_id): Id, state: State) -> $route {
                    let build: fn(bool, u8, u32) -> $route = $build;
                    let mut route = build(v6, key, state.local_pref);
                    route.path_id = path_id;
                    let mut attrs = vec![
                        PathAttribute::Origin(Origin::Igp),
                        PathAttribute::LocalPref(state.local_pref),
                    ];
                    if state.no_llgr {
                        attrs.push(PathAttribute::Communities(vec![COMMUNITY_NO_LLGR]));
                    }
                    route.attributes = AttrSet::new(attrs);
                    route.is_stale = state.stale;
                    route.set_llgr_stale(state.llgr);
                    route
                }

                type View = (
                    <$route as KeyedRoute>::Key,
                    bool,
                    bool,
                    Option<u32>,
                    bool,
                );

                fn view(route: &$route) -> View {
                    (
                        route.key(),
                        route.is_stale,
                        route.is_llgr_stale(),
                        route.local_pref_attr(),
                        route.communities().contains(&COMMUNITY_LLGR_STALE),
                    )
                }

                fn expected(id: Id, state: State) -> View {
                    let mut route = route(id, state);
                    if state.community {
                        AttrSet::edit(&mut route.attributes, add_llgr_stale_community);
                    }
                    view(&route)
                }

                fn insert(rib: &mut AdjRibIn, model: &mut BTreeMap<Id, State>, id: Id, state: State) {
                    let replaced = rib.$insert(route(id, state));
                    assert_eq!(replaced, model.insert(id, state).is_some(), "insert {id:?}");
                }

                fn withdraw(rib: &mut AdjRibIn, model: &mut BTreeMap<Id, State>, id: Id) {
                    let key = route(id, State {
                        stale: false,
                        llgr: false,
                        local_pref: 1,
                        no_llgr: false,
                        community: false,
                    })
                    .key();
                    assert_eq!(rib.$withdraw(&key), model.remove(&id).is_some(), "withdraw {id:?}");
                }

                #[expect(clippy::too_many_lines, reason = "one arm per storage write")]
                fn apply(
                    rib: &mut AdjRibIn,
                    model: &mut BTreeMap<Id, State>,
                    intern: &mut crate::attr_intern::AttrInternTable,
                    op: &Op,
                ) {
                    let fresh = |local_pref, stale: u8, no_llgr| State {
                        stale: stale == 1,
                        llgr: stale == 2,
                        local_pref,
                        no_llgr,
                        community: false,
                    };
                    let in_family = |v6: bool| move |id: &Id| id.0 == v6;
                    match *op {
                        Op::Insert { id, stale, local_pref, no_llgr } => {
                            insert(rib, model, id, fresh(local_pref, stale, no_llgr));
                        }
                        Op::Fill { v6, key, count, local_pref } => {
                            for path_id in 0..count {
                                insert(rib, model, (v6, key, path_id), fresh(local_pref, 0, false));
                            }
                        }
                        Op::Withdraw(id) => withdraw(rib, model, id),
                        Op::Drain { v6, key, count } => {
                            for path_id in 0..count {
                                withdraw(rib, model, (v6, key, path_id));
                            }
                        }
                        Op::Mark(v6) => {
                            let deleted: HashSet<_> = rib.$mark(family(v6)).into_iter().collect();
                            let mut expected = HashSet::new();
                            model.retain(|id, state| {
                                if !in_family(v6)(id) {
                                    return true;
                                }
                                if state.stale {
                                    expected.insert(route(*id, *state).key());
                                    return false;
                                }
                                if !state.llgr {
                                    state.stale = true;
                                }
                                true
                            });
                            assert_eq!(deleted, expected, "mark deletes the already GR-stale");
                        }
                        Op::ClearStale(v6) | Op::ClearLlgr(v6) => {
                            let llgr_only = matches!(op, Op::ClearLlgr(_));
                            if llgr_only {
                                rib.$clear_llgr(family(v6));
                            } else {
                                rib.$clear_stale(family(v6));
                            }
                            for (_, state) in model.iter_mut().filter(|(id, _)| in_family(v6)(id)) {
                                if !llgr_only {
                                    state.stale = false;
                                }
                                state.llgr = false;
                                state.community = false;
                            }
                        }
                        Op::SweepFamily(v6) | Op::SweepLlgrFamily(v6) => {
                            let llgr = matches!(op, Op::SweepLlgrFamily(_));
                            let swept = if llgr {
                                rib.$sweep_llgr_family(family(v6))
                            } else {
                                rib.$sweep_family(family(v6))
                            };
                            let before = model.len();
                            model.retain(|id, state| {
                                !(in_family(v6)(id) && if llgr { state.llgr } else { state.stale })
                            });
                            assert_eq!(swept.len(), before - model.len());
                        }
                        Op::SweepAll => {
                            rib.$sweep_all();
                            model.retain(|_, state| !state.stale);
                        }
                        Op::SweepLlgrAll => {
                            rib.$sweep_llgr_all();
                            model.retain(|_, state| !state.llgr);
                        }
                        Op::Promote(v6) => {
                            rib.$promote(family(v6), intern);
                            model.retain(|id, state| {
                                if !(in_family(v6)(id) && state.stale) {
                                    return true;
                                }
                                if state.no_llgr {
                                    return false;
                                }
                                state.stale = false;
                                state.llgr = true;
                                state.community = true;
                                true
                            });
                        }
                        Op::WithdrawAll => {
                            let keys: HashSet<_> = rib.$withdraw_all().into_iter().collect();
                            let expected: HashSet<_> =
                                model.iter().map(|(id, state)| route(*id, *state).key()).collect();
                            assert_eq!(keys, expected);
                            model.clear();
                        }
                        Op::Clear => {
                            rib.clear();
                            model.clear();
                        }
                    }
                }

                fn check(rib: &AdjRibIn, model: &BTreeMap<Id, State>) {
                    for v6 in [false, true] {
                        for key in 0..3 {
                            for path_id in 0..24 {
                                let id = (v6, key, path_id);
                                let probe = State {
                                    stale: false,
                                    llgr: false,
                                    local_pref: 1,
                                    no_llgr: false,
                                    community: false,
                                };
                                assert_eq!(
                                    rib.$get(&route(id, probe).key()).map(view),
                                    model.get(&id).map(|state| expected(id, *state)),
                                    "get {id:?}"
                                );
                            }
                            let nlri = route((v6, key, 0), State {
                                stale: false,
                                llgr: false,
                                local_pref: 1,
                                no_llgr: false,
                                community: false,
                            })
                            .nlri
                            .key();
                            let paths: Vec<_> = rib.$iter_key(&nlri).map(view).collect();
                            let wanted: Vec<_> = model
                                .range((v6, key, 0)..=(v6, key, u32::MAX))
                                .map(|(id, state)| expected(*id, *state))
                                .collect();
                            assert_eq!(paths, wanted, "per-key paths in path-ID order");
                        }
                    }
                    assert_eq!(rib.$len(), model.len());
                    let all: HashSet<_> = rib.$iter().map(view).collect();
                    assert_eq!(rib.$iter().count(), model.len());
                    let wanted: HashSet<_> =
                        model.iter().map(|(id, state)| expected(*id, *state)).collect();
                    assert_eq!(all, wanted);
                    for v6 in [false, true] {
                        let in_family = model.iter().filter(|(id, _)| id.0 == v6);
                        let stale = in_family.clone().filter(|(_, s)| s.stale).count();
                        let llgr = in_family.filter(|(_, s)| !s.stale && s.llgr).count();
                        assert_eq!(rib.retained_family_len(family(v6), false), stale);
                        assert_eq!(rib.retained_family_len(family(v6), true), llgr);
                    }
                    assert_eq!(
                        rib.maintained_stale_route_counts(),
                        rib.scanned_stale_route_counts()
                    );
                }

                proptest! {
                    #![proptest_config(ProptestConfig::with_cases(256))]

                    #[test]
                    fn storage_matches_a_shadow_map_after_every_step(
                        ops in proptest::collection::vec(op(), 1..60),
                    ) {
                        let mut rib = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
                        let mut model = BTreeMap::new();
                        let mut intern = crate::attr_intern::AttrInternTable::new();
                        for op in &ops {
                            apply(&mut rib, &mut model, &mut intern, op);
                            check(&rib, &model);
                        }
                    }
                }
            }
        };
    }

    /// The route identity a model test reads back.
    trait KeyedRoute {
        type Key: std::hash::Hash + Eq + std::fmt::Debug;
    }

    impl KeyedRoute for VpnRibRoute {
        type Key = VpnRibRouteKey;
    }

    impl KeyedRoute for LabeledRibRoute {
        type Key = LabeledRibRouteKey;
    }

    storage_model!(
        vpn_storage_model,
        route: VpnRibRoute,
        build: |v6, key, label| {
            let nlri = if v6 {
                vpn_nlri_v6(u16::from(key), 48, label)
            } else {
                vpn_nlri([10, key, 0, 0], 16, label)
            };
            make_vpn_route(nlri, 1)
        },
        safi: Safi::MplsVpn,
        insert: insert_vpn,
        withdraw: withdraw_vpn,
        get: get_vpn,
        iter_key: iter_vpn_for_nlri,
        iter: iter_vpn,
        len: vpn_len,
        mark: mark_stale_vpn,
        clear_stale: clear_stale_vpn,
        clear_llgr: clear_llgr_stale_vpn,
        sweep_family: sweep_stale_family_vpn,
        sweep_llgr_family: sweep_llgr_stale_family_vpn,
        sweep_all: sweep_stale_vpn,
        sweep_llgr_all: sweep_llgr_stale_vpn,
        promote: promote_to_llgr_stale_vpn,
        withdraw_all: withdraw_all_vpn,
    );

    storage_model!(
        labeled_storage_model,
        route: LabeledRibRoute,
        build: |v6, key, label| {
            let nlri = if v6 {
                labeled_nlri_v6(u16::from(key), 48, label)
            } else {
                labeled_nlri([10, key, 0, 0], 16, label)
            };
            make_labeled_route(nlri, 1)
        },
        safi: Safi::LabeledUnicast,
        insert: insert_labeled,
        withdraw: withdraw_labeled,
        get: get_labeled,
        iter_key: iter_labeled_for_prefix,
        iter: iter_labeled,
        len: labeled_len,
        mark: mark_stale_labeled,
        clear_stale: clear_stale_labeled,
        clear_llgr: clear_llgr_stale_labeled,
        sweep_family: sweep_stale_family_labeled,
        sweep_llgr_family: sweep_llgr_stale_family_labeled,
        sweep_all: sweep_stale_labeled,
        sweep_llgr_all: sweep_llgr_stale_labeled,
        promote: promote_to_llgr_stale_labeled,
        withdraw_all: withdraw_all_labeled,
    );

    /// The VPN and labeled analog of
    /// `withdraw_reinsert_churn_reuses_slab_slots`, with several Add-Path IDs
    /// per key.
    #[test]
    fn vpn_and_labeled_withdraw_reinsert_churn_reuses_slab_slots() {
        let mut rib = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        let routes: Vec<(VpnRibRoute, LabeledRibRoute)> = (0..100u8)
            .flat_map(|i| {
                (0..4).map(move |path_id| {
                    let mut vpn = make_vpn_route(vpn_nlri([10, 1, i, 0], 24, 100), 1);
                    let mut labeled = make_labeled_route(labeled_nlri([10, 1, i, 0], 24, 100), 1);
                    vpn.path_id = path_id;
                    labeled.path_id = path_id;
                    (vpn, labeled)
                })
            })
            .collect();
        for cycle in 0..5 {
            for (vpn, labeled) in &routes {
                assert!(!rib.insert_vpn(vpn.clone()), "cycle {cycle}");
                assert!(!rib.insert_labeled(labeled.clone()), "cycle {cycle}");
            }
            assert_eq!(rib.vpn_len(), routes.len(), "cycle {cycle}");
            assert_eq!(rib.labeled_len(), routes.len(), "cycle {cycle}");
            assert_eq!(
                [
                    rib.vpn_routes.routes.slot_count(),
                    rib.labeled_routes.routes.slot_count()
                ],
                [routes.len(); 2],
                "cycle {cycle}: churn must reuse freed slots, not grow the slabs"
            );
            for (vpn, labeled) in &routes {
                assert!(rib.withdraw_vpn(&vpn.key()), "cycle {cycle}");
                assert!(rib.withdraw_labeled(&labeled.key()), "cycle {cycle}");
            }
            assert_eq!(rib.vpn_len() + rib.labeled_len(), 0, "cycle {cycle}");
            assert!(
                rib.vpn_zero.is_empty() && rib.vpn_routes.index.is_empty(),
                "cycle {cycle}"
            );
            assert!(rib.labeled_routes.index.is_empty(), "cycle {cycle}");
        }
    }

    /// A full VPN table grows its slab one segment at a time: no insert
    /// copies the stored routes.
    #[test]
    fn vpn_slab_grows_at_most_one_segment_per_insert() {
        let mut route = make_vpn_route(vpn_nlri([10, 0, 0, 0], 32, 100), 1);
        crate::fast_hash::assert_growth_bounded_by(
            "Adj-RIB-In VPN slab",
            &mut AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))),
            |rib, i| {
                route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0a00_0000 + i), 32).unwrap();
                rib.insert_vpn(route.clone());
            },
            |rib| rib.vpn_routes.routes.capacity(),
            3 * crate::slab::SEGMENT,
            crate::slab::SEGMENT,
        );
    }

    /// A full labeled table grows its slab one segment at a time.
    #[test]
    fn labeled_slab_grows_at_most_one_segment_per_insert() {
        crate::fast_hash::assert_growth_bounded_by(
            "Adj-RIB-In labeled slab",
            &mut AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))),
            |rib, i| {
                let addr = (0x0a00_0000 + i).to_be_bytes();
                rib.insert_labeled(make_labeled_route(labeled_nlri(addr, 32, 100), 1));
            },
            |rib| rib.labeled_routes.routes.capacity(),
            3 * crate::slab::SEGMENT,
            crate::slab::SEGMENT,
        );
    }

    /// Detached retirement brackets every VPN and labeled slot, vacancies
    /// included, and every crowded index entry.
    #[test]
    fn vpn_and_labeled_slab_retirement_checkpoints_every_slot() {
        let mut rib = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        for path_id in 0..64 {
            let (_, vpn, labeled) = crowded_path_routes(path_id);
            rib.insert_vpn(vpn);
            rib.insert_labeled(labeled);
        }
        for path_id in (0..64).step_by(2) {
            let (_, vpn, labeled) = crowded_path_routes(path_id);
            assert!(rib.withdraw_vpn(&vpn.key()));
            assert!(rib.withdraw_labeled(&labeled.key()));
        }
        assert_eq!(rib.vpn_routes.routes.slot_count(), 64);
        assert_eq!(rib.labeled_routes.routes.slot_count(), 64);
        let mut empty = 0;
        AdjRibIn::new(rib.peer()).retire_with(&mut || empty += 1);
        let mut visits = 0;
        rib.retire_with(&mut || visits += 1);
        assert!(
            visits >= empty + 2 * (2 * 64 + 32),
            "every slot and crowded index entry must checkpoint: {visits}"
        );
    }

    /// Maintained stale counters equal a full scan after every step of a
    /// random sequence of the GR/LLGR mutations the manager performs (mark
    /// at GR entry, re-advertise, withdraw, End-of-RIB clears and sweeps,
    /// the GR and LLGR timer sweeps, LLGR promotion with `NO_LLGR` removal,
    /// non-GR family pruning, whole-table and peer clears) across every
    /// family table.
    mod stale_counter_consistency {
        use proptest::prelude::*;
        use rustbgpd_wire::COMMUNITY_NO_LLGR;

        use super::*;

        /// Every family the daemon can be configured for, so a family added
        /// later cannot be left out of the sequence (its table arm below
        /// must exist, or the test panics).
        fn family_at(index: usize) -> (Afi, Safi) {
            let (_, afi, safi) = rustbgpd_wire::CONFIGURED_FAMILIES[index];
            (afi, safi)
        }

        #[test]
        fn detached_retirement_visits_all_family_storage_and_owned_tags() {
            let peer = PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 1).into());
            let mut empty_visits = 0;
            AdjRibIn::new(peer).retire_with(&mut || empty_visits += 1);
            for family in 0..rustbgpd_wire::CONFIGURED_FAMILIES.len() {
                let mut rib = AdjRibIn::new(peer);
                for key in 0..16 {
                    insert_or_withdraw(&mut rib, family, key, Some((1, false)));
                }
                let mut intern = crate::attr_intern::AttrInternTable::new();
                apply(&mut rib, &mut intern, &Op::Promote(family));
                assert_eq!(rib.retained_stale_count(), 16);
                let map_rows = rib.flowspec_len()
                    + rib.evpn_len()
                    + rib.bgpls_len()
                    + rib.vpn_len()
                    + rib.labeled_len()
                    + rib.rtc_len();
                let indexes = rib.vpn_zero.len()
                    + rib.vpn_routes.index.len()
                    + rib.labeled_routes.index.len();
                let owned_tags = if std::mem::needs_drop::<FlowSpecRouteKey>() {
                    rib.flowspec_llgr_stale_local_tags.len()
                } else {
                    0
                } + if std::mem::needs_drop::<BgpLsRouteKey>() {
                    rib.bgpls_llgr_stale_local_tags.len()
                } else {
                    0
                };
                let prefixes =
                    rib.prefix_index.family_len(Afi::Ipv4) + rib.prefix_index.family_len(Afi::Ipv6);
                let required = empty_visits
                    + 2 * (rib.routes.slot_count() + map_rows + indexes)
                    + 3 * prefixes
                    + owned_tags;
                let mut visits = 0;
                rib.retire_with(&mut || visits += 1);
                assert!(
                    visits >= required,
                    "family {:?} must retire route/index entries and owned tags between checkpoints: {visits} < {required}",
                    family_at(family)
                );
            }
        }

        #[derive(Debug, Clone)]
        enum Op {
            /// Announce (or re-advertise) one route of `family_at(family)`;
            /// `flags` 1 and 2 insert it already GR- or LLGR-stale.
            Insert {
                family: usize,
                key: u8,
                flags: u8,
                no_llgr: bool,
            },
            Withdraw {
                family: usize,
                key: u8,
            },
            Mark(usize),
            Promote(usize),
            ClearStale(usize),
            ClearLlgr(usize),
            FinishGrUnicast(usize),
            SweepStaleFamily(usize),
            SweepLlgrFamily(usize),
            SweepStaleAll,
            SweepLlgrAll,
            WithdrawFamiliesExcept(usize),
            WithdrawAll(usize),
            FlipFlagsThroughAccountedMutation,
            Clear,
        }

        fn op() -> impl Strategy<Value = Op> {
            let family = 0..rustbgpd_wire::CONFIGURED_FAMILIES.len();
            let flags = prop_oneof![6 => Just(0u8), 1 => Just(1), 1 => Just(2)];
            prop_oneof![
                8 => (family.clone(), 0u8..4, flags, any::<bool>()).prop_map(
                    |(family, key, flags, no_llgr)| Op::Insert { family, key, flags, no_llgr }
                ),
                3 => (family.clone(), 0u8..4).prop_map(|(family, key)| Op::Withdraw { family, key }),
                3 => family.clone().prop_map(Op::Mark),
                2 => family.clone().prop_map(Op::Promote),
                1 => family.clone().prop_map(Op::ClearStale),
                1 => family.clone().prop_map(Op::ClearLlgr),
                1 => family.clone().prop_map(Op::FinishGrUnicast),
                1 => family.clone().prop_map(Op::SweepStaleFamily),
                1 => family.clone().prop_map(Op::SweepLlgrFamily),
                1 => Just(Op::SweepStaleAll),
                1 => Just(Op::SweepLlgrAll),
                1 => family.clone().prop_map(Op::WithdrawFamiliesExcept),
                1 => family.prop_map(Op::WithdrawAll),
                1 => Just(Op::FlipFlagsThroughAccountedMutation),
                1 => Just(Op::Clear),
            ]
        }

        fn attrs(no_llgr: bool) -> Vec<PathAttribute> {
            let mut attrs = vec![PathAttribute::Origin(Origin::Igp)];
            if no_llgr {
                attrs.push(PathAttribute::Communities(vec![COMMUNITY_NO_LLGR]));
            }
            attrs
        }

        /// Insert one route of `family_at(family)` with `insert = Some((flags,
        /// no_llgr))`, or withdraw it with `None`.
        #[expect(
            clippy::too_many_lines,
            reason = "one insert/withdraw arm per family table"
        )]
        fn insert_or_withdraw(
            rib: &mut AdjRibIn,
            family: usize,
            key: u8,
            insert: Option<(u8, bool)>,
        ) {
            let (stale, llgr) =
                insert.map_or((false, false), |(flags, _)| (flags == 1, flags == 2));
            let no_llgr = insert.is_some_and(|(_, no_llgr)| no_llgr);
            let attr_set = AttrSet::new(attrs(no_llgr));
            match family_at(family) {
                (afi, Safi::Unicast) => {
                    let mut route = if afi == Afi::Ipv4 {
                        make_route(
                            Ipv4Prefix::new(Ipv4Addr::new(10, key, 0, 0), 16),
                            Ipv4Addr::new(10, 0, 0, 1),
                        )
                    } else {
                        make_v6_route(
                            Ipv6Prefix::new(
                                Ipv6Addr::new(0x2001, 0xdb8, u16::from(key), 0, 0, 0, 0, 0),
                                48,
                            ),
                            "2001:db8::1".parse().unwrap(),
                        )
                    };
                    if insert.is_none() {
                        rib.withdraw(&route.prefix, 0);
                        return;
                    }
                    route.attributes = attr_set;
                    route.is_stale = stale;
                    route.set_llgr_stale(llgr);
                    rib.insert(route);
                }
                (afi, safi @ (Safi::FlowSpec | Safi::FlowSpecVpn)) => {
                    let mut route = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
                    route.afi = afi;
                    // A VPN rule shares components with the global one; only
                    // the RD tells the keys apart.
                    route.rd =
                        (safi == Safi::FlowSpecVpn).then_some(rustbgpd_wire::RouteDistinguisher([
                            0, 0, 0xfb, 0xf4, 0, 0, 0, 40,
                        ]));
                    route.path_id = u32::from(key);
                    if insert.is_none() {
                        rib.withdraw_flowspec(&route.key());
                        return;
                    }
                    route.attributes = AttrSet::new(attrs(no_llgr));
                    (route.is_stale, route.is_llgr_stale) = (stale, llgr);
                    rib.insert_flowspec(route);
                }
                (_, Safi::Evpn) => {
                    use rustbgpd_wire::{EthernetTagId, EvpnImet, EvpnRoute, RouteDistinguisher};
                    let peer = Ipv4Addr::new(10, 0, 0, 1);
                    let route = EvpnRoute::Imet(EvpnImet {
                        rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
                        ethernet_tag: EthernetTagId(u32::from(key)),
                        originator_ip: IpAddr::V4(peer),
                    });
                    if insert.is_none() {
                        rib.withdraw_evpn(&route.key());
                        return;
                    }
                    rib.insert_evpn(EvpnRibRoute {
                        route,
                        next_hop: IpAddr::V4(peer),
                        link_local_next_hop: None,
                        peer: PeerId::from_addr(IpAddr::V4(peer)),
                        attributes: attr_set,
                        received_at: Instant::now(),
                        origin_type: crate::route::RouteOrigin::Ibgp,
                        peer_router_id: peer,
                        is_stale: stale,
                        is_llgr_stale: llgr,
                    });
                }
                (afi, Safi::MplsVpn) => {
                    let mut nlri = vpn_nlri([10, key, 0, 0], 16, 100);
                    if afi == Afi::Ipv6 {
                        nlri.prefix = VpnPrefix::v6(
                            Ipv6Addr::new(0x2001, 0xdb8, u16::from(key), 0, 0, 0, 0, 0),
                            48,
                        )
                        .unwrap();
                    }
                    let mut route = make_vpn_route(nlri, 1);
                    if insert.is_none() {
                        rib.withdraw_vpn(&route.key());
                        return;
                    }
                    route.attributes = attr_set;
                    route.is_stale = stale;
                    route.set_llgr_stale(llgr);
                    rib.insert_vpn(route);
                }
                (afi, Safi::LabeledUnicast) => {
                    let nlri = if afi == Afi::Ipv4 {
                        labeled_nlri([10, key, 0, 0], 16, 100)
                    } else {
                        labeled_nlri_v6(u16::from(key), 48, 100)
                    };
                    let mut route = make_labeled_route(nlri, 1);
                    if insert.is_none() {
                        rib.withdraw_labeled(&route.key());
                        return;
                    }
                    route.attributes = attr_set;
                    (route.is_stale, route.is_llgr_stale) = (stale, llgr);
                    rib.insert_labeled(route);
                }
                (_, safi @ (Safi::BgpLs | Safi::BgpLsVpn)) => {
                    let mut route = if safi == Safi::BgpLs {
                        make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(key), 1)
                    } else {
                        make_bgpls_route(BgpLsFamily::LinkStateVpn, bgpls_vpn_nlri(key), 1)
                    };
                    if insert.is_none() {
                        rib.withdraw_bgpls(&route.key());
                        return;
                    }
                    route.attributes = attr_set;
                    (route.is_stale, route.is_llgr_stale) = (stale, llgr);
                    rib.insert_bgpls(route);
                }
                (_, Safi::RtConstrain) => {
                    let mut route = make_rtc_route(rtc_nlri(u32::from(key)), 1);
                    if insert.is_none() {
                        rib.withdraw_rtc(&route.key());
                        return;
                    }
                    route.attributes = attr_set;
                    (route.is_stale, route.is_llgr_stale) = (stale, llgr);
                    rib.insert_rtc(route);
                }
                other => unreachable!("no table for {other:?}"),
            }
        }

        /// Family-scoped helpers run for every table, as the manager calls
        /// them: each is a no-op for a family it does not hold.
        #[expect(
            clippy::too_many_lines,
            reason = "one arm per GR/LLGR mutation, each across every table"
        )]
        fn apply(rib: &mut AdjRibIn, intern: &mut crate::attr_intern::AttrInternTable, op: &Op) {
            match *op {
                Op::Insert {
                    family,
                    key,
                    flags,
                    no_llgr,
                } => insert_or_withdraw(rib, family, key, Some((flags, no_llgr))),
                Op::Withdraw { family, key } => insert_or_withdraw(rib, family, key, None),
                Op::Mark(f) => {
                    let family = family_at(f);
                    rib.mark_stale(family);
                    rib.mark_stale_flowspec(family);
                    rib.mark_stale_evpn(family);
                    rib.mark_stale_vpn(family);
                    rib.mark_stale_labeled(family);
                    rib.mark_stale_bgpls(family);
                    rib.mark_stale_rtc(family);
                }
                Op::Promote(f) => {
                    let family = family_at(f);
                    rib.promote_to_llgr_stale(family, intern);
                    rib.promote_to_llgr_stale_flowspec(family, intern);
                    rib.promote_to_llgr_stale_evpn(family, intern);
                    rib.promote_to_llgr_stale_vpn(family, intern);
                    rib.promote_to_llgr_stale_labeled(family, intern);
                    rib.promote_to_llgr_stale_bgpls(family, intern);
                    rib.promote_to_llgr_stale_rtc(family, intern);
                }
                Op::ClearStale(f) => {
                    let family = family_at(f);
                    rib.clear_stale(family);
                    rib.clear_stale_flowspec(family);
                    rib.clear_stale_evpn(family);
                    rib.clear_stale_vpn(family);
                    rib.clear_stale_labeled(family);
                    rib.clear_stale_bgpls(family);
                    rib.clear_stale_rtc(family);
                }
                Op::ClearLlgr(f) => {
                    let family = family_at(f);
                    rib.clear_llgr_stale(family);
                    rib.clear_llgr_stale_flowspec(family, intern);
                    rib.clear_llgr_stale_evpn(family);
                    rib.clear_llgr_stale_vpn(family);
                    rib.clear_llgr_stale_labeled(family);
                    rib.clear_llgr_stale_bgpls(family);
                    rib.clear_llgr_stale_rtc(family);
                }
                Op::FinishGrUnicast(f) => {
                    rib.finish_gr_family(family_at(f));
                }
                Op::SweepStaleFamily(f) => {
                    let family = family_at(f);
                    rib.sweep_stale_family(family);
                    rib.sweep_stale_flowspec_family(family);
                    rib.sweep_stale_family_evpn(family);
                    rib.sweep_stale_family_vpn(family);
                    rib.sweep_stale_family_labeled(family);
                    rib.sweep_stale_family_bgpls(family);
                    rib.sweep_stale_family_rtc(family);
                }
                Op::SweepLlgrFamily(f) => {
                    let family = family_at(f);
                    rib.sweep_llgr_stale_family(family);
                    rib.sweep_llgr_stale_flowspec_family(family);
                    rib.sweep_llgr_stale_family_evpn(family);
                    rib.sweep_llgr_stale_family_vpn(family);
                    rib.sweep_llgr_stale_family_labeled(family);
                    rib.sweep_llgr_stale_family_bgpls(family);
                    rib.sweep_llgr_stale_family_rtc(family);
                }
                Op::SweepStaleAll => {
                    rib.sweep_stale();
                    rib.sweep_stale_flowspec();
                    rib.sweep_stale_evpn();
                    rib.sweep_stale_vpn();
                    rib.sweep_stale_labeled();
                    rib.sweep_stale_bgpls();
                    rib.sweep_stale_rtc();
                }
                Op::SweepLlgrAll => {
                    rib.sweep_llgr_stale();
                    rib.sweep_llgr_stale_flowspec();
                    rib.sweep_llgr_stale_evpn();
                    rib.sweep_llgr_stale_vpn();
                    rib.sweep_llgr_stale_labeled();
                    rib.sweep_llgr_stale_bgpls();
                    rib.sweep_llgr_stale_rtc();
                }
                Op::WithdrawFamiliesExcept(f) => {
                    rib.withdraw_families_except(&[family_at(f)]);
                }
                Op::WithdrawAll(f) => match family_at(f).1 {
                    Safi::FlowSpec | Safi::FlowSpecVpn => rib.clear_flowspec(),
                    Safi::MplsVpn => drop(rib.withdraw_all_vpn()),
                    Safi::LabeledUnicast => drop(rib.withdraw_all_labeled()),
                    Safi::BgpLs | Safi::BgpLsVpn => drop(rib.withdraw_all_bgpls()),
                    Safi::RtConstrain => drop(rib.withdraw_all_rtc()),
                    _ => {}
                },
                Op::FlipFlagsThroughAccountedMutation => {
                    rib.for_each_route_mut_accounting_rpki(|route| {
                        route.is_stale = !route.is_stale;
                    });
                }
                Op::Clear => rib.clear(),
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(512))]

            #[test]
            fn maintained_stale_counters_match_a_scan_after_every_step(
                ops in proptest::collection::vec(op(), 1..80),
            ) {
                let mut rib = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
                let mut intern = crate::attr_intern::AttrInternTable::new();
                for (step, op) in ops.iter().enumerate() {
                    apply(&mut rib, &mut intern, op);
                    let mut flows = [[0_usize; 2]; 2];
                    for row in rib.iter_flowspec() {
                        flows[usize::from(row.rd.is_some())][usize::from(row.afi == Afi::Ipv6)] += 1;
                    }
                    prop_assert_eq!(rib.flowspec_family_lens(), flows, "step {} {:?}", step, op);
                    let scanned = rib.scanned_stale_route_counts();
                    prop_assert_eq!(
                        rib.maintained_stale_route_counts(),
                        scanned.clone(),
                        "step {} {:?}",
                        step,
                        op
                    );
                    prop_assert_eq!(
                        rib.retained_stale_count(),
                        scanned.iter().map(|(_, counts)| counts.total()).sum::<u64>()
                    );
                }
            }
        }
    }

    #[test]
    fn promote_prefix_to_llgr_stale_drops_no_llgr_and_keeps_ordinary() {
        let peer = PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 1).into());
        let mut rib = AdjRibIn::new(peer);
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
        let key = Prefix::V4(prefix);
        let ordinary = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        let mut no_llgr = make_route(prefix, Ipv4Addr::new(10, 0, 0, 1));
        no_llgr.path_id = 1;
        no_llgr.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_NO_LLGR,
        ])]);
        rib.insert(ordinary);
        rib.insert(no_llgr);
        rib.mark_stale((Afi::Ipv4, Safi::Unicast));
        let mut intern = crate::attr_intern::AttrInternTable::new();
        assert!(rib.promote_prefix_to_llgr_stale(&key, &mut intern, &mut |_| {}, &mut || {}));
        let ordinary = rib.get(&key, 0).expect("ordinary route must be promoted");
        assert!(ordinary.status.is_llgr_stale());
        assert!(!ordinary.is_stale);
        assert!(rib.get(&key, 1).is_none(), "NO_LLGR route must be removed");
    }
}
