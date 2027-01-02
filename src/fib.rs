//! Pure ADR-0061 general unicast FIB projection and diff model.
//!
//! This module intentionally keeps policy and ownership decisions separate from
//! Linux netlink I/O. It translates configured `[[fib_tables]]` plus Loc-RIB
//! best routes into desired kernel route intent, then compares that intent with
//! daemon-owned and observed kernel state. The runtime actor consumes the same
//! `FibPlan` shape without deciding ownership or foreign-route policy inline.

#![allow(
    dead_code,
    reason = "ADR-0061 keeps the pure FIB model usable from focused tests and runtime code"
)]

use rustbgpd_policy::{PolicyAction, PolicyChain, RouteContext, RouteFamily, RouteType};
use rustbgpd_rib::route::AspaContextId;
use rustbgpd_rib::{FibInstallCandidate, FibInstallNextHop, PeerId, Route, RouteOrigin};
use rustbgpd_wire::AspaValidationContext;
use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering as AtomicOrdering};
use std::time::Duration;

use crate::config::{FibTableConfig, MAIN_TABLE};
use crate::fib_common::{prefix_and_nexthop_same_family, table_allows_prefix};

#[cfg(test)]
pub(crate) mod test_probes {
    use std::cell::Cell;

    thread_local! {
        pub(crate) static HELD_OPS: Cell<usize> = const { Cell::new(0) };
        static PEAK_HELD_DROPS: Cell<usize> = const { Cell::new(0) };
        static LIVE_BUILDER_DROPS: Cell<usize> = const { Cell::new(0) };
        static PEAK_EXACT_PRESENT: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn reset() {
        PEAK_HELD_DROPS.with(|p| p.set(0));
        LIVE_BUILDER_DROPS.with(|l| l.set(0));
        PEAK_EXACT_PRESENT.with(|p| p.set(0));
    }

    pub(crate) fn record_held(count: usize) {
        PEAK_HELD_DROPS.with(|p| p.set(p.get().max(count)));
    }

    pub(crate) fn record_builder_push() {
        LIVE_BUILDER_DROPS.with(|l| {
            let live = l.get() + 1;
            l.set(live);
            record_held(live);
        });
    }

    pub(crate) fn record_builder_drain(count: usize) {
        LIVE_BUILDER_DROPS.with(|l| l.set(l.get().saturating_sub(count)));
    }

    pub(crate) fn record_exact_present(count: usize) {
        PEAK_EXACT_PRESENT.with(|p| p.set(p.get().max(count)));
    }

    pub(crate) fn peak_held() -> usize {
        PEAK_HELD_DROPS.with(Cell::get)
    }

    pub(crate) fn peak_exact_present() -> usize {
        PEAK_EXACT_PRESENT.with(Cell::get)
    }
}

pub(crate) const MAX_SAMPLED_DROPS_PER_TABLE_REASON: usize = 128;

/// Projection filter rejection kinds bounded to the first
/// [`MAX_SAMPLED_DROPS_PER_TABLE_REASON`] rows per `(table, reason)` in the
/// ordered RIB page walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FibFilterDropKind {
    PeerNotAllowed,
    PolicyDenied,
    DefaultRouteNotAllowed,
    NextHopFamilyUnsupported,
    LinkLocalNextHopScopeMissing,
    NextHopUnspecified,
}

impl FibFilterDropKind {
    pub(crate) const fn reason_label(self) -> &'static str {
        match self {
            Self::PeerNotAllowed => "peer_not_allowed",
            Self::PolicyDenied => "policy_denied",
            Self::DefaultRouteNotAllowed => "default_route_not_allowed",
            Self::NextHopFamilyUnsupported => "next_hop_family_unsupported",
            Self::LinkLocalNextHopScopeMissing => "link_local_next_hop_scope_missing",
            Self::NextHopUnspecified => "next_hop_unspecified",
        }
    }
}

/// Per-`(table, reason)` sampling summary attached to filter-rejection examples.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FibDropSampling {
    pub sampled_rows: u64,
    pub suppressed_rows: u64,
    pub total_rows: u64,
    pub sample_limit: u32,
}

impl FibDropSampling {
    pub(crate) fn new(sampled_count: usize, total_rows: u64) -> Self {
        let sampled_rows = u64::try_from(sampled_count).unwrap_or(u64::MAX);
        Self {
            sampled_rows,
            suppressed_rows: total_rows.saturating_sub(sampled_rows),
            total_rows,
            sample_limit: u32::try_from(MAX_SAMPLED_DROPS_PER_TABLE_REASON)
                .expect("MAX_SAMPLED_DROPS_PER_TABLE_REASON (128) fits u32"),
        }
    }
}

/// Desired general unicast FIB state derived from config and best routes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FibIntent {
    /// Desired daemon-owned route rows, keyed by table / metric / prefix.
    pub routes: BTreeMap<FibRouteKey, FibRoute>,
    /// Routes suppressed during projection with explicit reasons.
    pub drops: Vec<FibDrop>,
    /// Exact page-walk rejection counts per `(table, reason)` for the
    /// bounded filter rejection reasons.
    pub filter_drop_totals: BTreeMap<(FibTableKey, FibFilterDropKind), u64>,
    /// Tables frozen at their `max_routes` limit. Keep the limit even when
    /// every eligible row is owned and there are no rejection examples.
    pub frozen_tables: BTreeMap<FibTableKey, u32>,
    /// Exact lookup results and frozen-table keys. The ordinary page walk
    /// marks unchanged receipts directly instead of duplicating their keys.
    pub retained_keys: BTreeSet<FibRouteKey>,
    /// With a main table: the neighbors and next hops of this daemon. A BGP
    /// route must not take them away from the host's own route.
    pub protected: BTreeSet<IpAddr>,
}

impl FibIntent {
    fn insert_projected(
        &mut self,
        projected: FibRoute,
        prior: Option<&FibRoute>,
        page_marks: Option<&mut usize>,
    ) {
        let key = projected.key;
        if let Some(row) = prior
            && row.same_owned_row(&projected)
        {
            if let Some(marked) = page_marks {
                *marked += usize::from(row.mark_wanted());
            } else {
                // Exact results replace page marks at merge, not while
                // the exact query is still being assembled.
                self.retained_keys.insert(key);
            }
        } else {
            self.routes.insert(key, projected);
        }
    }

    /// Merge an exact-prefix fallback intent into a page-walk intent.
    ///
    /// `exact_present` holds the prefixes for which the RIB returned a
    /// candidate during the exact pass (one entry per prefix, not per table).
    /// Page entries for those prefixes are cleared across all tables and
    /// replaced by what the exact pass accepted; prefixes absent from
    /// `exact_present` keep their page entries. Counting and examples for the
    /// four filter rejection reasons come only from the page walk; if an
    /// example's key is accepted by the exact pass, that example is removed and
    /// its counter decremented without refilling (accepting a previously
    /// rejected route requires a mid-pass RIB change, which triggers another
    /// reconcile pass).
    ///
    /// Returns every key confirmed by the exact lookup (including keys that
    /// were already present in `routes` or `retained_keys`).
    pub(crate) fn merge_exact(
        &mut self,
        exact: Self,
        exact_present: &BTreeSet<Prefix>,
        owned: &FibOwnedState,
    ) -> BTreeSet<FibRouteKey> {
        #[cfg(test)]
        {
            test_probes::record_held(self.drops.len() + exact.drops.len());
            test_probes::record_exact_present(exact_present.len());
        }
        if !exact_present.is_empty() {
            // A fresher exact answer supersedes the page in *every* table,
            // even where the new route is rejected by a filter.
            for route in owned.routes.values() {
                if route.wanted() && exact_present.contains(&route.key.prefix) {
                    route.clear_wanted();
                }
            }
            self.routes
                .retain(|key, _| !exact_present.contains(&key.prefix));
            self.retained_keys
                .retain(|key| !exact_present.contains(&key.prefix));
        }
        let mut exact_confirmed = BTreeSet::new();
        for key in exact.retained_keys {
            exact_confirmed.insert(key);
            self.retained_keys.insert(key);
        }
        for (key, route) in exact.routes {
            exact_confirmed.insert(key);
            if self.frozen_tables.contains_key(&key.table_key()) {
                self.retained_keys.insert(key);
            } else {
                self.routes.insert(key, route);
            }
        }

        // Drop any page-walk filter-rejection example accepted by exact lookup
        // and decrement its bucket total by one. No refill: accepting a
        // previously rejected route needs a mid-pass route change, which
        // schedules another reconcile pass.
        if !exact_confirmed.is_empty() {
            let mut affected_buckets = BTreeSet::new();
            self.drops.retain(|drop| {
                if let Some((route_key, kind)) = drop.filter_key_and_kind()
                    && exact_confirmed.contains(&route_key)
                {
                    let bucket = (route_key.table_key(), kind);
                    if let Some(total) = self.filter_drop_totals.get_mut(&bucket) {
                        *total = total.saturating_sub(1);
                    }
                    affected_buckets.insert(bucket);
                    return false;
                }
                true
            });
            self.filter_drop_totals.retain(|_, total| *total > 0);
            if !affected_buckets.is_empty() {
                annotate_filter_drops(
                    &mut self.drops,
                    &self.filter_drop_totals,
                    Some(&affected_buckets),
                );
            }
        }
        for drop in exact.drops {
            if let FibDrop::RouteLimitExceeded { key, .. } = &drop
                && self.frozen_tables.contains_key(&key.table_key())
            {
                continue;
            }
            if drop.filter_kind().is_none() {
                self.drops.push(drop);
            }
        }

        for (table_key, limit) in exact.frozen_tables {
            if self.frozen_tables.insert(table_key, limit).is_none() {
                self.finalize_newly_frozen_table(table_key, limit, owned);
            }
        }

        exact_confirmed
    }

    /// The pages and the exact answers can each fit a table that both together
    /// exceed. Changed, retained and unchanged (marked) keys are distinct.
    pub(crate) fn freeze_over_limit(&mut self, tables: &[FibTableConfig], owned: &FibOwnedState) {
        let unchanged = owned.routes.values().filter(|row| row.wanted());
        let eligible = self.routes.keys().chain(&self.retained_keys);
        let slots = FibSlots::after(tables, eligible.chain(unchanged.map(|row| &row.key)));
        for (key, table) in slots.0 {
            if table.occupied > table.limit as usize
                && self.frozen_tables.insert(key, table.limit).is_none()
            {
                self.finalize_newly_frozen_table(key, table.limit, owned);
            }
        }
    }

    fn finalize_newly_frozen_table(
        &mut self,
        table_key: FibTableKey,
        limit: u32,
        owned: &FibOwnedState,
    ) {
        // Exact matches already replaced overlapping page entries. Keep their
        // samples first, then fill remaining slots in page-key order.
        let mut counters = RouteLimitDropCounters {
            sampled: self
                .drops
                .iter()
                .filter(|drop| {
                    matches!(drop,
                        FibDrop::RouteLimitExceeded { key, .. } if key.table_key() == table_key
                    )
                })
                .count(),
            total: self
                .retained_keys
                .iter()
                .filter(|key| key.table_key() == table_key && !owned.routes.contains_key(key))
                .count(),
        };
        self.routes.retain(|key, route| {
            if key.table_key() != table_key {
                return true;
            }
            self.retained_keys.insert(*key);
            if !owned.routes.contains_key(key) {
                push_route_limit_drop(
                    &mut self.drops,
                    &route.table_name,
                    route,
                    limit,
                    &mut counters,
                );
            }
            false
        });
        annotate_route_limit_drops(
            &mut self.drops,
            Some(table_key),
            counters.sampled,
            counters.total,
        );
    }
}

/// Kernel table / metric identity for a configured FIB table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FibTableKey {
    /// Linux route table id.
    pub table_id: u32,
    /// Kernel route metric / priority.
    pub metric: u32,
}

/// Kernel route identity for ADR-0061-owned routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FibRouteKey {
    /// Linux route table id.
    pub table_id: u32,
    /// Kernel route metric / priority.
    pub metric: u32,
    /// Destination prefix.
    pub prefix: Prefix,
}

impl Ord for FibRouteKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.table_id
            .cmp(&other.table_id)
            .then_with(|| self.metric.cmp(&other.metric))
            .then_with(|| cmp_prefix(self.prefix, other.prefix))
    }
}

impl PartialOrd for FibRouteKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl FibRouteKey {
    pub(crate) fn table_key(self) -> FibTableKey {
        FibTableKey {
            table_id: self.table_id,
            metric: self.metric,
        }
    }

    /// The table, and whether the prefix is IPv4.
    pub(crate) fn table_family(self) -> (FibTableKey, bool) {
        (self.table_key(), matches!(self.prefix, Prefix::V4(_)))
    }
}

/// Value half of a [`FibRoute`] shared by routes with the same table, target,
/// peer and path metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FibRouteValue {
    /// Linux protocol used for this installation, even after a table edit.
    pub protocol: u8,
    /// Operator-facing table name from `[[fib_tables]]`.
    pub table_name: String,
    /// Kernel forwarding value.
    pub target: FibRouteTarget,
    /// Peer that supplied the Loc-RIB best route.
    pub peer: IpAddr,
    /// Interned interface of `peer` when it is a scoped (IPv6 link-local)
    /// neighbor, from [`source_scope`]; [`AspaContextId::DEFAULT`] for a
    /// numbered peer. Two bytes, resolved to the name only when reported.
    pub peer_scope: AspaContextId,
    /// How the Loc-RIB best route was learned.
    pub origin_type: RouteOrigin,
    /// Add-Path path identifier from the selected best route.
    pub path_id: u32,
}

impl FibRouteValue {
    /// Value equality that also compares the selected best next-hop, which
    /// [`FibRouteTarget`] equality deliberately omits.
    fn same_value(&self, other: &Self) -> bool {
        self == other && self.target.primary_next_hop() == other.target.primary_next_hop()
    }

    /// Match a projected row's value fields without allocating its table name.
    fn matches_projection(
        &self,
        table: &FibTableConfig,
        target: &FibRouteTarget,
        peer: IpAddr,
        peer_scope: AspaContextId,
        origin_type: RouteOrigin,
        path_id: u32,
    ) -> bool {
        self.table_name == table.name
            && self.protocol == table.protocol
            && self.target == *target
            && self.target.primary_next_hop() == target.primary_next_hop()
            && self.peer == peer
            && self.peer_scope == peer_scope
            && self.origin_type == origin_type
            && self.path_id == path_id
    }
}

/// One desired daemon-owned kernel route plus status metadata.
///
/// The route identity stays inline; the remaining fields live behind one
/// `Arc` because routes in a full table mostly share table, next-hop, peer
/// and path metadata.
#[derive(Debug)]
pub(crate) struct FibRoute {
    /// Linux route identity.
    pub key: FibRouteKey,
    value: Arc<FibRouteValue>,
    // Whether this process installed the row or has seen it in the kernel.
    // False for a row that so far is only a record.
    seen: AtomicBool,
    // Actor-local scratch in the key's padding. It belongs to neither the
    // receipt nor a cloned route. Relaxed loads/stores suffice: only the FIB
    // actor accesses these marks, including across its async page requests.
    pass: AtomicU8,
    pub replay: Replay,
}

/// What a restart still expects for one recorded row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Replay {
    /// The table accepted a best path since the start, or no restart waits.
    Answered,
    /// Read from the receipt, and no accepted best path so far.
    Awaited,
    /// The wait ended and the row could not be withdrawn yet. Saved with the
    /// row, so that another crash cannot let it wait again.
    Ended,
}

impl Clone for FibRoute {
    fn clone(&self) -> Self {
        let mut row = Self::with_value(self.key, Arc::clone(&self.value));
        row.replay = self.replay;
        row.set_seen(self.seen());
        row
    }
}

impl PartialEq for FibRoute {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.value == other.value
    }
}

impl Eq for FibRoute {}

impl FibRoute {
    const UNMARKED: u8 = 0;
    const WANTED: u8 = 1;
    const CONFIRMED: u8 = 2;
    // The full pass may omit an exact kernel match for a held route just
    // like a wanted route. Unlike a wanted row, never repair it from disk.
    const HELD: u8 = 4;

    pub(crate) fn mark_held(&self) {
        self.pass.store(Self::HELD, AtomicOrdering::Relaxed);
    }

    pub(crate) fn held(&self) -> bool {
        self.pass.load(AtomicOrdering::Relaxed) & Self::HELD != 0
    }

    pub(crate) fn seen(&self) -> bool {
        self.seen.load(AtomicOrdering::Relaxed)
    }

    pub(crate) fn set_seen(&self, seen: bool) {
        self.seen.store(seen, AtomicOrdering::Relaxed);
    }

    /// The row is a record, not evidence of a live route.
    pub(crate) fn recorded_only(self) -> Self {
        self.set_seen(false);
        self
    }

    fn mark_confirmed(&self) {
        self.set_seen(true);
        let prior = self.pass.load(AtomicOrdering::Relaxed);
        self.pass.store(
            Self::CONFIRMED | (prior & Self::HELD),
            AtomicOrdering::Relaxed,
        );
    }

    fn undo_confirmation(&self) {
        if self.held() {
            self.mark_held();
        } else {
            self.mark_wanted();
        }
    }

    pub(crate) fn clear_wanted(&self) {
        self.pass.store(Self::UNMARKED, AtomicOrdering::Relaxed);
    }

    pub(crate) fn mark_wanted(&self) -> bool {
        let new = !self.wanted();
        self.pass.store(Self::WANTED, AtomicOrdering::Relaxed);
        new
    }

    pub(crate) fn wanted(&self) -> bool {
        self.pass.load(AtomicOrdering::Relaxed) != Self::UNMARKED
    }

    fn confirmed(&self) -> bool {
        self.pass.load(AtomicOrdering::Relaxed) & Self::CONFIRMED != 0
    }
}

impl Deref for FibRoute {
    type Target = FibRouteValue;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

#[cfg(test)]
impl std::ops::DerefMut for FibRoute {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.value)
    }
}

impl FibRoute {
    #[cfg(test)]
    pub(crate) fn new(
        key: FibRouteKey,
        table_name: String,
        target: FibRouteTarget,
        peer: IpAddr,
        peer_scope: AspaContextId,
        origin_type: RouteOrigin,
        path_id: u32,
    ) -> Self {
        Self::with_value(
            key,
            Arc::new(FibRouteValue {
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                table_name,
                target,
                peer,
                peer_scope,
                origin_type,
                path_id,
            }),
        )
    }

    pub(crate) fn with_value(key: FibRouteKey, value: Arc<FibRouteValue>) -> Self {
        Self {
            key,
            value,
            seen: true.into(),
            pass: AtomicU8::default(),
            replay: Replay::Answered,
        }
    }

    /// Rename a set of receipts without splitting a shared value into one
    /// allocation per prefix. A value can span tables when loaded from disk,
    /// so the source allocation alone does not identify its new label.
    pub(crate) fn rename_tables<'a>(
        routes: impl Iterator<Item = &'a mut Self>,
        tables: &BTreeMap<FibTableKey, &FibTableConfig>,
    ) -> bool {
        let mut renamed = BTreeMap::new();
        let mut changed = false;
        for route in routes {
            let table = route.key.table_key();
            let Some(name) = tables.get(&table).map(|t| t.name.as_str()) else {
                continue;
            };
            if route.table_name == name {
                continue;
            }
            changed = true;
            let source = (table, Arc::as_ptr(&route.value));
            // Look up even the last reference to a previously shared value.
            if let Some(value) = renamed.get(&source) {
                route.value = Arc::clone(value);
            } else if let Some(unique) = Arc::get_mut(&mut route.value) {
                name.clone_into(&mut unique.table_name);
            } else {
                name.clone_into(&mut Arc::make_mut(&mut route.value).table_name);
                renamed.insert(source, Arc::clone(&route.value));
            }
        }
        changed
    }

    pub(crate) fn set_target(&mut self, target: FibRouteTarget) {
        Arc::make_mut(&mut self.value).target = target;
    }

    pub(crate) fn restore_peer_scope(&mut self, scope: AspaContextId) {
        Arc::make_mut(&mut self.value).peer_scope = scope;
    }

    pub(crate) fn same_installation(&self, other: &Self) -> bool {
        self.protocol == other.protocol && self.target == other.target
    }

    fn same_owned_row(&self, other: &Self) -> bool {
        self.key == other.key && self.value.same_value(&other.value)
    }
}

/// Reuse the previous route's shared value when consecutive owned rows carry
/// the same value fields. Use while loading the persisted owned-state file,
/// whose rows are written in route-key order.
#[derive(Default)]
pub(crate) struct FibRouteValueSharer {
    previous: Option<Arc<FibRouteValue>>,
}

impl FibRouteValueSharer {
    fn project(
        &mut self,
        key: FibRouteKey,
        table: &FibTableConfig,
        route: &Route,
        target: FibRouteTarget,
    ) -> FibRoute {
        let peer = route.peer.addr();
        let scope = source_scope(route);
        if let Some(value) = &self.previous
            && value.matches_projection(
                table,
                &target,
                peer,
                scope,
                route.origin_type,
                route.path_id,
            )
        {
            return FibRoute::with_value(key, Arc::clone(value));
        }
        let projected = FibRoute::with_value(
            key,
            Arc::new(FibRouteValue {
                table_name: table.name.clone(),
                protocol: table.protocol,
                target,
                peer,
                peer_scope: scope,
                origin_type: route.origin_type,
                path_id: route.path_id,
            }),
        );
        self.previous = Some(Arc::clone(&projected.value));
        projected
    }

    pub(crate) fn reuse(&mut self, mut route: FibRoute) -> FibRoute {
        match &self.previous {
            Some(previous) if previous.same_value(&route.value) => {
                route.value = Arc::clone(previous);
            }
            _ => self.previous = Some(Arc::clone(&route.value)),
        }
        route
    }
}

/// Kernel forwarding value for a route row.
///
/// Holds one or more equal-cost next-hops. The set is always canonically
/// sorted and deduplicated so that set-equality (used throughout
/// [`compute_fib_diff`]) is independent of input order, and so a single
/// next-hop compares equal whether the kernel reports it as `RTA_GATEWAY`
/// or as a one-element `RTA_MULTIPATH`. Length 1 is exactly today's
/// single-next-hop behavior (emitted as `RTA_GATEWAY`); length >1 is ECMP
/// (emitted as `RTA_MULTIPATH`). Never empty by construction.
///
/// `best` records the selected best route's scoped next-hop (always a member of
/// the set). Its address is the scalar representative for status / events /
/// owned-state back-compat, so the surfaced `(next_hop, peer, path_id)` stays a
/// consistent tuple even though ECMP siblings can come from different peers. It
/// is **deliberately excluded from equality**: two targets with the same
/// next-hop *set* are the same kernel route regardless of which member was best,
/// so the reconcile diff must not flap when only best-path provenance moves.
#[derive(Debug, Clone)]
pub(crate) struct FibRouteTarget(std::sync::Arc<FibRouteHops>);

#[derive(Debug, Clone)]
pub(crate) struct FibRouteHops {
    /// Gateway / next-hop entries, sorted ascending by address and deduplicated.
    pub next_hops: Vec<FibNextHop>,
    /// The selected best route's scoped next-hop.
    best: FibNextHop,
}

/// Output interface that a gateway is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FibNextHopScope {
    /// Kernel interface index.
    pub ifindex: u32,
}

/// One forwarding next-hop in a [`FibRouteTarget`]: the gateway address, optional
/// output-interface scope, plus its ADR-0068 multipath weight. The weight is the
/// Linux kernel weight (`1..=256`, encoded as `rtnh_hops = weight - 1`); `1`
/// everywhere means equal cost. Weight and scope are part of equality/ordering so
/// a bandwidth or egress-interface change reprograms the kernel, and they
/// round-trip through netlink so a dumped route diffs stably.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct FibNextHop {
    /// Gateway / next-hop address (primary sort key).
    pub addr: IpAddr,
    /// Output interface: required for an IPv6 link-local gateway, and set for
    /// one that a recursive lookup found (installed as `dev X onlink`).
    pub scope: Option<FibNextHopScope>,
    /// Kernel multipath weight, `1..=256` (`1` = equal cost).
    pub weight: u16,
}

impl FibNextHop {
    /// An equal-cost (weight-1) next-hop — the ADR-0066 default shape.
    pub(crate) fn equal(addr: IpAddr) -> Self {
        Self {
            addr,
            scope: None,
            weight: 1,
        }
    }

    /// An equal-cost link-local next-hop with a required output interface.
    pub(crate) fn scoped(addr: IpAddr, ifindex: u32) -> Self {
        Self {
            addr,
            scope: Some(FibNextHopScope { ifindex }),
            weight: 1,
        }
    }
}

/// Canonicalize a `FibRouteTarget`'s next-hops (ADR-0068) so equality is
/// order-independent and a target can never *desire* something the kernel cannot
/// store — which would diff forever against the dumped route:
///
/// 1. Sort by address and scope. On a duplicate address+scope (only possible from corrupt
///    persisted state or a malformed kernel dump — the RIB never emits one) keep
///    the **larger** weight, so a recovered target never silently under-weights
///    a path. One entry per address+scope, addr/scope-ascending, is canonical.
/// 2. Clamp every weight to the kernel-representable `1..=256` (`rtnh_hops` is a
///    `u8`, so the kernel holds `weight - 1` in `0..=255`). Guards corrupt state
///    and any future writer; RIB-computed weights are already in range.
/// 3. Force a lone next-hop to weight 1: it carries all traffic regardless, and
///    the kernel emits it as a weightless `RTA_GATEWAY`, so a dumped single route
///    always reads back weight 1. Keeps the diff stable when a per-table cap (or
///    a lone best) reduces a weighted group to one next-hop.
fn canonicalize_next_hops(next_hops: &mut Vec<FibNextHop>) {
    next_hops.sort_unstable_by(|a, b| {
        a.addr
            .cmp(&b.addr)
            .then(a.scope.cmp(&b.scope))
            .then(b.weight.cmp(&a.weight))
    });
    next_hops.dedup_by(|a, b| a.addr == b.addr && a.scope == b.scope);
    for nh in next_hops.iter_mut() {
        nh.weight = nh.weight.clamp(1, 256);
    }
    if let [only] = next_hops.as_mut_slice() {
        only.weight = 1;
    }
}

impl std::ops::Deref for FibRouteTarget {
    type Target = FibRouteHops;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl PartialEq for FibRouteTarget {
    fn eq(&self, other: &Self) -> bool {
        self.next_hops == other.next_hops
    }
}

impl Eq for FibRouteTarget {}

impl FibRouteTarget {
    /// Single-next-hop target — today's default forwarding shape (weight 1, no
    /// multipath, so the weight is never emitted to the kernel).
    pub(crate) fn single(next_hop: IpAddr) -> Self {
        let best = FibNextHop::equal(next_hop);
        Self(std::sync::Arc::new(FibRouteHops {
            next_hops: vec![best],
            best,
        }))
    }

    /// Build from a known best plus an arbitrary weighted set (e.g. projection or
    /// persisted owned-state). `best` is forced into the set (weight 1) if no
    /// entry carries its address, then the set is canonicalized (sorted by
    /// address, deduped by address keeping the first weight).
    pub(crate) fn from_set_with_best(
        best: IpAddr,
        next_hops: impl IntoIterator<Item = FibNextHop>,
    ) -> Self {
        Self::from_set_with_best_hop(FibNextHop::equal(best), next_hops)
    }

    /// Build from a known scoped best plus an arbitrary weighted set. Use this
    /// when the selected best route is an IPv6 link-local next-hop, since
    /// address alone is not enough to identify the egress interface.
    pub(crate) fn from_set_with_best_hop(
        best: FibNextHop,
        next_hops: impl IntoIterator<Item = FibNextHop>,
    ) -> Self {
        let mut next_hops: Vec<FibNextHop> = next_hops.into_iter().collect();
        if !next_hops
            .iter()
            .any(|nh| nh.addr == best.addr && nh.scope == best.scope)
        {
            next_hops.push(best);
        }
        canonicalize_next_hops(&mut next_hops);
        let best = next_hops
            .iter()
            .copied()
            .find(|nh| nh.addr == best.addr && nh.scope == best.scope)
            .expect("best next-hop is inserted before canonicalization");
        Self(std::sync::Arc::new(FibRouteHops { next_hops, best }))
    }

    /// Kernel-observed path: a dumped route carries no BGP best-path metadata,
    /// so the lowest-sorted member stands in as the representative. Equality
    /// ignores `best`, so this never affects diffing against owned state.
    /// Callers must ensure the input is non-empty.
    pub(crate) fn from_next_hops(next_hops: impl IntoIterator<Item = FibNextHop>) -> Self {
        let mut next_hops: Vec<FibNextHop> = next_hops.into_iter().collect();
        canonicalize_next_hops(&mut next_hops);
        let best = next_hops[0];
        Self(std::sync::Arc::new(FibRouteHops { next_hops, best }))
    }

    /// The single representative next-hop for surface paths (per-route status,
    /// events, owned-state scalar back-compat) — the selected best route's
    /// next-hop, consistent with the row's `peer` / `path_id` / `origin_type`.
    pub(crate) fn primary(&self) -> IpAddr {
        self.best.addr
    }

    /// The selected best route's scoped next-hop.
    pub(crate) fn primary_next_hop(&self) -> FibNextHop {
        self.best
    }
}

/// An unfinished restart or ordinary drain. An empty mask means that no
/// family waits; the next completed pass then ends the restart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FibRecovery {
    pub until_boot_ms: u64,
    pub waiting: [bool; 2],
}

impl FibRecovery {
    /// Index of the prefix's address family in `waiting`.
    pub(crate) fn family(prefix: Prefix) -> usize {
        usize::from(matches!(prefix, Prefix::V6(_)))
    }
}

/// Daemon-owned route state. Updated only after successful apply ops.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct FibOwnedState {
    /// A failed publication must be retried even if the next full pass is a no-op.
    pub receipt_pending: bool,
    /// Routes rustbgpd believes it owns.
    pub routes: BTreeMap<FibRouteKey, FibRoute>,
    /// Write-ahead alternates for owned keys whose Add/Replace to a different
    /// target was recorded before the kernel apply. Only a crash between that
    /// record and the post-apply persist leaves entries here; the next kernel
    /// dump settles each one through [`resolve_in_flight`].
    pub in_flight: BTreeMap<FibRouteKey, FibRoute>,
    /// The other `[[fib_tables]]` generation of the latest runtime table
    /// change. The config file is published only after the actor applies the
    /// change, so a restart may boot either generation; persisting both keeps
    /// the booted generation's rows adoptable and lets rows in tables it no
    /// longer declares be withdrawn instead of stranded.
    pub transition_tables: Vec<FibTableConfig>,
    /// True when the other generation of the latest runtime table change was
    /// empty (for example `[] -> [B]` or a rolled-back `[A] -> []`), so
    /// restart recovery knows a transition occurred even though
    /// `transition_tables` is empty.
    pub transition_empty: bool,
    pub recovery: Option<FibRecovery>,
    /// Written only by a prepared restart: the routes stay on purpose, so the
    /// next start finds their rows by table id and metric even if the other
    /// settings of the table changed.
    pub kept_on_purpose: bool,
}

impl FibOwnedState {
    /// A best path that the table accepts ends the restart hold of its prefix,
    /// even if nothing changes in the kernel. A rejected one does not.
    fn accept_best(&mut self, key: &FibRouteKey) -> Option<&FibRoute> {
        let row = self.routes.get_mut(key)?;
        if row.replay != Replay::Answered {
            // The saved row still says that it may not wait again.
            self.receipt_pending |= row.replay == Replay::Ended;
            row.replay = Replay::Answered;
            if row.held() {
                row.clear_wanted();
            }
        }
        if let Some(alternate) = self.in_flight.get_mut(key) {
            alternate.replay = Replay::Answered;
            // A dump can choose either value. Project independently until then.
            return None;
        }
        Some(row)
    }

    /// Whether the route limit can still keep this changed best path out of
    /// the kernel: another prefix fills the table, now or in a later pass, or
    /// a failed withdrawal keeps its slot. Until the changed row is recorded
    /// as installed, it is no answer to a restart hold.
    fn limit_undecided(&self, table: &FibTableConfig, projected: &FibRoute) -> bool {
        let key = &projected.key;
        table.max_routes.is_some()
            && self.holds(key.prefix)
            && (self.in_flight.contains_key(key)
                || !self
                    .routes
                    .get(key)
                    .is_some_and(|row| row.same_owned_row(projected)))
    }

    /// Whether the restart still waits for a best path for this row.
    pub(crate) fn awaits_best(&self, row: &FibRoute) -> bool {
        row.replay == Replay::Awaited && self.holds(row.key.prefix)
    }

    /// Whether this pass already wants the row, with a single known value.
    fn wanted(&self, key: &FibRouteKey) -> bool {
        !self.in_flight.contains_key(key) && self.routes.get(key).is_some_and(FibRoute::wanted)
    }

    fn holds(&self, prefix: Prefix) -> bool {
        self.recovery
            .is_some_and(|r| r.waiting[FibRecovery::family(prefix)])
    }

    /// Whether a row in the main table is recorded, without walking the rest.
    pub(crate) fn has_main_rows(&self) -> bool {
        let first = FibRouteKey {
            table_id: MAIN_TABLE,
            metric: 0,
            prefix: prefix_of(Ipv4Addr::UNSPECIFIED.into(), 0),
        };
        [&self.routes, &self.in_flight].into_iter().any(|rows| {
            (rows.range(first..).next()).is_some_and(|(key, _)| key.table_id == MAIN_TABLE)
        })
    }

    /// The restart is over for every family. Rows that are still here without
    /// an accepted best path may not wait again after another crash.
    pub(crate) fn end_recovery(&mut self) {
        self.recovery = None;
        for row in self.routes.values_mut().chain(self.in_flight.values_mut()) {
            if row.replay == Replay::Awaited {
                row.replay = Replay::Ended;
            }
        }
    }
}

/// Settle write-ahead alternates against the live kernel: adopt the
/// alternate when the kernel row is exactly it, otherwise keep the previously
/// owned value (which the normal diff then keeps, repairs, or reports as
/// drifted). Returns whether any alternate was consumed, so the caller
/// rewrites the owned-state file without it.
pub(crate) fn resolve_in_flight(owned: &mut FibOwnedState, kernel: &FibKernelSnapshot) -> bool {
    if owned.in_flight.is_empty() {
        return false;
    }
    for (key, alternate) in std::mem::take(&mut owned.in_flight) {
        // An atomic Replace cannot leave both values. A still-present
        // previous receipt wins over a coincidentally matching alias.
        if let Some(first) = kernel.routes.get(&key)
            && kernel.contains_owned(first, &alternate)
            && !owned
                .routes
                .get(&key)
                .is_some_and(|old| kernel.contains_owned(first, old))
        {
            owned.routes.insert(key, alternate);
        }
    }
    true
}

/// Complete kernel reads in a row that must leave a recorded route out before
/// it counts as gone.
///
/// Linux can skip live routes when routes before them are deleted during a
/// read (IPv6: anywhere in the table; IPv4: at a message boundary, when an
/// address has several routes). It does not report that.
pub(crate) const MAX_MISSED_READS: usize = 3;
/// Reads right after each other can leave out the same route.
pub(crate) const MISSED_READ_PAUSE: Duration = Duration::from_millis(500);

/// A row of another program, in the terms of `ip route`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ForeignRow {
    /// `None` without a gateway, such as a connected route.
    pub next_hop: Option<IpAddr>,
    pub metric: u32,
    pub protocol: u8,
    pub ifindex: Option<u32>,
    /// `blackhole`, `unreachable`, and so on; empty for a unicast route.
    pub kind: &'static str,
}

/// Why a wanted route is not in the kernel although nothing failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeptOut {
    /// Another program has a route for the prefix: in an own table at our
    /// metric, in the main table at any metric.
    Foreign(ForeignRow),
    /// Main table only. The route is more specific than the host's own route
    /// to this neighbor or next hop and would take it over: the session that
    /// the route came from could then end through it.
    CoversOwn(IpAddr),
    /// The preferred source address of the table is not on this host. Linux
    /// would refuse the route.
    SourceMissing(IpAddr),
}

/// Observed kernel route snapshot for the Linux FIB actor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FibKernelSnapshot {
    // Even an unrelated row at this table metric prevents inferring that
    // an unowned key is empty without enumerating the table again.
    pub(crate) untracked: bool,
    /// Linux replaces the first row for a key. Keep subsequent rows in dump
    /// order, without allocating a list per uncontested prefix.
    pub routes: BTreeMap<FibRouteKey, FibKernelRoute>,
    pub aliases: BTreeMap<FibRouteKey, Vec<FibKernelRoute>>,
    /// `(key, row)` for kernel multipath rows whose dumped hop order differs
    /// from the canonical order this daemon emits. `row` is 0 for the first
    /// row and 1+ for its alias index. A positional DELROUTE cannot prove it
    /// selects such a row, so deletion treats it as a conflict.
    pub(crate) reordered_multipath: BTreeSet<(FibRouteKey, usize)>,
    /// `(key, row)` for routes using a nexthop object (`RTA_NH_ID`).
    /// A compatibility dump can also show the same gateway as an inline
    /// route, but rustbgpd only installs inline next hops.
    pub(crate) nexthop_object_rows: BTreeSet<(FibRouteKey, usize)>,
    /// Main table only: wanted or owned keys that must not be in the kernel.
    /// Rows for prefixes that we do not want are not stored.
    pub(crate) kept_out: BTreeMap<FibRouteKey, KeptOut>,
    /// Main table only: length of the host's longest route to each protected
    /// address.
    pub(crate) host_routes: BTreeMap<IpAddr, u8>,
    /// Keys whose first row has another preferred source than the table. The
    /// source is not part of a row's identity: Linux takes it out of an IPv6
    /// route by itself when the address goes.
    pub(crate) wrong_source: BTreeSet<FibRouteKey>,
    /// Preferred sources that are not on this host.
    pub(crate) missing_sources: BTreeMap<(FibTableKey, bool), IpAddr>,
}

impl FibKernelRoute {
    fn matches(&self, route: &FibRoute) -> bool {
        self.protocol == route.protocol && self.target == route.target
    }
}

impl FibKernelSnapshot {
    /// An exact, unambiguous match needs no separate kernel row while the
    /// actor holds the corresponding receipt. Any later alias, even after
    /// intervening keys, promotes that match back to the first explicit row.
    pub(crate) fn observe(
        &mut self,
        key: FibRouteKey,
        row: FibKernelRoute,
        reordered: bool,
        nexthop_object: bool,
        expected: Option<&FibRoute>,
    ) {
        if let Some(route) = expected {
            if route.confirmed() {
                route.undo_confirmation();
                self.routes.insert(
                    key,
                    FibKernelRoute {
                        target: route.target.clone(),
                        protocol: route.protocol,
                    },
                );
            } else if !reordered
                && !nexthop_object
                && row.matches(route)
                && !self.routes.contains_key(&key)
            {
                route.mark_confirmed();
                return;
            }
        }
        let row_index = match self.routes.entry(key) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(row);
                0
            }
            std::collections::btree_map::Entry::Occupied(_) => {
                let rows = self.aliases.entry(key).or_default();
                rows.push(row);
                rows.len()
            }
        };
        if reordered {
            self.reordered_multipath.insert((key, row_index));
        }
        if nexthop_object {
            self.nexthop_object_rows.insert((key, row_index));
        }
    }

    /// Look at a row that is not ours in the main table. `metrics` are those
    /// of the configured main table, and of an earlier one that still has rows.
    pub(crate) fn observe_foreign_main(
        &mut self,
        prefix: Prefix,
        row: &ForeignRow,
        metrics: impl Iterator<Item = u32>,
        owned: &FibOwnedState,
        intent: &FibIntent,
    ) {
        for metric in metrics {
            let key = FibRouteKey {
                table_id: MAIN_TABLE,
                metric,
                prefix,
            };
            if owned.routes.contains_key(&key)
                || owned.in_flight.contains_key(&key)
                || intent.routes.contains_key(&key)
            {
                let why = self
                    .kept_out
                    .entry(key)
                    .or_insert_with(|| KeptOut::Foreign(row.clone()));
                // Name the row that Linux prefers.
                if matches!(why, KeptOut::Foreign(known) if row.metric < known.metric) {
                    *why = KeptOut::Foreign(row.clone());
                }
            }
        }
        if row.kind.is_empty() && !intent.protected.is_empty() {
            let (first, last) = prefix_range(prefix);
            for addr in intent.protected.range(first..=last) {
                let longest = self.host_routes.entry(*addr).or_default();
                *longest = prefix.prefix_len().max(*longest);
            }
        }
    }

    /// Complete `kept_out` after a read of the main table. Each protected
    /// address costs one lookup per longer prefix length, whatever the size of
    /// the table.
    pub(crate) fn settle_kept_out(
        &mut self,
        metrics: &[u32],
        owned: &FibOwnedState,
        intent: &FibIntent,
    ) {
        for (&addr, &host) in &self.host_routes {
            for len in host + 1..=if addr.is_ipv4() { 32 } else { 128 } {
                for &metric in metrics {
                    let key = FibRouteKey {
                        table_id: MAIN_TABLE,
                        metric,
                        prefix: prefix_of(addr, len),
                    };
                    if owned.routes.contains_key(&key) || intent.routes.contains_key(&key) {
                        self.kept_out.entry(key).or_insert(KeptOut::CoversOwn(addr));
                    }
                }
            }
        }
        if !self.missing_sources.is_empty() {
            for key in owned.routes.keys().chain(intent.routes.keys()) {
                if let Some(&addr) = self.missing_sources.get(&key.table_family()) {
                    (self.kept_out.entry(*key)).or_insert(KeptOut::SourceMissing(addr));
                }
            }
        }
        // An exact match left no row. The withdrawal or the repair needs it.
        for key in self.kept_out.keys().chain(&self.wrong_source) {
            if let Some(route) = owned.routes.get(key)
                && route.confirmed()
            {
                route.undo_confirmation();
                self.routes.insert(
                    *key,
                    FibKernelRoute {
                        target: route.target.clone(),
                        protocol: route.protocol,
                    },
                );
            }
        }
    }

    /// Families with a row of ours that this read doesn't show with the right
    /// source. Linux can leave a row out, also beside a foreign one, and beside
    /// an alias the source is not compared.
    pub(crate) fn sources_unsure(&self, owned: &FibOwnedState) -> BTreeSet<(FibTableKey, bool)> {
        (owned.routes.iter())
            .filter(|(key, route)| {
                self.wrong_source.contains(key)
                    || self.aliases.contains_key(key)
                    || !(route.confirmed()
                        || (self.routes.get(key))
                            .is_some_and(|first| self.contains_owned(first, route)))
            })
            .map(|(key, _)| key.table_family())
            .collect()
    }

    /// Whether the row needs another preferred source and a replace reaches it:
    /// REPLACE takes the first alias.
    fn needs_source(&self, owned: &FibRoute) -> bool {
        self.wrong_source.contains(&owned.key)
            && (self.routes.get(&owned.key)).is_some_and(|first| first.matches(owned))
            && !(self.aliases.get(&owned.key))
                .is_some_and(|rows| rows.iter().any(|row| row.matches(owned)))
    }

    /// Owned keys where ownership would end although the read shows neither
    /// recorded value: another row has the key, or a request without an answer
    /// waits for this read. With no intent (shutdown), check every missing row.
    pub(crate) fn unsettled_keys(
        &self,
        owned: &FibOwnedState,
        intent: Option<&FibIntent>,
    ) -> Vec<FibRouteKey> {
        let unsettled = |route: &FibRoute| {
            let alternate = owned.in_flight.get(&route.key);
            match self.routes.get(&route.key) {
                None => intent.is_none_or(|wanted| {
                    alternate.is_some()
                        || self.kept_out.contains_key(&route.key)
                        || (route.held() && !route.confirmed())
                        || (!route.wanted()
                            && !wanted.routes.contains_key(&route.key)
                            && !wanted.retained_keys.contains(&route.key))
                }),
                Some(first) => !std::iter::once(route)
                    .chain(alternate)
                    .any(|value| self.contains_owned(first, value)),
            }
        };
        let routes = owned.routes.values().filter(|route| unsettled(route));
        routes.map(|route| route.key).collect()
    }

    /// Take the rows of `key` from a later read, if it shows any.
    pub(crate) fn update_key(&mut self, key: FibRouteKey, later: &Self) {
        let Some(first) = later.routes.get(&key) else {
            return;
        };
        self.routes.insert(key, first.clone());
        let siblings = later.aliases.get(&key).cloned().unwrap_or_default();
        let rows = 1 + siblings.len();
        let previous = self
            .aliases
            .insert(key, siblings)
            .map_or(0, |rows| rows.len());
        for row in (0..rows.max(1 + previous)).map(|index| (key, index)) {
            for (mine, theirs) in [
                (&mut self.reordered_multipath, &later.reordered_multipath),
                (&mut self.nexthop_object_rows, &later.nexthop_object_rows),
            ] {
                if theirs.contains(&row) {
                    mine.insert(row);
                } else {
                    mine.remove(&row);
                }
            }
        }
    }

    /// Whether the kernel shows `route`, which then counts as seen.
    pub(crate) fn contains_owned(&self, first: &FibKernelRoute, route: &FibRoute) -> bool {
        let owned = |index, row: &FibKernelRoute| {
            row.matches(route) && !self.nexthop_object_rows.contains(&(route.key, index))
        };
        let shown = owned(0, first)
            || self
                .aliases
                .get(&route.key)
                .is_some_and(|rows| rows.iter().enumerate().any(|(i, row)| owned(i + 1, row)));
        if shown {
            route.set_seen(true);
        }
        shown
    }

    /// Unlike ownership, selector conflicts include nexthop objects:
    /// Linux `ip6_route_del` can select one before checking the gateway.
    /// A delete can select an earlier overlapping group with the same protocol. Also check
    /// later aliases: the dump projection omits details such as preferred
    /// source, so two exact matches cannot identify which one we installed.
    pub(crate) fn delete_conflict(&self, first: &FibKernelRoute, route: &FibRoute) -> bool {
        let aliases = self.aliases.get(&route.key).into_iter().flatten();
        let mut rows = std::iter::once(first).chain(aliases).enumerate();
        for (row_index, row) in rows.by_ref() {
            if row.protocol == route.protocol
                && matches!(route.key.prefix, Prefix::V6(_))
                && self.nexthop_object_rows.contains(&(route.key, row_index))
            {
                return true;
            }
            if row.matches(route) {
                if self.reordered_multipath.contains(&(route.key, row_index)) {
                    return true;
                }
                break;
            }
            if row.protocol == route.protocol
                && row.target.next_hops.iter().any(|hop| {
                    let route_hop = route.target.next_hops[0];
                    hop.addr.is_unspecified()
                        || (hop.addr == route_hop.addr
                            && match (hop.scope, route_hop.scope) {
                                (Some(row_scope), Some(route_scope)) => row_scope == route_scope,
                                _ => true,
                            })
                })
            {
                return true;
            }
        }
        rows.any(|(_, row)| row.matches(route))
    }
}

/// Observed kernel route value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FibKernelRoute {
    /// Kernel forwarding value.
    pub target: FibRouteTarget,
    /// Kernel route protocol marker.
    pub protocol: u8,
}

/// Suppression or conflict reason produced by projection / diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FibDrop {
    /// The route's next-hop family is not supported for this first tranche.
    NextHopFamilyUnsupported {
        /// Table that would have received the route.
        table_name: String,
        /// Linux table / metric identity.
        table_key: FibTableKey,
        /// Destination prefix.
        prefix: Prefix,
        /// Unsupported next-hop.
        next_hop: IpAddr,
        /// Per-`(table, reason)` sampling summary.
        sampling: FibDropSampling,
    },
    /// The selected next hop is unspecified: a locally injected route asking
    /// for next-hop self, which has no gateway to install.
    NextHopUnspecified {
        /// Table that would have received the route.
        table_name: String,
        /// Linux table / metric identity.
        table_key: FibTableKey,
        /// Destination prefix.
        prefix: Prefix,
        /// The unspecified next-hop.
        next_hop: IpAddr,
        /// Per-`(table, reason)` sampling summary.
        sampling: FibDropSampling,
    },
    /// An IPv6 link-local next-hop was selected without the egress interface
    /// needed to resolve it in the Linux FIB.
    LinkLocalNextHopScopeMissing {
        /// Table that would have received the route.
        table_name: String,
        /// Linux table / metric identity.
        table_key: FibTableKey,
        /// Destination prefix.
        prefix: Prefix,
        /// Link-local next-hop missing scope.
        next_hop: IpAddr,
        /// Per-`(table, reason)` sampling summary.
        sampling: FibDropSampling,
    },
    /// A foreign route at this key prevents the requested operation.
    ForeignRouteExists {
        /// Conflicting key.
        key: FibRouteKey,
    },
    /// A row this daemon previously owned has been changed by an external
    /// writer. The kernel row must be preserved and ownership released.
    OwnedRouteDrifted {
        /// Previously-owned route.
        route: FibRoute,
    },
    /// A route was learned from a peer outside the table allow-list.
    PeerNotAllowed {
        /// Table that rejected the route.
        table_name: String,
        /// Linux table / metric identity.
        table_key: FibTableKey,
        /// Destination prefix.
        prefix: Prefix,
        /// Peer that supplied the route.
        peer: IpAddr,
        /// Interned interface of a scoped `peer`, from [`source_scope`].
        peer_scope: AspaContextId,
        /// Per-`(table, reason)` sampling summary.
        sampling: FibDropSampling,
    },
    /// A table policy denied the selected best route.
    PolicyDenied {
        /// Table that rejected the route.
        table_name: String,
        /// Linux table / metric identity.
        table_key: FibTableKey,
        /// Destination prefix.
        prefix: Prefix,
        /// Peer that supplied the route.
        peer: IpAddr,
        /// Interned interface of a scoped `peer`, from [`source_scope`].
        peer_scope: AspaContextId,
        /// Per-`(table, reason)` sampling summary.
        sampling: FibDropSampling,
    },
    /// The main table takes no default route from BGP without its opt-in.
    DefaultRouteNotAllowed {
        /// Table that rejected the route.
        table_name: String,
        /// Linux table / metric identity.
        table_key: FibTableKey,
        /// Destination prefix.
        prefix: Prefix,
        /// Peer that supplied the route.
        peer: IpAddr,
        /// Interned interface of a scoped `peer`, from [`source_scope`].
        peer_scope: AspaContextId,
        /// Per-`(table, reason)` sampling summary.
        sampling: FibDropSampling,
    },
    /// A wanted route stays out of the kernel, or leaves it, for the reason
    /// in `why`.
    KeptOut {
        /// The wanted route.
        route: FibRoute,
        /// What stands against it.
        why: KeptOut,
    },
    /// A table exceeded its configured hard route-count limit.
    RouteLimitExceeded {
        /// Table that rejected the route.
        table_name: String,
        /// Linux route identity that would have been installed.
        key: FibRouteKey,
        /// Next-hop that would have been installed.
        next_hop: IpAddr,
        /// Peer that supplied the route.
        peer: IpAddr,
        /// Interned interface of a scoped `peer`, from [`source_scope`].
        peer_scope: AspaContextId,
        /// Configured maximum route count.
        limit: u32,
        /// Number of sampled `route_limit_exceeded` rows surfaced for
        /// this table/reason.
        sampled_rows: u64,
        /// Number of over-cap rows suppressed after the status sample
        /// cap was reached.
        suppressed_rows: u64,
        /// Total over-cap rows for this table/reason before sampling.
        total_rows: u64,
        /// Per-table status sample cap.
        sample_limit: u32,
    },
}

impl FibDrop {
    pub(crate) fn filter_kind(&self) -> Option<FibFilterDropKind> {
        self.filter_key_and_kind().map(|(_, kind)| kind)
    }

    pub(crate) fn filter_key_and_kind(&self) -> Option<(FibRouteKey, FibFilterDropKind)> {
        let (table_key, prefix, kind) = match self {
            Self::PeerNotAllowed {
                table_key, prefix, ..
            } => (*table_key, *prefix, FibFilterDropKind::PeerNotAllowed),
            Self::PolicyDenied {
                table_key, prefix, ..
            } => (*table_key, *prefix, FibFilterDropKind::PolicyDenied),
            Self::DefaultRouteNotAllowed {
                table_key, prefix, ..
            } => (
                *table_key,
                *prefix,
                FibFilterDropKind::DefaultRouteNotAllowed,
            ),
            Self::NextHopFamilyUnsupported {
                table_key, prefix, ..
            } => (
                *table_key,
                *prefix,
                FibFilterDropKind::NextHopFamilyUnsupported,
            ),
            Self::LinkLocalNextHopScopeMissing {
                table_key, prefix, ..
            } => (
                *table_key,
                *prefix,
                FibFilterDropKind::LinkLocalNextHopScopeMissing,
            ),
            Self::NextHopUnspecified {
                table_key, prefix, ..
            } => (*table_key, *prefix, FibFilterDropKind::NextHopUnspecified),
            Self::RouteLimitExceeded { .. }
            | Self::KeptOut { .. }
            | Self::ForeignRouteExists { .. }
            | Self::OwnedRouteDrifted { .. } => return None,
        };
        Some((
            FibRouteKey {
                table_id: table_key.table_id,
                metric: table_key.metric,
                prefix,
            },
            kind,
        ))
    }

    fn set_filter_sampling(&mut self, value: FibDropSampling) {
        match self {
            Self::NextHopFamilyUnsupported { sampling, .. }
            | Self::NextHopUnspecified { sampling, .. }
            | Self::LinkLocalNextHopScopeMissing { sampling, .. }
            | Self::PeerNotAllowed { sampling, .. }
            | Self::PolicyDenied { sampling, .. }
            | Self::DefaultRouteNotAllowed { sampling, .. } => *sampling = value,
            Self::RouteLimitExceeded { .. }
            | Self::KeptOut { .. }
            | Self::ForeignRouteExists { .. }
            | Self::OwnedRouteDrifted { .. } => {}
        }
    }
}

/// Pure route operation plan for the Linux apply actor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FibPlan<Ops = PendingOps> {
    /// Ordered route operations.
    pub ops: Ops,
    /// Conflicts or projection drops that suppressed an operation.
    pub drops: Vec<FibDrop>,
}

/// A key occurs at most once in a diff. Its inputs therefore remain valid
/// until that operation runs, even as earlier keys commit to `owned`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingOp {
    Add(FibRouteKey),
    Repair(FibRouteKey),
    Replace(FibRouteKey),
    /// Send an owned row again, for its preferred source.
    Resource(FibRouteKey),
    Adopt(FibRouteKey),
    Remove(FibRouteKey),
    Forget(FibRouteKey),
}

impl PendingOp {
    pub(crate) fn expand(self, intent: &FibIntent, owned: &FibOwnedState) -> FibOp {
        match self {
            Self::Add(key) => FibOp::Add(intent.routes[&key].clone()),
            Self::Repair(key) => FibOp::Add(owned.routes[&key].clone()),
            Self::Replace(key) => FibOp::Replace {
                previous: owned.routes[&key].clone(),
                desired: intent.routes[&key].clone(),
            },
            Self::Resource(key) => FibOp::Replace {
                previous: owned.routes[&key].clone(),
                desired: owned.routes[&key].clone(),
            },
            Self::Adopt(key) => FibOp::Adopt(intent.routes[&key].clone()),
            Self::Remove(key) => FibOp::Remove(owned.routes[&key].clone()),
            Self::Forget(key) => FibOp::Forget(key),
        }
    }
}

/// Bound each allocation instead of doubling one contiguous plan. Only
/// the current request needs a full route (two for replacement).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PendingOps(Vec<Vec<PendingOp>>);

impl PendingOps {
    fn push(&mut self, op: PendingOp) {
        const PAGE: usize = 4096;
        if self.0.last().is_none_or(|page| page.len() == PAGE) {
            self.0.push(Vec::new());
        }
        self.0.last_mut().expect("page allocated").push(op);
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &PendingOp> {
        #[cfg(test)]
        test_probes::HELD_OPS.set(self.len());
        self.0.iter().flatten()
    }

    /// Consume one page at a time, after the receipt has been staged. A
    /// capped table must settle withdrawals before repairing missing rows.
    /// Keep only those repairs for the second sweep, in their original order.
    pub(crate) fn drain(&mut self, mut repairs_last: bool) -> impl Iterator<Item = PendingOp> {
        let mut pages = std::mem::take(&mut self.0).into_iter();
        let mut repairs = Self::default();
        std::iter::from_fn(move || {
            if repairs_last && pages.len() == 0 {
                pages = std::mem::take(&mut repairs.0).into_iter();
                repairs_last = false;
            }
            let mut page = pages.next()?;
            if repairs_last {
                page.retain(|op| {
                    if matches!(op, PendingOp::Repair(_)) {
                        repairs.push(*op);
                        false
                    } else {
                        true
                    }
                });
            }
            #[cfg(test)]
            test_probes::HELD_OPS.set(
                page.len() + repairs.len() + pages.as_slice().iter().map(Vec::len).sum::<usize>(),
            );
            Some(page)
        })
        .flatten()
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&PendingOp) -> bool) {
        for page in &mut self.0 {
            page.retain(&mut keep);
        }
        self.0.retain(|page| !page.is_empty());
    }

    pub(crate) fn len(&self) -> usize {
        self.0.iter().map(Vec::len).sum()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One pure FIB operation. No netlink is performed in this slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FibOp {
    /// Add a missing daemon-owned route.
    Add(FibRoute),
    /// Refresh owned metadata for an already-owned route whose kernel value is
    /// still correct. The protocol number alone is not ownership proof, so this is
    /// deliberately not used to adopt pre-existing kernel rows after restart.
    Adopt(FibRoute),
    /// Replace an owned route when the kernel still matches the previously
    /// owned value but the desired forwarding value changed.
    Replace {
        /// Previously-owned route identity / metadata.
        previous: FibRoute,
        /// Desired replacement route.
        desired: FibRoute,
    },
    /// Remove a daemon-owned route no longer present in desired state.
    Remove(FibRoute),
    /// Release ownership without touching the kernel because the live row no
    /// longer matches what this daemon installed.
    Forget(FibRouteKey),
}

/// Equal-cost next-hops to install for one candidate in one table: the
/// candidate's best-first set, filtered to next-hops whose advertising peer
/// passes the table allow-list and whose family matches the prefix, capped at
/// `max_paths`. The per-hop peer filter matters for ECMP: equal-cost siblings
/// can come from different peers than the best route, and a disallowed peer
/// must not slip in as a sibling next-hop just because the best route's peer is
/// allowed. Empty means no installable next-hop (drop the row).
fn eligible_next_hops(
    candidate: &FibInstallCandidate,
    prefix: Prefix,
    max_paths: usize,
    peer_allowed: impl Fn(PeerId) -> bool,
) -> Vec<FibNextHop> {
    candidate
        .next_hops
        .iter()
        .filter(|next_hop| peer_allowed(next_hop.peer))
        .filter_map(|next_hop| fib_next_hop_from_install(prefix, next_hop).ok())
        .take(max_paths)
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FibNextHopIneligible {
    FamilyUnsupported,
    LinkLocalScopeMissing,
    Unspecified,
}

pub(crate) fn fib_next_hop_installable(
    prefix: Prefix,
    next_hop: &FibNextHop,
) -> Result<(), FibNextHopIneligible> {
    // `0.0.0.0` / `::` is next-hop self for an injected route; installing it
    // as a gateway would make the prefix look directly connected.
    if next_hop.addr.is_unspecified() {
        return Err(FibNextHopIneligible::Unspecified);
    }
    if is_ipv6_link_local(next_hop.addr) && next_hop.scope.is_none() {
        return Err(FibNextHopIneligible::LinkLocalScopeMissing);
    }
    if prefix_and_nexthop_same_family(prefix, next_hop.addr) {
        return Ok(());
    }
    if matches!((prefix, next_hop.addr), (Prefix::V4(_), IpAddr::V6(addr)) if is_ipv6_link_local_addr(&addr))
        && next_hop.scope.is_some()
    {
        return Ok(());
    }
    Err(FibNextHopIneligible::FamilyUnsupported)
}

fn fib_next_hop_from_install(
    prefix: Prefix,
    next_hop: &FibInstallNextHop,
) -> Result<FibNextHop, FibNextHopIneligible> {
    let scope = next_hop
        .next_hop_scope
        .as_ref()
        .filter(|_| is_ipv6_link_local(next_hop.next_hop))
        .filter(|scope| scope.ifindex != 0)
        .map(|scope| FibNextHopScope {
            ifindex: scope.ifindex,
        });
    let fib_next_hop = FibNextHop {
        addr: next_hop.next_hop,
        scope,
        weight: next_hop.weight,
    };
    fib_next_hop_installable(prefix, &fib_next_hop)?;
    Ok(fib_next_hop)
}

fn best_fib_next_hop(
    candidate: &FibInstallCandidate,
    prefix: Prefix,
) -> Result<FibNextHop, FibNextHopIneligible> {
    candidate
        .next_hops
        .first()
        .map_or(Err(FibNextHopIneligible::FamilyUnsupported), |next_hop| {
            fib_next_hop_from_install(prefix, next_hop)
        })
}

pub(crate) fn is_ipv6_link_local(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(addr) if is_ipv6_link_local_addr(&addr))
}

fn is_ipv6_link_local_addr(addr: &Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfe80
}

/// Project configured FIB tables and Loc-RIB install candidates into desired
/// state. Each candidate carries the chosen best route plus its equal-cost
/// next-hop set (see [`rustbgpd_rib::FibInstallCandidate`]); a length-1 set is
/// exactly today's single-next-hop behavior.
#[must_use]
pub(crate) fn project_fib_intent(
    tables: &[FibTableConfig],
    candidates: &[FibInstallCandidate],
) -> FibIntent {
    project_fib_intent_with_peer_groups(tables, candidates, &BTreeMap::new())
}

/// Per-class ECMP width: the eBGP/iBGP override if set, else the table's overall
/// `maximum_paths`, else 1 (today's single-next-hop behavior). The equal-cost
/// group is homogeneous, so the best route's class selects the cap.
fn per_class_max_paths(table: &FibTableConfig, is_ebgp: bool) -> usize {
    if is_ebgp {
        table.maximum_paths_ebgp.or(table.maximum_paths)
    } else {
        table.maximum_paths_ibgp.or(table.maximum_paths)
    }
    .unwrap_or(1)
    .max(1) as usize
}

struct FibProjectionTable<'a> {
    table: &'a FibTableConfig,
    key: FibTableKey,
    name: &'a str,
    allowed_neighbors: BTreeSet<IpAddr>,
    allowed_peer_groups: BTreeSet<&'a str>,
    allows_all_peers: bool,
}

impl<'a> FibProjectionTable<'a> {
    fn new(table: &'a FibTableConfig) -> Self {
        let allowed_neighbors = table
            .allowed_neighbors
            .iter()
            .filter_map(|neighbor| neighbor.parse::<IpAddr>().ok())
            .collect::<BTreeSet<_>>();
        let allowed_peer_groups = table
            .allowed_peer_groups
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let allows_all_peers =
            table.allowed_neighbors.is_empty() && table.allowed_peer_groups.is_empty();
        Self {
            table,
            key: FibTableKey {
                table_id: table.table_id,
                metric: table.metric,
            },
            name: table.name.as_str(),
            allowed_neighbors,
            allowed_peer_groups,
            allows_all_peers,
        }
    }

    /// The report of a route that the table settings or its policy refuse.
    fn refused(&self, kind: FibFilterDropKind, route: &Route) -> FibDrop {
        let table_name = self.name.to_string();
        let (table_key, prefix, peer) = (self.key, route.prefix, route.peer.addr());
        let peer_scope = source_scope(route);
        let sampling = FibDropSampling::default();
        if kind == FibFilterDropKind::DefaultRouteNotAllowed {
            FibDrop::DefaultRouteNotAllowed {
                table_name,
                table_key,
                prefix,
                peer,
                peer_scope,
                sampling,
            }
        } else {
            FibDrop::PolicyDenied {
                table_name,
                table_key,
                prefix,
                peer,
                peer_scope,
                sampling,
            }
        }
    }

    fn eligible_hops(
        &self,
        candidate: &FibInstallCandidate,
        peer_groups: &BTreeMap<PeerId, String>,
        record_filter_drops: bool,
        drops: &mut Vec<FibDrop>,
        counters: &mut BTreeMap<FibFilterDropKind, RouteLimitDropCounters>,
    ) -> Option<(FibNextHop, Vec<FibNextHop>)> {
        let route = &candidate.best;
        if !self.allows_peer(route.peer, peer_groups) {
            push_filter_drop(
                record_filter_drops,
                drops,
                counters,
                FibFilterDropKind::PeerNotAllowed,
                || FibDrop::PeerNotAllowed {
                    table_name: self.name.to_string(),
                    table_key: self.key,
                    prefix: route.prefix,
                    peer: route.peer.addr(),
                    peer_scope: source_scope(route),
                    sampling: FibDropSampling::default(),
                },
            );
            return None;
        }
        // Per-class ECMP width for this candidate (homogeneous group ⇒ the
        // best route's class picks the cap). The RIB already gathered
        // siblings at the widest of these, so this re-caps the best-first set.
        let max_paths = self.max_paths(route.is_ebgp());
        // Keep only equal-cost next-hops from allowed peers whose family
        // matches the prefix, best-first, capped at the per-class width.
        let eligible = eligible_next_hops(candidate, route.prefix, max_paths, |peer| {
            self.allows_peer(peer, peer_groups)
        });
        // Siblings alone cannot represent the selected route.
        let best_next_hop = match best_fib_next_hop(candidate, route.prefix).and_then(|hop| {
            eligible
                .contains(&hop)
                .then_some(hop)
                .ok_or(FibNextHopIneligible::FamilyUnsupported)
        }) {
            Ok(next_hop) => next_hop,
            Err(reason) => {
                push_next_hop_ineligible_drop(
                    record_filter_drops,
                    drops,
                    counters,
                    self.name,
                    self.key,
                    route,
                    reason,
                );
                return None;
            }
        };
        Some((best_next_hop, eligible))
    }

    fn allows_prefix(&self, prefix: Prefix) -> bool {
        table_allows_prefix(self.table, prefix)
    }

    /// `allowed_neighbors` names bare addresses, so it admits every neighbor
    /// at one; the peer-group check uses the neighbor's own membership.
    fn allows_peer(&self, peer: PeerId, peer_groups: &BTreeMap<PeerId, String>) -> bool {
        if self.allows_all_peers {
            return true;
        }
        self.allowed_neighbors.contains(&peer.addr())
            || peer_groups
                .get(&peer)
                .is_some_and(|group| self.allowed_peer_groups.contains(group.as_str()))
    }

    fn max_paths(&self, is_ebgp: bool) -> usize {
        per_class_max_paths(self.table, is_ebgp)
    }
}

/// Project configured FIB tables and Loc-RIB install candidates using the
/// current RIB peer-group map for table allow-list checks.
#[must_use]
pub(crate) fn project_fib_intent_with_peer_groups(
    tables: &[FibTableConfig],
    candidates: &[FibInstallCandidate],
    peer_groups: &BTreeMap<PeerId, String>,
) -> FibIntent {
    let mut builder = FibIntentBuilder::new(tables, peer_groups);
    builder.push(candidates);
    builder.finish()
}

struct FibProjectionState {
    table: FibTableConfig,
    intent: FibIntent,
    route_limit_drops: RouteLimitDropCounters,
    filter_drops: BTreeMap<FibFilterDropKind, RouteLimitDropCounters>,
    values: FibRouteValueSharer,
    policy: Option<Arc<PolicyChain>>,
    /// Unchanged owned rows still count toward the table limit.
    marked: usize,
}

/// Streaming projection state used by the runtime's bounded RIB page walk.
pub(crate) struct FibIntentBuilder {
    tables: Vec<FibProjectionState>,
    peer_groups: BTreeMap<PeerId, String>,
    record_filter_drops: bool,
    report_denials: bool,
}

impl FibIntentBuilder {
    pub(crate) fn new(tables: &[FibTableConfig], peer_groups: &BTreeMap<PeerId, String>) -> Self {
        Self::with_filter_drops(tables, peer_groups, true)
    }

    /// Exact-lookup builder: steers accepted/frozen routes without recording or
    /// counting the filter rejection reasons (the page walk already
    /// counted them).
    pub(crate) fn new_exact(
        tables: &[FibTableConfig],
        peer_groups: &BTreeMap<PeerId, String>,
    ) -> Self {
        Self::with_filter_drops(tables, peer_groups, false)
    }

    fn with_filter_drops(
        tables: &[FibTableConfig],
        peer_groups: &BTreeMap<PeerId, String>,
        record_filter_drops: bool,
    ) -> Self {
        Self {
            tables: tables
                .iter()
                .cloned()
                .map(|table| FibProjectionState {
                    table,
                    intent: FibIntent::default(),
                    route_limit_drops: RouteLimitDropCounters::default(),
                    filter_drops: BTreeMap::new(),
                    values: FibRouteValueSharer::default(),
                    policy: None,
                    marked: 0,
                })
                .collect(),
            peer_groups: peer_groups.clone(),
            record_filter_drops,
            report_denials: false,
        }
    }

    /// Return every policy rejection in `drops`, unsampled and uncounted. The
    /// caller bounds the batch.
    pub(crate) fn reporting_denials(mut self) -> Self {
        self.report_denials = true;
        self
    }

    /// Bind each table's configured `policy` name to its decision-only chain.
    /// A name absent from `policies` fails closed for that table; it is never
    /// projected as permit.
    pub(crate) fn with_policies(mut self, policies: &BTreeMap<String, Arc<PolicyChain>>) -> Self {
        if policies.is_empty() {
            return self;
        }
        for state in &mut self.tables {
            if let Some(name) = state.table.policy.as_deref() {
                state.policy = policies.get(name).cloned();
            }
        }
        self
    }

    pub(crate) fn push(&mut self, candidates: &[FibInstallCandidate]) {
        let _ = self.push_inner(candidates, None, None);
    }

    pub(crate) fn push_until(
        &mut self,
        candidates: &[FibInstallCandidate],
        deadline: tokio::time::Instant,
        owned: &mut FibOwnedState,
    ) -> bool {
        self.push_inner(candidates, Some(deadline), Some(owned))
    }

    fn push_inner(
        &mut self,
        candidates: &[FibInstallCandidate],
        deadline: Option<tokio::time::Instant>,
        mut owned: Option<&mut FibOwnedState>,
    ) -> bool {
        let record_filter_drops = self.record_filter_drops;
        for state in &mut self.tables {
            let table = FibProjectionTable::new(&state.table);
            let contexts = state
                .policy
                .as_ref()
                .filter(|chain| chain.requires_peer_context())
                .map(|_| AspaContextId::snapshot());
            for (index, candidate) in candidates.iter().enumerate() {
                if index.is_multiple_of(256)
                    && deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
                {
                    return false;
                }
                let route = &candidate.best;
                if !table.allows_prefix(route.prefix) {
                    continue;
                }
                let key = FibRouteKey {
                    table_id: table.key.table_id,
                    metric: table.key.metric,
                    prefix: route.prefix,
                };
                let Some((best_next_hop, eligible)) = table.eligible_hops(
                    candidate,
                    &self.peer_groups,
                    record_filter_drops,
                    &mut state.intent.drops,
                    &mut state.filter_drops,
                ) else {
                    continue;
                };
                let refused = if table.table.is_main()
                    && !table.table.allow_default_route
                    && route.prefix.prefix_len() <= 1
                {
                    Some(FibFilterDropKind::DefaultRouteNotAllowed)
                } else if table.table.policy.is_some()
                    && !policy_permits(
                        state.policy.as_deref(),
                        route,
                        contexts.as_ref(),
                        &self.peer_groups,
                    )
                {
                    Some(FibFilterDropKind::PolicyDenied)
                } else {
                    None
                };
                if let Some(kind) = refused {
                    if self.report_denials {
                        state.intent.drops.push(table.refused(kind, route));
                    } else {
                        push_filter_drop(
                            record_filter_drops,
                            &mut state.intent.drops,
                            &mut state.filter_drops,
                            kind,
                            || table.refused(kind, route),
                        );
                    }
                    continue;
                }

                if let Some(limit) = table.table.max_routes
                    && (state.intent.routes.len() + state.intent.retained_keys.len() + state.marked
                        >= limit as usize)
                    && !state.intent.routes.contains_key(&key)
                    && !state.intent.retained_keys.contains(&key)
                    && !(record_filter_drops
                        && owned.as_deref().is_some_and(|owned| owned.wanted(&key)))
                {
                    record_over_route_limit(
                        &mut state.intent,
                        owned.as_deref_mut(),
                        &mut state.route_limit_drops,
                        table.name,
                        key,
                        route,
                        limit,
                    );
                    continue;
                }
                // Pin `best` to the selected best route's next-hop (guaranteed
                // present by the check above) so the scalar surface stays
                // consistent with the row's best-route metadata.
                let target = FibRouteTarget::from_set_with_best_hop(best_next_hop, eligible);
                let projected = state.values.project(key, table.table, route, target);
                let prior = owned
                    .as_deref_mut()
                    .filter(|owned| !owned.limit_undecided(table.table, &projected))
                    .and_then(|owned| owned.accept_best(&key))
                    // Compare the installed gateway only after resolving the BGP input.
                    .filter(|_| table.table.resolve_via_table.is_none());
                state.intent.insert_projected(
                    projected,
                    prior,
                    record_filter_drops.then_some(&mut state.marked),
                );
            }
        }
        deadline.is_none_or(|deadline| tokio::time::Instant::now() < deadline)
    }

    pub(crate) fn finish(mut self) -> FibIntent {
        let mut intent = FibIntent::default();
        for mut state in self.tables.drain(..) {
            let table_key = FibTableKey {
                table_id: state.table.table_id,
                metric: state.table.metric,
            };
            if !state.intent.frozen_tables.is_empty() {
                annotate_route_limit_drops(
                    &mut state.intent.drops,
                    None,
                    state.route_limit_drops.sampled,
                    state.route_limit_drops.total,
                );
            }
            for (kind, counters) in state.filter_drops {
                if counters.total > 0 {
                    intent.filter_drop_totals.insert(
                        (table_key, kind),
                        u64::try_from(counters.total).unwrap_or(u64::MAX),
                    );
                }
            }
            // Move the first nonempty tree intact. Extending an empty map
            // would reinsert every route from the page walk.
            if intent.routes.is_empty() {
                intent.routes = state.intent.routes;
            } else {
                intent.routes.extend(state.intent.routes);
            }
            #[cfg(test)]
            test_probes::record_builder_drain(state.intent.drops.len());
            intent.drops.extend(state.intent.drops);
            intent.frozen_tables.extend(state.intent.frozen_tables);
            intent.retained_keys.append(&mut state.intent.retained_keys);
        }
        if !intent.filter_drop_totals.is_empty() {
            annotate_filter_drops(&mut intent.drops, &intent.filter_drop_totals, None);
        }
        #[cfg(test)]
        test_probes::record_held(intent.drops.len());
        intent
    }
}

#[cfg(test)]
impl Drop for FibIntentBuilder {
    fn drop(&mut self) {
        let remaining: usize = self.tables.iter().map(|s| s.intent.drops.len()).sum();
        if remaining > 0 {
            test_probes::record_builder_drain(remaining);
        }
    }
}

fn push_filter_drop(
    record: bool,
    drops: &mut Vec<FibDrop>,
    counters: &mut BTreeMap<FibFilterDropKind, RouteLimitDropCounters>,
    kind: FibFilterDropKind,
    make_drop: impl FnOnce() -> FibDrop,
) {
    if !record {
        return;
    }
    let entry = counters.entry(kind).or_default();
    entry.total += 1;
    if entry.sampled < MAX_SAMPLED_DROPS_PER_TABLE_REASON {
        drops.push(make_drop());
        entry.sampled += 1;
        #[cfg(test)]
        test_probes::record_builder_push();
    }
}

fn push_next_hop_ineligible_drop(
    record: bool,
    drops: &mut Vec<FibDrop>,
    counters: &mut BTreeMap<FibFilterDropKind, RouteLimitDropCounters>,
    table_name: &str,
    table_key: FibTableKey,
    route: &rustbgpd_rib::Route,
    reason: FibNextHopIneligible,
) {
    let kind = match reason {
        FibNextHopIneligible::FamilyUnsupported => FibFilterDropKind::NextHopFamilyUnsupported,
        FibNextHopIneligible::LinkLocalScopeMissing => {
            FibFilterDropKind::LinkLocalNextHopScopeMissing
        }
        FibNextHopIneligible::Unspecified => FibFilterDropKind::NextHopUnspecified,
    };
    push_filter_drop(record, drops, counters, kind, || match reason {
        FibNextHopIneligible::FamilyUnsupported => FibDrop::NextHopFamilyUnsupported {
            table_name: table_name.to_string(),
            table_key,
            prefix: route.prefix,
            next_hop: route.next_hop,
            sampling: FibDropSampling::default(),
        },
        FibNextHopIneligible::LinkLocalScopeMissing => FibDrop::LinkLocalNextHopScopeMissing {
            table_name: table_name.to_string(),
            table_key,
            prefix: route.prefix,
            next_hop: route.next_hop,
            sampling: FibDropSampling::default(),
        },
        FibNextHopIneligible::Unspecified => FibDrop::NextHopUnspecified {
            table_name: table_name.to_string(),
            table_key,
            prefix: route.prefix,
            next_hop: route.next_hop,
            sampling: FibDropSampling::default(),
        },
    });
}

fn policy_permits(
    policy: Option<&PolicyChain>,
    route: &Route,
    contexts: Option<&rustbgpd_rib::route::AspaContexts>,
    groups: &BTreeMap<PeerId, String>,
) -> bool {
    let Some(chain) = policy else {
        return false;
    };
    let as_path = if chain.requires_as_path_string() {
        route
            .as_path()
            .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
    } else {
        String::new()
    };
    let peer_asn = contexts
        .and_then(|view| view.get(route.aspa_context))
        .and_then(|ctx| ctx.neighbor_asn);
    let peer_group = groups.get(&route.peer).map(String::as_str);
    let ctx = policy_route_context(route, &as_path, peer_asn, peer_group);
    chain.evaluate(&ctx).action == PolicyAction::Permit
}

fn policy_route_context<'a>(
    route: &'a Route,
    as_path_str: &'a str,
    peer_asn: Option<u32>,
    peer_group: Option<&'a str>,
) -> RouteContext<'a> {
    let as_path = route.as_path();
    let route_type = match route.origin_type {
        RouteOrigin::Local => RouteType::Local,
        RouteOrigin::Ibgp => RouteType::Internal,
        RouteOrigin::Ebgp => RouteType::External,
    };
    let family = match route.prefix {
        Prefix::V4(_) => RouteFamily::Ipv4Unicast,
        Prefix::V6(_) => RouteFamily::Ipv6Unicast,
    };
    RouteContext {
        prefix: Some(route.prefix),
        next_hop: Some(route.next_hop),
        extended_communities: route.extended_communities(),
        communities: route.communities(),
        large_communities: route.large_communities(),
        as_path_str,
        as_path,
        as_path_len: as_path.map_or(0, rustbgpd_wire::AsPath::len),
        origin_asn: as_path.and_then(rustbgpd_wire::AsPath::origin_asn),
        validation_state: route.validation_state,
        aspa_state: route.aspa_state,
        peer_address: Some(route.peer.addr()),
        peer_asn,
        peer_group,
        route_type: Some(route_type),
        family: Some(family),
        evpn_route_type: None,
        local_pref: route.local_pref_attr(),
        med: route.med_attr(),
    }
}

fn annotate_filter_drops(
    drops: &mut [FibDrop],
    totals: &BTreeMap<(FibTableKey, FibFilterDropKind), u64>,
    buckets: Option<&BTreeSet<(FibTableKey, FibFilterDropKind)>>,
) {
    let mut sampled: BTreeMap<(FibTableKey, FibFilterDropKind), usize> = BTreeMap::new();
    for drop in drops.iter() {
        if let Some((route_key, kind)) = drop.filter_key_and_kind() {
            let bucket = (route_key.table_key(), kind);
            if buckets.is_none_or(|filter| filter.contains(&bucket)) {
                *sampled.entry(bucket).or_insert(0) += 1;
            }
        }
    }
    for drop in drops {
        if let Some((route_key, kind)) = drop.filter_key_and_kind() {
            let bucket = (route_key.table_key(), kind);
            if buckets.is_none_or(|filter| filter.contains(&bucket)) {
                let sampled_count = sampled.get(&bucket).copied().unwrap_or(0);
                let total = totals
                    .get(&bucket)
                    .copied()
                    .unwrap_or(u64::try_from(sampled_count).unwrap_or(u64::MAX));
                drop.set_filter_sampling(FibDropSampling::new(sampled_count, total));
            }
        }
    }
}

/// A cap applies across both families. Reserve current demand before restart
/// holds, and check real occupancy again if a withdrawal could not proceed.
struct TableSlots {
    limit: u32,
    protocol: u8,
    occupied: usize,
    rejected: RouteLimitDropCounters,
}

pub(crate) struct FibSlots(BTreeMap<FibTableKey, TableSlots>);

impl FibSlots {
    pub(crate) fn after<'a>(
        tables: &[FibTableConfig],
        occupied: impl Iterator<Item = &'a FibRouteKey>,
    ) -> Self {
        let mut slots = Self(BTreeMap::new());
        for table in tables {
            if let Some(limit) = table.max_routes {
                let key = FibTableKey {
                    table_id: table.table_id,
                    metric: table.metric,
                };
                slots.0.insert(
                    key,
                    TableSlots {
                        limit,
                        protocol: table.protocol,
                        occupied: 0,
                        rejected: RouteLimitDropCounters::default(),
                    },
                );
            }
        }
        if !slots.0.is_empty() {
            for key in occupied {
                if let Some(table) = slots.0.get_mut(&key.table_key()) {
                    table.occupied += 1;
                }
            }
        }
        slots
    }

    pub(crate) fn reserve(&mut self, key: FibRouteKey) -> bool {
        let Some(table) = self.0.get_mut(&key.table_key()) else {
            return true;
        };
        if table.occupied >= table.limit as usize {
            return false;
        }
        table.occupied += 1;
        true
    }

    pub(crate) fn admit(
        &mut self,
        route: &FibRoute,
        owned: &FibOwnedState,
        full: bool,
        drops: &mut Vec<FibDrop>,
    ) -> bool {
        // A crash can leave more receipts than slots: the batch was staged
        // before its withdrawals ran. An absent target is not a free repair.
        // A full table has no current target for it either. It puts back only
        // what this process had in the kernel, never a record from disk.
        let admitted = if let Some(row) = owned.routes.get(&route.key) {
            self.0.get(&route.key.table_key()).is_none_or(|table| {
                table.occupied <= table.limit as usize
                    && (!full || (row.seen() && row.protocol == table.protocol))
            })
        } else {
            self.reserve(route.key)
        };
        if admitted {
            return true;
        }
        let table = self
            .0
            .get_mut(&route.key.table_key())
            .expect("only capped tables reject growth");
        push_route_limit_drop(
            drops,
            &route.table_name,
            route,
            table.limit,
            &mut table.rejected,
        );
        false
    }

    pub(crate) fn annotate(self, drops: &mut [FibDrop]) {
        for (key, table) in self.0 {
            if table.rejected.total != 0 {
                annotate_route_limit_drops(
                    drops,
                    Some(key),
                    table.rejected.sampled,
                    table.rejected.total,
                );
            }
        }
    }
}

fn record_over_route_limit(
    intent: &mut FibIntent,
    mut owned: Option<&mut FibOwnedState>,
    counters: &mut RouteLimitDropCounters,
    table_name: &str,
    key: FibRouteKey,
    route: &Route,
    limit: u32,
) {
    // A full table keeps the row. Only while the restart waits does that not
    // count as an answer.
    if let Some(owned) = owned.as_deref_mut()
        && !owned.holds(route.prefix)
    {
        let _ = owned.accept_best(&key);
    }
    // Each projection state builds one table. Freeze on all eligible keys,
    // but spend the rejection sample only on rows we do not already own.
    let is_owned = |key: &FibRouteKey| {
        owned
            .as_deref()
            .is_some_and(|state| state.routes.contains_key(key))
    };
    if intent.frozen_tables.is_empty() {
        intent.frozen_tables.insert(key.table_key(), limit);
        for projected in std::mem::take(&mut intent.routes).into_values() {
            intent.retained_keys.insert(projected.key);
            if !is_owned(&projected.key) {
                push_route_limit_drop(&mut intent.drops, table_name, &projected, limit, counters);
            }
        }
    }
    intent.retained_keys.insert(key);
    if is_owned(&key) {
        return;
    }
    push_route_limit_drop_for_route(
        &mut intent.drops,
        table_name,
        key,
        route.next_hop,
        route.peer.addr(),
        source_scope(route),
        limit,
        counters,
    );
}

fn push_route_limit_drop(
    drops: &mut Vec<FibDrop>,
    table_name: &str,
    route: &FibRoute,
    limit: u32,
    counters: &mut RouteLimitDropCounters,
) {
    push_route_limit_drop_for_route(
        drops,
        table_name,
        route.key,
        route.target.primary(),
        route.peer,
        route.peer_scope,
        limit,
        counters,
    );
}

/// The interned interface of the best route's scoped (IPv6 link-local)
/// source neighbor, from the provenance its receiving session recorded.
///
/// The route's own context id also carries the session's ASPA context,
/// which a restart cannot recover, so the row keeps the id of the
/// interface alone under the default context: every session on that
/// interface already interned it, and owned-state restore re-interns it
/// from the persisted name to the same id. Only link-local neighbors are
/// scoped, so numbered peers skip the context-table reads.
pub(crate) fn source_scope(route: &Route) -> AspaContextId {
    if !matches!(route.peer.addr(), IpAddr::V6(peer) if peer.is_unicast_link_local()) {
        return AspaContextId::DEFAULT;
    }
    route
        .peer_interface()
        .map_or(AspaContextId::DEFAULT, |interface| {
            interface_scope(&interface)
        })
}

/// The interned id of `interface` alone; see [`source_scope`].
pub(crate) fn interface_scope(interface: &str) -> AspaContextId {
    AspaContextId::intern_scoped(AspaValidationContext::default(), Some(interface))
}

#[derive(Default)]
struct RouteLimitDropCounters {
    sampled: usize,
    total: usize,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the sampled drop row records each field of the rejected route"
)]
fn push_route_limit_drop_for_route(
    drops: &mut Vec<FibDrop>,
    table_name: &str,
    key: FibRouteKey,
    next_hop: IpAddr,
    peer: IpAddr,
    peer_scope: AspaContextId,
    limit: u32,
    counters: &mut RouteLimitDropCounters,
) {
    counters.total += 1;
    if counters.sampled >= MAX_SAMPLED_DROPS_PER_TABLE_REASON {
        return;
    }
    drops.push(FibDrop::RouteLimitExceeded {
        table_name: table_name.to_string(),
        key,
        next_hop,
        peer,
        peer_scope,
        limit,
        sampled_rows: 0,
        suppressed_rows: 0,
        total_rows: 0,
        sample_limit: u32::try_from(MAX_SAMPLED_DROPS_PER_TABLE_REASON)
            .expect("MAX_SAMPLED_DROPS_PER_TABLE_REASON (128) fits u32"),
    });
    counters.sampled += 1;
    #[cfg(test)]
    test_probes::record_builder_push();
}

fn annotate_route_limit_drops(
    drops: &mut [FibDrop],
    table_key: Option<FibTableKey>,
    sampled_count: usize,
    total_count: usize,
) {
    let sampled_rows = u64::try_from(sampled_count).unwrap_or(u64::MAX);
    let total_rows = u64::try_from(total_count).unwrap_or(u64::MAX);
    let suppressed_rows =
        u64::try_from(total_count.saturating_sub(sampled_count)).unwrap_or(u64::MAX);
    for drop in drops {
        if let FibDrop::RouteLimitExceeded {
            key,
            sampled_rows: drop_sampled_rows,
            suppressed_rows: drop_suppressed_rows,
            total_rows: drop_total_rows,
            ..
        } = drop
            && table_key.is_none_or(|expected| key.table_key() == expected)
        {
            *drop_sampled_rows = sampled_rows;
            *drop_suppressed_rows = suppressed_rows;
            *drop_total_rows = total_rows;
        }
    }
}

/// Look up strictly increasing keys from another route map. Matching runs
/// need no tree searches. Seek across gaps rather than walking an arbitrarily
/// large range of unrelated kernel rows.
pub(crate) fn ordered_lookup<'a, V>(
    rows: &'a BTreeMap<FibRouteKey, V>,
) -> impl FnMut(&FibRouteKey) -> Option<&'a V> {
    let mut cursor = rows.range(..).peekable();
    move |key| {
        if cursor.peek().is_some_and(|(next, _)| *next < key) {
            cursor = rows.range(*key..).peekable();
        }
        cursor
            .next_if(|(next, _)| *next == key)
            .map(|(_, value)| value)
    }
}

/// Keep an owned row that no new best route changes.
fn plan_unchanged(plan: &mut FibPlan, kernel: &FibKernelSnapshot, owned_route: &FibRoute) {
    if owned_route.confirmed() {
        return;
    }
    let key = owned_route.key;
    match kernel.routes.get(&key) {
        Some(first) if !kernel.contains_owned(first, owned_route) => {
            push_owned_route_drifted(plan, owned_route);
        }
        None if owned_route.held() => plan.ops.push(PendingOp::Forget(key)),
        None => plan.ops.push(PendingOp::Repair(key)),
        Some(_) if kernel.needs_source(owned_route) => plan.ops.push(PendingOp::Resource(key)),
        Some(_) => {}
    }
}

/// Compute the route operations needed to converge owned state to intent.
#[must_use]
pub(crate) fn compute_fib_diff(
    intent: &FibIntent,
    owned: &FibOwnedState,
    kernel: &FibKernelSnapshot,
) -> FibPlan {
    let mut plan = FibPlan {
        ops: PendingOps::default(),
        drops: intent
            .drops
            .iter()
            .filter(|drop| {
                !matches!(
                    drop,
                    FibDrop::RouteLimitExceeded { key, .. } if owned.routes.contains_key(key)
                )
            })
            .cloned()
            .collect(),
    };

    let mut desired = ordered_lookup(&intent.routes);
    for (key, owned_route) in &owned.routes {
        if let Some(why) = kernel.kept_out.get(key) {
            let wanted = owned_route.wanted()
                || intent.retained_keys.contains(key)
                || desired(key).is_some();
            plan_kept_out(&mut plan, kernel, owned_route, why, wanted);
            continue;
        }
        if owned_route.wanted()
            || intent.retained_keys.contains(key)
            || (intent.frozen_tables.contains_key(&key.table_key()) && desired(key).is_some())
        {
            plan_unchanged(&mut plan, kernel, owned_route);
            continue;
        }
        if desired(key).is_some() {
            continue;
        }
        plan_withdrawal(&mut plan, kernel, owned_route);
    }

    let mut prior = ordered_lookup(&owned.routes);
    let mut observed = ordered_lookup(&kernel.routes);
    for (key, desired) in &intent.routes {
        if intent.frozen_tables.contains_key(&key.table_key()) {
            continue;
        }
        if let Some(why) = kernel.kept_out.get(key) {
            // The loop above withdraws an owned row.
            if !owned.routes.contains_key(key) {
                plan.drops.push(FibDrop::KeptOut {
                    route: desired.clone(),
                    why: why.clone(),
                });
            }
            continue;
        }
        match (prior(key), observed(key)) {
            (None | Some(_), None) => {
                plan.ops.push(PendingOp::Add(*key));
            }
            (None, Some(row)) => {
                let next_hop = row.target.primary();
                plan.drops.push(FibDrop::KeptOut {
                    route: desired.clone(),
                    why: KeptOut::Foreign(ForeignRow {
                        next_hop: (!next_hop.is_unspecified()).then_some(next_hop),
                        metric: key.metric,
                        protocol: row.protocol,
                        ifindex: None,
                        kind: "",
                    }),
                });
            }
            (Some(previous), Some(first)) if !kernel.contains_owned(first, previous) => {
                push_owned_route_drifted(&mut plan, previous);
            }
            (Some(previous), Some(first)) if !previous.same_installation(desired) => {
                // REPLACE targets the first alias. It must be our only
                // match, and the new target must not already belong to
                // another writer when we stage the write-ahead record.
                if !first.matches(previous)
                    || kernel.aliases.get(key).is_some_and(|rows| {
                        rows.iter()
                            .any(|row| row.matches(previous) || row.matches(desired))
                    })
                {
                    plan.drops.push(FibDrop::ForeignRouteExists { key: *key });
                    continue;
                }
                plan.ops.push(PendingOp::Replace(*key));
            }
            (Some(previous), Some(_)) if kernel.needs_source(previous) => {
                plan.ops.push(PendingOp::Replace(*key));
            }
            (Some(owned_route), Some(_)) => {
                // Kernel value already matches desired, but the best
                // route's metadata (peer / origin / path id) may have
                // changed. Refresh owned state with a no-kernel-op
                // metadata refresh so `ListFibRoutes` does not
                // report stale provenance. It also answers a restart hold
                // that stayed open while this row had two possible values.
                if !owned_route.same_owned_row(desired) || owned_route.replay != desired.replay {
                    plan.ops.push(PendingOp::Adopt(*key));
                }
            }
        }
    }

    plan
}

/// Withdraw an owned row that has to stay out. A conflict of the withdrawal
/// itself is the better report.
fn plan_kept_out(
    plan: &mut FibPlan,
    kernel: &FibKernelSnapshot,
    owned_route: &FibRoute,
    why: &KeptOut,
    wanted: bool,
) {
    let conflicts = plan.drops.len();
    plan_withdrawal(plan, kernel, owned_route);
    if wanted && plan.drops.len() == conflicts {
        plan.drops.push(FibDrop::KeptOut {
            route: owned_route.clone(),
            why: why.clone(),
        });
    }
}

pub(crate) fn plan_withdrawal(
    plan: &mut FibPlan,
    kernel: &FibKernelSnapshot,
    owned_route: &FibRoute,
) {
    let key = &owned_route.key;
    match kernel.routes.get(key) {
        Some(first) if !kernel.contains_owned(first, owned_route) => {
            push_owned_route_drifted(plan, owned_route);
        }
        Some(first) if kernel.delete_conflict(first, owned_route) => {
            plan.drops.push(FibDrop::ForeignRouteExists { key: *key });
        }
        Some(_) => plan.ops.push(PendingOp::Remove(*key)),
        // A gateway selector can delete an unseen IPv6 nexthop object.
        None => plan.ops.push(PendingOp::Forget(*key)),
    }
}

fn push_owned_route_drifted(plan: &mut FibPlan, route: &FibRoute) {
    plan.drops.push(FibDrop::OwnedRouteDrifted {
        route: route.clone(),
    });
    plan.ops.push(PendingOp::Forget(route.key));
}

#[cfg(test)]
pub(crate) fn expanded_diff(
    intent: &FibIntent,
    owned: &FibOwnedState,
    kernel: &FibKernelSnapshot,
) -> FibPlan<Vec<FibOp>> {
    let plan = compute_fib_diff(intent, owned, kernel);
    FibPlan {
        ops: plan.ops.iter().map(|op| op.expand(intent, owned)).collect(),
        drops: plan.drops,
    }
}

/// Update owned state after a successful future apply operation.
/// Apply a successful FIB op to the owned-state map and report whether the
/// owned content actually changed. Callers use this to decide whether the
/// owned-state file needs re-persisting: a re-applied op that leaves the map
/// identical (e.g. an `Add` repairing a missing kernel row for a route already
/// owned) returns `false`, so steady-state kernel-drift repair no longer
/// triggers a redundant persist. The per-route clone it already performs to
/// store the route doubles as the equality check — far cheaper than cloning
/// the whole `FibOwnedState`.
pub(crate) fn record_fib_success(owned: &mut FibOwnedState, op: &FibOp) -> bool {
    match op {
        FibOp::Add(route) | FibOp::Adopt(route) | FibOp::Replace { desired: route, .. } => owned
            .routes
            .insert(route.key, route.clone())
            .is_none_or(|previous| !previous.same_owned_row(route)),
        FibOp::Remove(route) => owned.routes.remove(&route.key).is_some(),
        FibOp::Forget(key) => owned.routes.remove(key).is_some(),
    }
}

/// The network of `len` bits that holds `addr`.
pub(crate) fn prefix_of(addr: IpAddr, len: u8) -> Prefix {
    match addr {
        IpAddr::V4(addr) => Prefix::V4(Ipv4Prefix::new(addr, len)),
        IpAddr::V6(addr) => Prefix::V6(Ipv6Prefix::new(addr, len)),
    }
}

/// First and last address of a prefix.
pub(crate) fn prefix_range(prefix: Prefix) -> (IpAddr, IpAddr) {
    match prefix {
        Prefix::V4(p) => {
            let host = u32::MAX.checked_shr(u32::from(p.len)).unwrap_or(0);
            let first = u32::from(p.addr) & !host;
            (
                Ipv4Addr::from(first).into(),
                Ipv4Addr::from(first | host).into(),
            )
        }
        Prefix::V6(p) => {
            let host = u128::MAX.checked_shr(u32::from(p.len)).unwrap_or(0);
            let first = u128::from(p.addr) & !host;
            (
                Ipv6Addr::from(first).into(),
                Ipv6Addr::from(first | host).into(),
            )
        }
    }
}

fn cmp_prefix(left: Prefix, right: Prefix) -> Ordering {
    match (left, right) {
        (Prefix::V4(a), Prefix::V4(b)) => a
            .addr
            .octets()
            .cmp(&b.addr.octets())
            .then(a.len.cmp(&b.len)),
        (Prefix::V6(a), Prefix::V6(b)) => a
            .addr
            .octets()
            .cmp(&b.addr.octets())
            .then(a.len.cmp(&b.len)),
        (Prefix::V4(_), Prefix::V6(_)) => Ordering::Less,
        (Prefix::V6(_), Prefix::V4(_)) => Ordering::Greater,
    }
}

#[cfg(test)]
mod tests {
    use rustbgpd_policy::{Policy, PolicyStatement};
    use rustbgpd_rib::PeerId;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use rustbgpd_rib::{FibInstallNextHop, Route, RouteOrigin};
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};

    use super::expanded_diff as compute_fib_diff;
    use super::*;

    /// Wrap a single best route as a one-next-hop install candidate (the
    /// shape the RIB returns when `maximum_paths` is unset / 1).
    fn candidate(route: Route) -> FibInstallCandidate {
        FibInstallCandidate {
            next_hops: vec![FibInstallNextHop {
                next_hop: route.next_hop,
                link_local_next_hop: route.link_local_next_hop,
                next_hop_scope: route.next_hop_scope.as_deref().cloned(),
                peer: route.peer,
                path_id: route.path_id,
                weight: 1,
            }],
            best: route,
        }
    }

    /// Wrap a slice of best routes as single-next-hop install candidates.
    fn candidates(routes: Vec<Route>) -> Vec<FibInstallCandidate> {
        routes.into_iter().map(candidate).collect()
    }

    /// Build a multi-next-hop install candidate: `best` keeps its own
    /// next-hop, and `extra` next-hops are appended as equal-cost siblings
    /// (best-first ordering, matching the RIB contract).
    fn multipath_candidate(best: Route, extra: &[&str]) -> FibInstallCandidate {
        let mut next_hops = vec![FibInstallNextHop {
            next_hop: best.next_hop,
            link_local_next_hop: best.link_local_next_hop,
            next_hop_scope: best.next_hop_scope.as_deref().cloned(),
            peer: best.peer,
            path_id: best.path_id,
            weight: 1,
        }];
        for (idx, nh) in extra.iter().enumerate() {
            next_hops.push(FibInstallNextHop {
                next_hop: ip(nh),
                link_local_next_hop: None,
                next_hop_scope: None,
                peer: PeerId::from_addr(ip("198.51.100.2")),
                path_id: u32::try_from(idx).unwrap() + 1,
                weight: 1,
            });
        }
        FibInstallCandidate { next_hops, best }
    }

    /// Like [`multipath_candidate`] but with explicit per-next-hop weights:
    /// `best_weight` for the best route and `(addr, weight)` for each sibling
    /// (mirrors what the RIB produces under `link_bandwidth_weighted`).
    fn weighted_multipath_candidate(
        best: Route,
        best_weight: u16,
        extra: &[(&str, u16)],
    ) -> FibInstallCandidate {
        let mut next_hops = vec![FibInstallNextHop {
            next_hop: best.next_hop,
            link_local_next_hop: best.link_local_next_hop,
            next_hop_scope: best.next_hop_scope.as_deref().cloned(),
            peer: best.peer,
            path_id: best.path_id,
            weight: best_weight,
        }];
        for (idx, (nh, weight)) in extra.iter().enumerate() {
            next_hops.push(FibInstallNextHop {
                next_hop: ip(nh),
                link_local_next_hop: None,
                next_hop_scope: None,
                peer: PeerId::from_addr(ip("198.51.100.2")),
                path_id: u32::try_from(idx).unwrap() + 1,
                weight: *weight,
            });
        }
        FibInstallCandidate { next_hops, best }
    }

    use crate::test_support::{
        fib_route_key as key, fib_table as table, ip, route_from_peer, scoped_route,
    };

    fn v4_prefix(octet: u8, len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, octet, 0), len))
    }

    fn v6_prefix(segment: u16, len: u8) -> Prefix {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0x0db8, segment, 0, 0, 0, 0, 0),
            len,
        ))
    }

    /// Equal-cost (weight-1) next-hop from a string address — the common test shape.
    fn eq(s: &str) -> FibNextHop {
        FibNextHop::equal(ip(s))
    }

    /// Build a canonical target from equal-cost string addresses (test convenience).
    fn target_from_addrs<const N: usize>(addrs: [&str; N]) -> FibRouteTarget {
        FibRouteTarget::from_next_hops(addrs.into_iter().map(eq))
    }

    /// The next-hop addresses of a target, in canonical order (drops weights).
    fn addrs(target: &FibRouteTarget) -> Vec<IpAddr> {
        target.next_hops.iter().map(|nh| nh.addr).collect()
    }

    /// The (address, ifindex) pairs of a target, in canonical order.
    fn addr_scopes(target: &FibRouteTarget) -> Vec<(IpAddr, Option<u32>)> {
        target
            .next_hops
            .iter()
            .map(|nh| (nh.addr, nh.scope.map(|scope| scope.ifindex)))
            .collect()
    }

    /// The (address, weight) pairs of a target, in canonical order.
    fn addr_weights(target: &FibRouteTarget) -> Vec<(IpAddr, u16)> {
        target
            .next_hops
            .iter()
            .map(|nh| (nh.addr, nh.weight))
            .collect()
    }

    fn route(prefix: Prefix, next_hop: IpAddr, origin_type: RouteOrigin, path_id: u32) -> Route {
        route_from_peer(prefix, next_hop, origin_type, path_id, ip("198.51.100.1"))
    }

    fn one_route(key: FibRouteKey, next_hop: &str) -> FibRoute {
        FibRoute::new(
            key,
            "edge".to_string(),
            FibRouteTarget::single(ip(next_hop)),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        )
    }

    /// A wanted route beside another program's row at its key.
    fn kept_out(route: &FibRoute, row: &FibKernelRoute) -> FibDrop {
        FibDrop::KeptOut {
            route: route.clone(),
            why: KeptOut::Foreign(ForeignRow {
                next_hop: Some(row.target.primary()),
                metric: route.key.metric,
                protocol: row.protocol,
                ifindex: None,
                kind: "",
            }),
        }
    }

    fn kernel(next_hop: &str, protocol: u8) -> FibKernelRoute {
        FibKernelRoute {
            target: FibRouteTarget::single(ip(next_hop)),
            protocol,
        }
    }

    fn prefix_policy(
        entries: &[(Prefix, PolicyAction)],
        default_action: PolicyAction,
    ) -> Arc<PolicyChain> {
        let policy = Policy {
            entries: entries
                .iter()
                .map(|(prefix, action)| PolicyStatement {
                    prefix: Some(*prefix),
                    ge: None,
                    le: None,
                    action: *action,
                    match_community: Vec::new(),
                    match_as_path: None,
                    match_neighbor_set: None,
                    match_route_type: None,
                    match_evpn_route_type: None,
                    match_rpki_validation: None,
                    match_aspa_validation: None,
                    match_as_path_length_ge: None,
                    match_as_path_length_le: None,
                    match_local_pref_ge: None,
                    match_local_pref_le: None,
                    match_med_ge: None,
                    match_med_le: None,
                    match_next_hop: None,
                    modifications: rustbgpd_policy::RouteModifications::default(),
                })
                .collect(),
            default_action,
        };
        Arc::new(PolicyChain::new(vec![policy]))
    }

    fn policies(name: &str, chain: Arc<PolicyChain>) -> BTreeMap<String, Arc<PolicyChain>> {
        BTreeMap::from([(name.to_string(), chain)])
    }

    fn project_with_policies(
        tables: &[FibTableConfig],
        candidates: &[FibInstallCandidate],
        policies: &BTreeMap<String, Arc<PolicyChain>>,
    ) -> FibIntent {
        let mut builder = FibIntentBuilder::new(tables, &BTreeMap::new()).with_policies(policies);
        builder.push(candidates);
        builder.finish()
    }

    #[test]
    fn empty_tables_produce_empty_intent() {
        let routes = vec![route(
            v4_prefix(2, 24),
            ip("203.0.113.1"),
            RouteOrigin::Ebgp,
            0,
        )];

        let intent = project_fib_intent(&[], &candidates(routes));

        assert!(intent.routes.is_empty());
        assert_eq!(intent.drops.len(), 0);
    }

    #[test]
    fn projects_ipv4_and_ipv6_when_default_families_are_present() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast", "ipv6_unicast"])];
        let routes = vec![
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 11),
            route(
                v6_prefix(1, 48),
                ip("2001:db8:ffff::1"),
                RouteOrigin::Ibgp,
                12,
            ),
        ];

        let intent = project_fib_intent(&tables, &candidates(routes));

        assert_eq!(intent.routes.len(), 2);
        assert_eq!(intent.drops.len(), 0);
        assert!(
            intent
                .routes
                .values()
                .any(|route| route.origin_type == RouteOrigin::Ibgp && route.path_id == 12)
        );
    }

    #[test]
    fn table_family_filter_suppresses_other_family_without_drop() {
        let tables = vec![table("v4-only", 1000, 200, &["ipv4_unicast"])];
        let routes = vec![
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            route(
                v6_prefix(1, 48),
                ip("2001:db8:ffff::1"),
                RouteOrigin::Ebgp,
                0,
            ),
        ];

        let intent = project_fib_intent(&tables, &candidates(routes));

        assert_eq!(intent.routes.len(), 1);
        assert!(matches!(
            intent.routes.keys().next().unwrap().prefix,
            Prefix::V4(_)
        ));
        assert_eq!(intent.drops.len(), 0);
    }

    #[test]
    fn multiple_matching_tables_fan_out_same_best_route() {
        let tables = vec![
            table("edge-a", 1000, 200, &["ipv4_unicast"]),
            table("edge-b", 1001, 300, &["ipv4_unicast"]),
        ];
        let routes = vec![route(
            v4_prefix(2, 24),
            ip("203.0.113.1"),
            RouteOrigin::Local,
            7,
        )];

        let intent = project_fib_intent(&tables, &candidates(routes));

        assert_eq!(intent.routes.len(), 2);
        assert!(
            intent
                .routes
                .keys()
                .any(|key| key.table_id == 1000 && key.metric == 200)
        );
        assert!(
            intent
                .routes
                .keys()
                .any(|key| key.table_id == 1001 && key.metric == 300)
        );
        assert!(
            intent
                .routes
                .values()
                .all(|route| route.origin_type == RouteOrigin::Local)
        );
    }

    #[test]
    fn prefix_next_hop_family_mismatch_is_dropped() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let routes = vec![route(
            v4_prefix(2, 24),
            ip("2001:db8::1"),
            RouteOrigin::Ebgp,
            0,
        )];

        let intent = project_fib_intent(&tables, &candidates(routes));

        assert!(intent.routes.is_empty());
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::NextHopFamilyUnsupported { table_name, .. }] if table_name == "edge"
        ));
    }

    #[test]
    fn scoped_link_local_next_hop_projects_for_ipv4_prefix() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let route = scoped_route(v4_prefix(2, 24), ip("fe80::1"), 7);

        let intent = project_fib_intent(&tables, &candidates(vec![route]));

        assert_eq!(intent.routes.len(), 1);
        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            addr_scopes(&projected.target),
            vec![(ip("fe80::1"), Some(7))]
        );
        assert_eq!(intent.drops.len(), 0);
    }

    #[test]
    fn non_link_local_next_hop_scope_is_ignored() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let mut route = scoped_route(v4_prefix(2, 24), ip("192.0.2.1"), 7);
        // Nor does a companion ever become the gateway.
        route.link_local_next_hop = Some("fe80::99".parse().unwrap());

        let intent = project_fib_intent(&tables, &candidates(vec![route]));

        assert_eq!(intent.routes.len(), 1);
        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            addr_scopes(&projected.target),
            vec![(ip("192.0.2.1"), None)]
        );
        assert_eq!(intent.drops.len(), 0);
    }

    #[test]
    fn unspecified_next_hop_is_dropped_explicitly() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let routes = vec![route(
            v4_prefix(2, 24),
            ip("0.0.0.0"),
            RouteOrigin::Local,
            0,
        )];

        let intent = project_fib_intent(&tables, &candidates(routes));

        assert!(intent.routes.is_empty());
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::NextHopUnspecified { table_name, next_hop, .. }]
                if table_name == "edge" && *next_hop == ip("0.0.0.0")
        ));
    }

    /// A prefix of `[[networks]]` becomes best while the table has a received
    /// route for it: the row moves to the configured next hop, or goes away
    /// when there is none.
    #[test]
    fn a_configured_network_takes_over_the_row_of_a_received_route() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let installed = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(installed.key, installed.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                installed.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let take_over = |next_hop| {
            let best = route(v4_prefix(2, 24), ip(next_hop), RouteOrigin::Local, 0);
            compute_fib_diff(
                &project_fib_intent(&tables, &candidates(vec![best])),
                &owned,
                &kernel,
            )
        };

        let without = take_over("0.0.0.0");
        assert_eq!(without.ops, vec![FibOp::Remove(installed.clone())]);
        assert!(matches!(
            without.drops.as_slice(),
            [FibDrop::NextHopUnspecified { .. }]
        ));

        let with = take_over("203.0.113.9");
        assert!(
            matches!(with.ops.as_slice(), [FibOp::Replace { .. }]),
            "{:?}",
            with.ops
        );
        assert_eq!(with.drops, vec![]);
    }

    #[test]
    fn link_local_next_hop_without_scope_is_dropped_explicitly() {
        let tables = vec![table("edge", 1000, 200, &["ipv4_unicast"])];
        let routes = vec![route(v4_prefix(2, 24), ip("fe80::1"), RouteOrigin::Ebgp, 0)];

        let intent = project_fib_intent(&tables, &candidates(routes));

        assert!(intent.routes.is_empty());
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::LinkLocalNextHopScopeMissing { table_name, next_hop, .. }]
                if table_name == "edge" && *next_hop == ip("fe80::1")
        ));
    }

    #[test]
    fn fib_route_layout_is_40_bytes() {
        assert!(size_of::<FibRoute>() <= 40);
    }
    #[test]
    fn kernel_rows_keep_shared_forwarding_values() {
        assert!(size_of::<FibKernelRoute>() <= 16);
        let target = FibRouteTarget::single(ip("192.0.2.1"));
        let copy = target.clone();
        assert!(std::ptr::eq(
            target.next_hops.as_ptr(),
            copy.next_hops.as_ptr()
        ));
    }

    /// A route learned from a link-local neighbor projects with the
    /// interface its session recorded, on installed rows and on drops;
    /// numbered rows carry none.
    #[test]
    fn projected_rows_carry_a_scoped_source_interface() {
        let scoped = |prefix| {
            let mut route = route_from_peer(
                prefix,
                ip("203.0.113.1"),
                RouteOrigin::Ebgp,
                0,
                ip("fe80::1"),
            );
            // The session's own context includes its negotiated ASN.
            route.aspa_context = AspaContextId::intern_scoped(
                AspaValidationContext {
                    neighbor_asn: Some(64_512),
                    ..AspaValidationContext::default()
                },
                Some("eth0"),
            );
            route
        };
        let routes = vec![
            scoped(v4_prefix(2, 24)),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
        ];
        let open = table("edge", 1000, 200, &["ipv4_unicast"]);
        let intent = project_fib_intent(std::slice::from_ref(&open), &candidates(routes.clone()));
        let rows: Vec<_> = intent
            .routes
            .values()
            .map(|route| (route.peer, route.peer_scope))
            .collect();
        assert_eq!(
            rows,
            [
                (ip("fe80::1"), interface_scope("eth0")),
                (ip("198.51.100.1"), AspaContextId::DEFAULT)
            ]
        );

        let mut numbered_only = open;
        numbered_only.allowed_neighbors = vec!["198.51.100.1".to_string()];
        let intent = project_fib_intent(&[numbered_only], &candidates(routes));
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::PeerNotAllowed { peer, peer_scope, .. }]
                if *peer == ip("fe80::1") && peer_scope.peer_interface().as_deref() == Some("eth0")
        ));
    }

    #[test]
    fn neighbor_allow_list_filters_fib_candidates() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.allowed_neighbors = vec!["198.51.100.2".to_string()];
        let routes = vec![
            route_from_peer(
                v4_prefix(2, 24),
                ip("203.0.113.1"),
                RouteOrigin::Ebgp,
                0,
                ip("198.51.100.1"),
            ),
            route_from_peer(
                v4_prefix(3, 24),
                ip("203.0.113.2"),
                RouteOrigin::Ebgp,
                0,
                ip("198.51.100.2"),
            ),
        ];

        let intent = project_fib_intent(&[table], &candidates(routes));

        assert_eq!(intent.routes.len(), 1);
        assert!(
            intent
                .routes
                .keys()
                .any(|key| key.prefix == v4_prefix(3, 24))
        );
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::PeerNotAllowed { peer, .. }] if *peer == ip("198.51.100.1")
        ));
    }

    /// Two neighbors that share a link-local address on different
    /// interfaces are filtered by their own peer groups.
    #[test]
    fn peer_group_allow_list_keeps_same_address_neighbors_apart() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.allowed_peer_groups = vec!["edge".to_string()];
        let link_local = ip("fe80::1");
        let eth0 = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
            link_local,
            Some("eth0"),
            None,
        ));
        let eth1 = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
            link_local,
            Some("eth1"),
            None,
        ));
        let routes = [(eth0, 2), (eth1, 3)]
            .into_iter()
            .map(|(peer, octet)| {
                let mut route = route_from_peer(
                    v4_prefix(octet, 24),
                    ip("203.0.113.1"),
                    RouteOrigin::Ebgp,
                    0,
                    link_local,
                );
                route.peer = peer;
                route
            })
            .collect();
        let peer_groups = BTreeMap::from([(eth0, "edge".to_string()), (eth1, "core".to_string())]);

        let intent =
            project_fib_intent_with_peer_groups(&[table], &candidates(routes), &peer_groups);

        assert_eq!(
            intent
                .routes
                .keys()
                .map(|key| key.prefix)
                .collect::<Vec<_>>(),
            [v4_prefix(2, 24)]
        );
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::PeerNotAllowed { prefix, .. }] if *prefix == v4_prefix(3, 24)
        ));
        assert!(eth0.release() && eth1.release());
    }

    #[test]
    fn peer_group_allow_list_uses_current_rib_peer_group_map() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.allowed_peer_groups = vec!["transit".to_string()];
        let routes = vec![
            route_from_peer(
                v4_prefix(2, 24),
                ip("203.0.113.1"),
                RouteOrigin::Ebgp,
                0,
                ip("198.51.100.1"),
            ),
            route_from_peer(
                v4_prefix(3, 24),
                ip("203.0.113.2"),
                RouteOrigin::Ebgp,
                0,
                ip("198.51.100.2"),
            ),
        ];
        let peer_groups = BTreeMap::from([
            (PeerId::from_addr(ip("198.51.100.1")), "ix".to_string()),
            (PeerId::from_addr(ip("198.51.100.2")), "transit".to_string()),
        ]);

        let intent =
            project_fib_intent_with_peer_groups(&[table], &candidates(routes), &peer_groups);

        assert_eq!(intent.routes.len(), 1);
        assert!(
            intent
                .routes
                .keys()
                .any(|key| key.prefix == v4_prefix(3, 24))
        );
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::PeerNotAllowed { peer, .. }] if *peer == ip("198.51.100.1")
        ));
    }

    #[test]
    fn route_count_limit_is_fail_closed_per_table() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let routes = vec![
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
        ];

        let intent = project_fib_intent(&[table], &candidates(routes));

        assert!(intent.routes.is_empty());
        assert_eq!(intent.drops.len(), 2);
        assert!(intent.drops.iter().all(|drop| matches!(
            drop,
            FibDrop::RouteLimitExceeded {
                table_name,
                limit: 1,
                ..
            } if table_name == "edge"
        )));
    }

    #[test]
    fn freezing_one_table_across_pages_keeps_the_other_projection() {
        let mut limited = table("limited", 1000, 200, &["ipv4_unicast"]);
        limited.max_routes = Some(1);
        let open = table("open", 1001, 200, &["ipv4_unicast"]);
        let candidates = candidates(vec![
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(4, 24), ip("203.0.113.3"), RouteOrigin::Ebgp, 0),
        ]);
        let expected = project_fib_intent(std::slice::from_ref(&open), &candidates);
        for tables in [[limited.clone(), open.clone()], [open, limited]] {
            let mut builder = FibIntentBuilder::new(&tables, &BTreeMap::new());
            for page in candidates.chunks(1) {
                builder.push(page);
            }
            let intent = builder.finish();
            assert_eq!(intent.routes, expected.routes);
            assert_eq!(intent.drops.len(), 3);
            assert_eq!(intent.retained_keys.len(), 3);
            assert!(intent.retained_keys.iter().all(|k| k.table_id == 1000));
        }
    }

    #[test]
    fn streaming_projection_matches_static_projection_across_page_boundary() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(2);
        let candidates = candidates(vec![
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(4, 24), ip("203.0.113.3"), RouteOrigin::Ebgp, 0),
        ]);
        let expected = project_fib_intent(&[table.clone()], &candidates);
        let mut builder = FibIntentBuilder::new(&[table], &BTreeMap::new());
        builder.push(&candidates[..1]);
        builder.push(&candidates[1..]);
        assert_eq!(builder.finish(), expected);
    }

    #[test]
    fn route_count_limit_caps_status_drops_but_keeps_eligible_keys() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let routes = (0..150)
            .map(|octet| {
                route(
                    v4_prefix(octet, 24),
                    ip("203.0.113.1"),
                    RouteOrigin::Ebgp,
                    0,
                )
            })
            .collect::<Vec<_>>();

        let intent = project_fib_intent(&[table], &candidates(routes));

        assert!(intent.routes.is_empty());
        assert!(intent.frozen_tables.contains_key(&FibTableKey {
            table_id: 1000,
            metric: 200,
        }));
        assert_eq!(intent.retained_keys.len(), 150);
        assert_eq!(
            intent
                .drops
                .iter()
                .filter(|drop| matches!(drop, FibDrop::RouteLimitExceeded { .. }))
                .count(),
            MAX_SAMPLED_DROPS_PER_TABLE_REASON
        );
        let FibDrop::RouteLimitExceeded {
            limit,
            sampled_rows,
            suppressed_rows,
            total_rows,
            sample_limit,
            ..
        } = &intent.drops[0]
        else {
            panic!("first drop should carry route-limit sampling metadata");
        };
        assert_eq!(*limit, 1);
        assert_eq!(
            *sampled_rows,
            u64::try_from(MAX_SAMPLED_DROPS_PER_TABLE_REASON).unwrap()
        );
        assert_eq!(*suppressed_rows, 22);
        assert_eq!(*total_rows, 150);
        assert_eq!(
            *sample_limit,
            u32::try_from(MAX_SAMPLED_DROPS_PER_TABLE_REASON).unwrap()
        );
    }

    #[test]
    fn route_count_limit_freezes_existing_owned_rows() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let existing = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let routes = vec![
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
        ];
        let intent = project_fib_intent(&[table], &candidates(routes));
        let owned = FibOwnedState {
            routes: BTreeMap::from([(existing.key, existing.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                existing.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops.len(), 0);
        assert_eq!(plan.drops.len(), 1);
        assert!(matches!(
            plan.drops.as_slice(),
            [FibDrop::RouteLimitExceeded { key: dropped_key, .. }]
                if *dropped_key == key(v4_prefix(3, 24))
        ));
    }

    #[test]
    fn route_count_limit_still_withdraws_owned_rows_that_left_the_rib() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let withdrawn = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let routes = vec![
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(4, 24), ip("203.0.113.3"), RouteOrigin::Ebgp, 0),
        ];
        let intent = project_fib_intent(&[table], &candidates(routes));
        let owned = FibOwnedState {
            routes: BTreeMap::from([(withdrawn.key, withdrawn.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                withdrawn.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Remove(withdrawn)]);
        assert_eq!(plan.drops.len(), 2);
        assert!(plan.drops.iter().all(|drop| matches!(
            drop,
            FibDrop::RouteLimitExceeded {
                table_name,
                limit: 1,
                ..
            } if table_name == "edge"
        )));
    }

    #[test]
    fn route_count_limit_still_detects_drifted_owned_rows() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let existing = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let routes = vec![
            route(v4_prefix(2, 24), ip("203.0.113.9"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
        ];
        let intent = project_fib_intent(&[table], &candidates(routes));
        let owned = FibOwnedState {
            routes: BTreeMap::from([(existing.key, existing.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                existing.key,
                kernel("203.0.113.8", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Forget(existing.key)]);
        assert!(plan.drops.iter().any(
            |drop| matches!(drop, FibDrop::OwnedRouteDrifted { route } if route.key == existing.key)
        ));
        assert!(plan
            .drops
            .iter()
            .any(|drop| matches!(drop, FibDrop::RouteLimitExceeded { key: dropped_key, .. } if *dropped_key == key(v4_prefix(3, 24)))));
    }

    #[test]
    fn route_count_limit_restores_missing_owned_rows() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(1);
        let existing = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let routes = vec![
            route(v4_prefix(2, 24), ip("203.0.113.9"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
        ];
        let intent = project_fib_intent(&[table], &candidates(routes));
        let owned = FibOwnedState {
            routes: BTreeMap::from([(existing.key, existing.clone())]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &FibKernelSnapshot::default());

        assert_eq!(plan.ops, vec![FibOp::Add(existing)]);
        assert!(plan
            .drops
            .iter()
            .any(|drop| matches!(drop, FibDrop::RouteLimitExceeded { key: dropped_key, .. } if *dropped_key == key(v4_prefix(3, 24)))));
    }

    #[test]
    fn route_count_at_limit_installs_candidates() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.max_routes = Some(2);
        let routes = vec![
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            route(v4_prefix(3, 24), ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
        ];

        let intent = project_fib_intent(&[table], &candidates(routes));

        assert_eq!(intent.routes.len(), 2);
        assert_eq!(intent.drops.len(), 0);
    }

    #[test]
    fn pending_operations_store_only_keys_across_pages() {
        let mut intent = FibIntent::default();
        for i in 0..8193 {
            let route = one_route(key(v6_prefix(i, 48)), "2001:db8::1");
            intent.routes.insert(route.key, route);
        }
        let owned = FibOwnedState::default();
        let plan = super::compute_fib_diff(&intent, &owned, &FibKernelSnapshot::default());
        assert_eq!(plan.ops.len(), intent.routes.len());
        let bytes: usize = plan.ops.iter().map(std::mem::size_of_val).sum();
        assert!(bytes <= 40 * intent.routes.len(), "{bytes} pending bytes");
        assert!(plan.ops.0.iter().all(|page| page.capacity() <= 4096));
        for (op, route) in plan.ops.iter().zip(intent.routes.values()) {
            assert_eq!(op.expand(&intent, &owned), FibOp::Add(route.clone()));
        }
    }

    #[test]
    fn steady_pages_reuse_owned_values_but_repair_missing_kernel_rows() {
        let tables = [table("edge", 1000, 200, &["ipv4_unicast"])];
        let rows = candidates(
            (1..=32)
                .map(|i| route(v4_prefix(i, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0))
                .collect(),
        );
        let mut owned = FibOwnedState {
            routes: project_fib_intent(&tables, &rows).routes,
            ..Default::default()
        };
        let mut builder = FibIntentBuilder::new(&tables, &BTreeMap::new());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        for page in rows.chunks(8) {
            assert!(builder.push_until(page, deadline, &mut owned));
        }
        let intent = builder.finish();
        assert_eq!(intent.routes.len(), 0, "duplicate desired route values");
        assert!(intent.retained_keys.is_empty());
        assert!(owned.routes.values().all(FibRoute::wanted));
        let plan = compute_fib_diff(&intent, &owned, &FibKernelSnapshot::default());
        assert_eq!(plan.ops.len(), 32);
        assert!(plan.ops.iter().all(|op| matches!(op, FibOp::Add(_))));
    }

    #[test]
    fn fib_route_want_marks_are_scratch_only() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        assert!(!route.wanted());
        assert!(route.mark_wanted());
        assert!(!route.mark_wanted());
        assert!(route.wanted());
        let cloned = route.clone();
        assert!(!cloned.wanted());
        assert_eq!(route, cloned, "equality ignores the scratch mark");
        route.clear_wanted();
        assert!(!route.wanted());
    }

    #[test]
    fn exact_revalidation_replaces_page_want_marks_for_its_prefixes() {
        let tables = [table("edge", 1000, 200, &["ipv4_unicast"])];
        let p1 = v4_prefix(2, 24);
        let p2 = v4_prefix(3, 24);
        let rows = candidates(vec![
            route(p1, ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            route(p2, ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
        ]);
        let mut owned = FibOwnedState {
            routes: project_fib_intent(&tables, &rows).routes,
            ..Default::default()
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut page_builder = FibIntentBuilder::new(&tables, &BTreeMap::new());
        assert!(page_builder.push_until(&rows, deadline, &mut owned));
        let mut page = page_builder.finish();
        assert!(owned.routes.values().all(FibRoute::wanted));

        // A confirmed exact result takes the place of the page mark.
        let mut exact_builder = FibIntentBuilder::new_exact(&tables, &BTreeMap::new());
        assert!(exact_builder.push_until(&rows[..1], deadline, &mut owned));
        let exact = exact_builder.finish();
        let confirmed = page.merge_exact(exact, &BTreeSet::from([p1]), &owned);
        assert_eq!(confirmed, BTreeSet::from([key(p1)]));
        assert!(page.retained_keys.contains(&key(p1)));
        assert!(
            owned.routes[&key(p2)].wanted(),
            "prefix outside exact_present keeps its page mark"
        );

        // Exact rejects p2: page mark for p2 is cleared, p1 stays wanted.
        let rejected = page.merge_exact(FibIntent::default(), &BTreeSet::from([p2]), &owned);
        assert!(rejected.is_empty());
        assert!(page.retained_keys.contains(&key(p1)));
        assert!(!owned.routes[&key(p2)].wanted());
    }

    #[test]
    fn desired_absent_from_owned_and_kernel_emits_add() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let intent = FibIntent {
            routes: BTreeMap::from([(route.key, route.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(
            &intent,
            &FibOwnedState::default(),
            &FibKernelSnapshot::default(),
        );

        assert_eq!(plan.ops, vec![FibOp::Add(route)]);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn desired_owned_with_same_kernel_value_is_noop() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                route.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(route.key, route)]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops.len(), 0);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn desired_owned_with_same_value_but_changed_provenance_emits_adopt() {
        let key = key(v4_prefix(2, 24));
        let owned_route = one_route(key, "203.0.113.1");
        let mut desired = owned_route.clone();
        desired.peer = ip("198.51.100.9");
        desired.origin_type = RouteOrigin::Ibgp;
        desired.path_id = 7;
        let owned = FibOwnedState {
            routes: BTreeMap::from([(key, owned_route)]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(key, desired.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Adopt(desired)]);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn desired_owned_with_changed_kernel_value_emits_replace() {
        let previous = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let desired = one_route(previous.key, "203.0.113.2");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(previous.key, previous.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                previous.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(desired.key, desired.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Replace { previous, desired }]);
        assert_eq!(plan.drops.len(), 0);
    }

    /// Our row stands in front of another program's row, and the read shows
    /// only the other one. The rows of a later read take its place.
    #[test]
    fn a_later_read_replaces_the_rows_of_an_unsettled_key() {
        let ours = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(ours.key, ours.clone())]),
            ..Default::default()
        };
        let other = kernel("203.0.113.2", 4);
        let mut read = FibKernelSnapshot {
            routes: BTreeMap::from([(ours.key, other.clone())]),
            nexthop_object_rows: BTreeSet::from([(ours.key, 0)]),
            ..Default::default()
        };
        let later = FibKernelSnapshot {
            routes: BTreeMap::from([(
                ours.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            aliases: BTreeMap::from([(ours.key, vec![other])]),
            nexthop_object_rows: BTreeSet::from([(ours.key, 1)]),
            ..Default::default()
        };
        assert_eq!(
            read.unsettled_keys(&owned, Some(&FibIntent::default())),
            [ours.key]
        );
        read.update_key(ours.key, &later);
        assert_eq!(read, later);
        assert_eq!(read.unsettled_keys(&owned, None), []);

        // A missing row counts only when ownership would end with it.
        let none = FibKernelSnapshot::default();
        assert_eq!(
            none.unsettled_keys(&owned, Some(&FibIntent::default())),
            [ours.key]
        );
        assert_eq!(none.unsettled_keys(&owned, None), [ours.key]);
        read.update_key(ours.key, &none);
        assert_eq!(read, later);
    }

    #[test]
    fn frozen_table_never_emits_replace_even_when_desired_route_present() {
        let previous = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let desired = one_route(previous.key, "203.0.113.2");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(previous.key, previous.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                previous.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(desired.key, desired)]),
            drops: vec![],
            frozen_tables: BTreeMap::from([(previous.key.table_key(), 1)]),
            retained_keys: BTreeSet::from([previous.key]),
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert!(
            plan.ops.is_empty(),
            "frozen table must not emit Replace or Adopt: {:?}",
            plan.ops
        );
        assert_eq!(plan.drops.len(), 0);
    }

    fn project_fib_exact_intent(
        tables: &[FibTableConfig],
        candidates: &[FibInstallCandidate],
    ) -> (FibIntent, BTreeSet<Prefix>) {
        let present = candidates.iter().map(|c| c.best.prefix).collect();
        let mut builder = FibIntentBuilder::new_exact(tables, &BTreeMap::new());
        builder.push(candidates);
        (builder.finish(), present)
    }

    #[test]
    fn merge_exact_keeps_frozen_table_frozen_and_preserves_page_filter_drops() {
        let p1 = v4_prefix(2, 24);
        let p2 = v4_prefix(3, 24);
        let p3 = v4_prefix(4, 24);
        let key_a_p1 = FibRouteKey {
            table_id: 1000,
            metric: 200,
            prefix: p1,
        };
        let key_a_p3 = FibRouteKey {
            table_id: 1000,
            metric: 200,
            prefix: p3,
        };
        let table_b_key = FibTableKey {
            table_id: 2000,
            metric: 200,
        };
        let mut page_intent = FibIntent {
            protected: BTreeSet::new(),
            routes: BTreeMap::new(),
            drops: vec![FibDrop::PeerNotAllowed {
                table_name: "b".to_string(),
                table_key: table_b_key,
                prefix: p1,
                peer: ip("198.51.100.2"),
                peer_scope: AspaContextId::DEFAULT,
                sampling: FibDropSampling::new(1, 1),
            }],
            filter_drop_totals: BTreeMap::from([(
                (table_b_key, FibFilterDropKind::PeerNotAllowed),
                1,
            )]),
            frozen_tables: BTreeMap::from([(key_a_p1.table_key(), 1)]),
            retained_keys: BTreeSet::from([key_a_p1]),
        };
        let exact_intent = FibIntent {
            routes: BTreeMap::from([
                (key_a_p1, one_route(key_a_p1, "203.0.113.2")),
                (key_a_p3, one_route(key_a_p3, "203.0.113.3")),
            ]),
            ..FibIntent::default()
        };
        let exact_present = BTreeSet::from([p1, p2, p3]);

        let restored =
            page_intent.merge_exact(exact_intent, &exact_present, &FibOwnedState::default());

        assert!(
            page_intent.routes.is_empty(),
            "frozen table routes must stay empty after exact merge: {:?}",
            page_intent.routes
        );
        assert_eq!(
            page_intent.retained_keys,
            BTreeSet::from([key_a_p1, key_a_p3]),
            "missed key in frozen table preserves eligibility"
        );
        assert_eq!(restored, BTreeSet::from([key_a_p1, key_a_p3]));
        assert_eq!(
            page_intent.drops.len(),
            1,
            "exact pass keeps no filter drops; page walk drop for (b, p1) stays intact"
        );
    }

    #[test]
    fn merge_exact_freezing_page_table_creates_bounded_drops_and_counts_unique_keys() {
        let p = v4_prefix(2, 24);
        let q = v4_prefix(3, 24);
        let r = v4_prefix(4, 24);
        let mut table_a = table("a", 1000, 200, &["ipv4_unicast"]);
        table_a.max_routes = Some(1);

        // Page walk finds unowned R (within cap 1, not frozen).
        let mut page_intent = project_fib_intent(
            std::slice::from_ref(&table_a),
            &candidates(vec![route(r, ip("203.0.113.4"), RouteOrigin::Ebgp, 0)]),
        );
        assert_eq!(page_intent.frozen_tables.len(), 0);
        assert_eq!(page_intent.routes.len(), 1);

        // Exact lookup finds P and Q (exceeds cap 1, freezes A in exact only).
        let (exact_intent, exact_present) = project_fib_exact_intent(
            &[table_a],
            &candidates(vec![
                route(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
                route(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0),
            ]),
        );
        assert!(exact_intent.frozen_tables.contains_key(&FibTableKey {
            table_id: 1000,
            metric: 200,
        }));

        let _ = page_intent.merge_exact(exact_intent, &exact_present, &FibOwnedState::default());

        assert!(
            page_intent.routes.is_empty(),
            "newly frozen table must have no routes left in intent.routes"
        );
        assert_eq!(
            page_intent.retained_keys,
            BTreeSet::from([key(p), key(q), key(r)]),
            "merged eligible set must include R, P, and Q"
        );
        let limit_drops: Vec<_> = page_intent
            .drops
            .iter()
            .filter_map(|drop| match drop {
                FibDrop::RouteLimitExceeded {
                    key: drop_key,
                    sampled_rows,
                    suppressed_rows,
                    total_rows,
                    ..
                } => Some((*drop_key, *sampled_rows, *suppressed_rows, *total_rows)),
                _ => None,
            })
            .collect();
        assert_eq!(
            limit_drops.len(),
            3,
            "moved page route R must also produce a RouteLimitExceeded drop: {limit_drops:?}"
        );
        assert!(
            limit_drops.iter().any(|(drop_key, ..)| *drop_key == key(r)),
            "R must appear in RouteLimitExceeded drops: {limit_drops:?}"
        );
        for &(_, sampled_rows, suppressed_rows, total_rows) in &limit_drops {
            assert_eq!(sampled_rows, 3);
            assert_eq!(suppressed_rows, 0);
            assert_eq!(total_rows, 3);
        }
    }

    #[test]
    fn merge_exact_freezing_page_table_deduplicates_overlapping_keys_and_respects_sample_cap() {
        let mut table_a = table("a", 1000, 200, &["ipv4_unicast"]);
        table_a.max_routes = Some(100);

        // Page walk finds 80 routes (octets 0..80, within cap 100).
        let page_routes: Vec<_> = (0u8..80)
            .map(|octet| {
                route(
                    v4_prefix(octet, 24),
                    ip("203.0.113.1"),
                    RouteOrigin::Ebgp,
                    0,
                )
            })
            .collect();
        let mut page_intent =
            project_fib_intent(std::slice::from_ref(&table_a), &candidates(page_routes));
        assert_eq!(page_intent.frozen_tables.len(), 0);

        // Exact lookup finds 110 routes (octets 50..160, overlapping 50..80,
        // exceeding cap 100 so exact freezes table A).
        let exact_routes: Vec<_> = (50u8..160)
            .map(|octet| {
                route(
                    v4_prefix(octet, 24),
                    ip("203.0.113.2"),
                    RouteOrigin::Ebgp,
                    0,
                )
            })
            .collect();
        let (exact_intent, exact_present) =
            project_fib_exact_intent(&[table_a], &candidates(exact_routes));
        assert!(exact_intent.frozen_tables.contains_key(&FibTableKey {
            table_id: 1000,
            metric: 200,
        }));

        let _ = page_intent.merge_exact(exact_intent, &exact_present, &FibOwnedState::default());

        assert_eq!(page_intent.routes.len(), 0);
        assert_eq!(
            page_intent.retained_keys.len(),
            160,
            "overlapping octets 50..80 must be counted once"
        );
        let limit_drops: Vec<_> = page_intent
            .drops
            .iter()
            .filter_map(|drop| match drop {
                FibDrop::RouteLimitExceeded {
                    sampled_rows,
                    suppressed_rows,
                    total_rows,
                    ..
                } => Some((*sampled_rows, *suppressed_rows, *total_rows)),
                _ => None,
            })
            .collect();
        assert_eq!(limit_drops.len(), MAX_SAMPLED_DROPS_PER_TABLE_REASON);
        let expected_sampled = u64::try_from(MAX_SAMPLED_DROPS_PER_TABLE_REASON).unwrap();
        for &(sampled_rows, suppressed_rows, total_rows) in &limit_drops {
            assert_eq!(sampled_rows, expected_sampled);
            assert_eq!(suppressed_rows, 160 - expected_sampled);
            assert_eq!(total_rows, 160);
        }
    }

    #[test]
    fn merge_exact_replaces_stale_page_peer_rejections_when_exact_freezes_table() {
        let allowed_peer = ip("198.51.100.1");
        let disallowed_peer = ip("198.51.100.2");
        let p = v4_prefix(2, 24);
        let q = v4_prefix(3, 24);
        let r = v4_prefix(4, 24);
        let mut table_a = table("a", 1000, 200, &["ipv4_unicast"]);
        table_a.max_routes = Some(1);
        table_a.allowed_neighbors = vec![allowed_peer.to_string()];

        // Page walk admits R (within cap 1) and rejects P and Q by peer policy.
        let mut page_intent = project_fib_intent(
            std::slice::from_ref(&table_a),
            &candidates(vec![
                route_from_peer(r, ip("203.0.113.4"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, disallowed_peer),
                route_from_peer(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, disallowed_peer),
            ]),
        );
        assert_eq!(page_intent.frozen_tables.len(), 0);
        assert_eq!(page_intent.drops.len(), 2);

        // Exact lookup finds P and Q now from the allowed peer, freezing table A.
        let (exact_intent, exact_present) = project_fib_exact_intent(
            &[table_a],
            &candidates(vec![
                route_from_peer(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed_peer),
            ]),
        );
        assert!(exact_intent.frozen_tables.contains_key(&FibTableKey {
            table_id: 1000,
            metric: 200,
        }));

        let _ = page_intent.merge_exact(exact_intent, &exact_present, &FibOwnedState::default());

        assert_eq!(page_intent.routes.len(), 0);
        assert_eq!(
            page_intent.retained_keys,
            BTreeSet::from([key(p), key(q), key(r)])
        );
        assert!(
            !page_intent
                .drops
                .iter()
                .any(|drop| matches!(drop, FibDrop::PeerNotAllowed { .. })),
            "stale page PeerNotAllowed drops must be replaced by exact drops: {:?}",
            page_intent.drops
        );
        let limit_drops: Vec<_> = page_intent
            .drops
            .iter()
            .filter_map(|drop| match drop {
                FibDrop::RouteLimitExceeded {
                    key: drop_key,
                    sampled_rows,
                    suppressed_rows,
                    total_rows,
                    ..
                } => Some((*drop_key, *sampled_rows, *suppressed_rows, *total_rows)),
                _ => None,
            })
            .collect();
        assert_eq!(limit_drops.len(), 3, "{limit_drops:?}");
        for expected_key in [key(p), key(q), key(r)] {
            assert!(
                limit_drops.iter().any(|(k, ..)| *k == expected_key),
                "missing RouteLimitExceeded for {expected_key:?}: {limit_drops:?}"
            );
        }
        for &(_, sampled_rows, suppressed_rows, total_rows) in &limit_drops {
            assert_eq!(sampled_rows, 3);
            assert_eq!(suppressed_rows, 0);
            assert_eq!(total_rows, 3);
        }
    }

    #[test]
    fn merge_exact_clears_accepted_page_rejection_and_decrements_total() {
        let allowed_peer = ip("198.51.100.1");
        let disallowed_peer = ip("198.51.100.2");
        let p = v4_prefix(2, 24);
        let q = v4_prefix(3, 24);
        let mut table_a = table("a", 1000, 200, &["ipv4_unicast"]);
        table_a.allowed_neighbors = vec![allowed_peer.to_string()];

        // Page walk rejects both P and Q with PeerNotAllowed.
        let mut page_intent = project_fib_intent(
            std::slice::from_ref(&table_a),
            &candidates(vec![
                route_from_peer(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, disallowed_peer),
                route_from_peer(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, disallowed_peer),
            ]),
        );
        assert_eq!(page_intent.drops.len(), 2);

        // Exact lookup rejects P (exact keeps no filter rejection rows) and
        // accepts Q with a valid next hop.
        let (exact_intent, exact_present) = project_fib_exact_intent(
            &[table_a],
            &candidates(vec![
                route_from_peer(p, ip("0.0.0.0"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed_peer),
            ]),
        );
        assert_eq!(exact_intent.drops.len(), 0);

        let _ = page_intent.merge_exact(exact_intent, &exact_present, &FibOwnedState::default());

        assert!(page_intent.routes.contains_key(&key(q)));
        assert!(!page_intent.routes.contains_key(&key(p)));
        assert!(
            matches!(
                page_intent.drops.as_slice(),
                [FibDrop::PeerNotAllowed { prefix, sampling, .. }]
                    if *prefix == p && sampling.sampled_rows == 1 && sampling.total_rows == 1
            ),
            "Q's accepted example must be removed and P's page drop re-annotated: {:?}",
            page_intent.drops
        );
        assert_eq!(
            page_intent
                .filter_drop_totals
                .get(&(key(p).table_key(), FibFilterDropKind::PeerNotAllowed))
                .copied(),
            Some(1)
        );
    }

    #[test]
    fn merge_exact_removes_explicitly_rejected_page_route_and_frozen_key() {
        let allowed_peer = ip("198.51.100.1");
        let disallowed_peer = ip("198.51.100.2");
        let p = v4_prefix(2, 24);
        let q = v4_prefix(3, 24);
        let r = v4_prefix(4, 24);
        let s = v4_prefix(5, 24);

        // 1. Non-frozen table: page accepts P and S; exact explicitly rejects P
        //    (disallowed peer) and does not mention S. P must leave routes; S stays.
        let mut open_table = table("a", 1000, 200, &["ipv4_unicast"]);
        open_table.allowed_neighbors = vec![allowed_peer.to_string()];
        let mut open_page = project_fib_intent(
            std::slice::from_ref(&open_table),
            &candidates(vec![
                route_from_peer(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(s, ip("203.0.113.5"), RouteOrigin::Ebgp, 0, allowed_peer),
            ]),
        );
        let (open_exact, open_present) = project_fib_exact_intent(
            &[open_table],
            &candidates(vec![route_from_peer(
                p,
                ip("203.0.113.2"),
                RouteOrigin::Ebgp,
                0,
                disallowed_peer,
            )]),
        );
        let _ = open_page.merge_exact(open_exact, &open_present, &FibOwnedState::default());
        assert!(!open_page.routes.contains_key(&key(p)));
        assert!(open_page.routes.contains_key(&key(s)));

        // 2. Exact-only freeze: page accepts R (within cap 1); exact explicitly
        //    rejects R while accepting P and Q (freezing the table).
        let mut capped = table("a", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(1);
        capped.allowed_neighbors = vec![allowed_peer.to_string()];
        let mut freeze_page = project_fib_intent(
            std::slice::from_ref(&capped),
            &candidates(vec![route_from_peer(
                r,
                ip("203.0.113.4"),
                RouteOrigin::Ebgp,
                0,
                allowed_peer,
            )]),
        );
        let (freeze_exact, freeze_present) = project_fib_exact_intent(
            std::slice::from_ref(&capped),
            &candidates(vec![
                route_from_peer(r, ip("203.0.113.4"), RouteOrigin::Ebgp, 0, disallowed_peer),
                route_from_peer(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed_peer),
            ]),
        );
        let _ = freeze_page.merge_exact(freeze_exact, &freeze_present, &FibOwnedState::default());
        assert_eq!(freeze_page.retained_keys, BTreeSet::from([key(p), key(q)]));
        let limit_totals: Vec<_> = freeze_page
            .drops
            .iter()
            .filter_map(|drop| match drop {
                FibDrop::RouteLimitExceeded {
                    key: drop_key,
                    total_rows,
                    ..
                } => Some((*drop_key, *total_rows)),
                _ => None,
            })
            .collect();
        assert_eq!(limit_totals, vec![(key(p), 2), (key(q), 2)]);

        // 3. Already-frozen table: page freezes on P and Q; exact explicitly rejects P.
        let mut already_frozen_page = project_fib_intent(
            std::slice::from_ref(&capped),
            &candidates(vec![
                route_from_peer(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed_peer),
            ]),
        );
        let (already_frozen_exact, already_frozen_present) = project_fib_exact_intent(
            &[capped],
            &candidates(vec![route_from_peer(
                p,
                ip("203.0.113.2"),
                RouteOrigin::Ebgp,
                0,
                disallowed_peer,
            )]),
        );
        let _ = already_frozen_page.merge_exact(
            already_frozen_exact,
            &already_frozen_present,
            &FibOwnedState::default(),
        );
        assert_eq!(already_frozen_page.retained_keys, BTreeSet::from([key(q)]));
    }

    #[test]
    fn merge_exact_clears_stale_peer_rejection_when_both_passes_freeze_same_table() {
        let allowed_peer = ip("198.51.100.1");
        let disallowed_peer = ip("198.51.100.2");
        let p = v4_prefix(2, 24);
        let q = v4_prefix(3, 24);
        let r = v4_prefix(4, 24);
        let s = v4_prefix(5, 24);
        let mut capped = table("a", 1000, 200, &["ipv4_unicast"]);
        capped.max_routes = Some(1);
        capped.allowed_neighbors = vec![allowed_peer.to_string()];

        // Page walk freezes table on P and Q, and rejects R as PeerNotAllowed.
        let mut page_intent = project_fib_intent(
            std::slice::from_ref(&capped),
            &candidates(vec![
                route_from_peer(p, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(q, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(r, ip("203.0.113.4"), RouteOrigin::Ebgp, 0, disallowed_peer),
            ]),
        );
        assert!(
            page_intent
                .drops
                .iter()
                .any(|drop| matches!(drop, FibDrop::PeerNotAllowed { prefix, .. } if *prefix == r))
        );

        // Exact pass ALSO freezes the same table, now accepting R and S.
        let (exact_intent, exact_present) = project_fib_exact_intent(
            &[capped],
            &candidates(vec![
                route_from_peer(r, ip("203.0.113.4"), RouteOrigin::Ebgp, 0, allowed_peer),
                route_from_peer(s, ip("203.0.113.5"), RouteOrigin::Ebgp, 0, allowed_peer),
            ]),
        );
        assert!(exact_intent.frozen_tables.contains_key(&FibTableKey {
            table_id: 1000,
            metric: 200,
        }));

        let _ = page_intent.merge_exact(exact_intent, &exact_present, &FibOwnedState::default());

        assert!(
            !page_intent
                .drops
                .iter()
                .any(|drop| matches!(drop, FibDrop::PeerNotAllowed { prefix, .. } if *prefix == r)),
            "stale PeerNotAllowed for R must be cleared when exact accepts R into frozen table: {:?}",
            page_intent.drops
        );
        let limit_keys: BTreeSet<_> = page_intent
            .drops
            .iter()
            .filter_map(|drop| match drop {
                FibDrop::RouteLimitExceeded { key: drop_key, .. } => Some(*drop_key),
                _ => None,
            })
            .collect();
        assert_eq!(
            limit_keys,
            BTreeSet::from([key(p), key(q)]),
            "page walk's RouteLimitExceeded reports must remain intact"
        );
    }

    #[test]
    fn replace_is_withheld_when_kernel_drifted_away_from_owned_value() {
        // Owned T0, kernel externally drifted to a third value, and the
        // Loc-RIB best route also moved. The kernel row no longer matches
        // what this daemon owns, so it must be reported as a conflict
        // rather than overwritten.
        let key = key(v4_prefix(2, 24));
        let previous = one_route(key, "203.0.113.1");
        let desired = one_route(key, "203.0.113.2");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(key, previous.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                key,
                kernel("203.0.113.9", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(key, desired)]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Forget(previous.key)]);
        assert_eq!(
            plan.drops,
            vec![FibDrop::OwnedRouteDrifted { route: previous }]
        );
    }

    #[test]
    fn adopt_is_withheld_when_kernel_drift_matches_new_desired_value() {
        // Owned T0, kernel externally drifted to T1, and the Loc-RIB best
        // route also moved to T1. Even though no kernel update is needed,
        // the row no longer matches what this daemon owns and must not be
        // adopted as daemon-owned metadata.
        let key = key(v4_prefix(2, 24));
        let previous = one_route(key, "203.0.113.1");
        let desired = one_route(key, "203.0.113.2");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(key, previous.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                key,
                kernel("203.0.113.2", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(key, desired)]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Forget(previous.key)]);
        assert_eq!(
            plan.drops,
            vec![FibDrop::OwnedRouteDrifted { route: previous }]
        );
    }

    #[test]
    fn diff_keeps_matches_across_missing_and_foreign_rows() {
        let route = |n| one_route(key(v4_prefix(n, 24)), "203.0.113.1");
        let mut intent = FibIntent::default();
        let mut owned = FibOwnedState::default();
        let mut snapshot = FibKernelSnapshot::default();
        for r in [route(1), route(3), route(4), route(6), route(7)] {
            intent.routes.insert(r.key, r);
        }
        for r in [route(2), route(3), route(4), route(6)] {
            owned.routes.insert(r.key, r);
        }
        for n in [2, 3, 5, 6] {
            snapshot.routes.insert(
                route(n).key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            );
        }
        snapshot
            .routes
            .insert(route(1).key, kernel("203.0.113.2", 4));

        let plan = compute_fib_diff(&intent, &owned, &snapshot);
        assert_eq!(
            plan.ops,
            [
                FibOp::Remove(route(2)),
                FibOp::Add(route(4)),
                FibOp::Add(route(7))
            ]
        );
        assert_eq!(plan.drops, [kept_out(&route(1), &kernel("203.0.113.2", 4))]);
    }

    #[test]
    fn owned_route_missing_from_desired_emits_remove() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                route.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&FibIntent::default(), &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Remove(route)]);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn owned_route_missing_from_desired_with_drifted_kernel_value_releases_ownership() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                route.key,
                kernel("203.0.113.9", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&FibIntent::default(), &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Forget(route.key)]);
        assert_eq!(plan.drops, vec![FibDrop::OwnedRouteDrifted { route }]);
    }

    #[test]
    fn owned_route_changed_to_non_bgp_protocol_releases_ownership() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(route.key, kernel("203.0.113.1", 4))]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(route.key, route.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Forget(route.key)]);
        assert_eq!(plan.drops, vec![FibDrop::OwnedRouteDrifted { route }]);
    }

    #[test]
    fn foreign_kernel_route_at_desired_key_blocks_add() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(route.key, kernel("203.0.113.9", 4))]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(route.key, route.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &FibOwnedState::default(), &kernel);

        assert_eq!(plan.ops.len(), 0);
        assert_eq!(
            plan.drops,
            vec![kept_out(&route, &kernel.routes[&route.key])]
        );
    }

    #[test]
    fn preexisting_bgp_kernel_route_with_same_value_is_foreign_without_owned_state() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                route.key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(route.key, route.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &FibOwnedState::default(), &kernel);

        assert_eq!(plan.ops.len(), 0);
        assert_eq!(
            plan.drops,
            vec![kept_out(&route, &kernel.routes[&route.key])]
        );
    }

    #[test]
    fn preexisting_bgp_kernel_route_with_wrong_value_is_foreign_without_owned_state() {
        let desired = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                desired.key,
                kernel("203.0.113.9", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(desired.key, desired.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &FibOwnedState::default(), &kernel);

        assert_eq!(plan.ops.len(), 0);
        assert_eq!(
            plan.drops,
            vec![kept_out(&desired, &kernel.routes[&desired.key])]
        );
    }

    #[test]
    fn foreign_kernel_route_not_owned_and_not_desired_is_ignored() {
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(key(v4_prefix(2, 24)), kernel("203.0.113.9", 4))]),
            ..Default::default()
        };

        let plan = compute_fib_diff(&FibIntent::default(), &FibOwnedState::default(), &kernel);

        assert_eq!(plan.ops.len(), 0);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn owned_route_missing_from_kernel_readds_from_desired() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let owned = FibOwnedState {
            routes: BTreeMap::from([(route.key, route.clone())]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(route.key, route.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &FibKernelSnapshot::default());

        assert_eq!(plan.ops, vec![FibOp::Add(route)]);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn record_success_updates_owned_state_and_reports_changes() {
        let route = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let replacement = one_route(route.key, "203.0.113.2");
        let mut owned = FibOwnedState::default();

        // First insert changes content.
        assert!(record_fib_success(&mut owned, &FibOp::Add(route.clone())));
        assert_eq!(owned.routes.get(&route.key), Some(&route));

        // Re-applying the identical route (e.g. repairing a missing kernel row
        // for a route already owned) does NOT change content — the caller can
        // then skip a redundant owned-state persist.
        assert!(!record_fib_success(
            &mut owned,
            &FibOp::Adopt(route.clone())
        ));
        assert!(!record_fib_success(&mut owned, &FibOp::Add(route.clone())));
        assert_eq!(owned.routes.get(&route.key), Some(&route));

        // Replacing with different content changes it; re-replacing identically does not.
        assert!(record_fib_success(
            &mut owned,
            &FibOp::Replace {
                previous: route.clone(),
                desired: replacement.clone(),
            },
        ));
        assert_eq!(owned.routes.get(&route.key), Some(&replacement));
        assert!(!record_fib_success(
            &mut owned,
            &FibOp::Replace {
                previous: route.clone(),
                desired: replacement.clone(),
            },
        ));

        // Removing a present route changes content; removing an absent one does not.
        assert!(record_fib_success(
            &mut owned,
            &FibOp::Remove(replacement.clone())
        ));
        assert!(owned.routes.is_empty());
        assert!(!record_fib_success(
            &mut owned,
            &FibOp::Remove(replacement.clone())
        ));

        assert!(record_fib_success(&mut owned, &FibOp::Add(route.clone())));
        assert!(record_fib_success(&mut owned, &FibOp::Forget(route.key)));
        assert!(owned.routes.is_empty());
        assert!(!record_fib_success(&mut owned, &FibOp::Forget(route.key)));
    }

    #[test]
    fn target_from_next_hops_is_sorted_deduped_and_order_independent() {
        let target =
            target_from_addrs(["203.0.113.3", "203.0.113.1", "203.0.113.3", "203.0.113.2"]);
        assert_eq!(
            addrs(&target),
            vec![ip("203.0.113.1"), ip("203.0.113.2"), ip("203.0.113.3")]
        );
        // Canonical form is independent of input order.
        let reordered = target_from_addrs(["203.0.113.2", "203.0.113.3", "203.0.113.1"]);
        assert_eq!(target, reordered);
        assert_eq!(target.primary(), ip("203.0.113.1"));
    }

    #[test]
    fn target_keeps_same_link_local_address_on_distinct_ifindexes() {
        let target = FibRouteTarget::from_next_hops([
            FibNextHop::scoped(ip("fe80::1"), 7),
            FibNextHop::scoped(ip("fe80::1"), 9),
        ]);

        assert_eq!(
            addr_scopes(&target),
            vec![(ip("fe80::1"), Some(7)), (ip("fe80::1"), Some(9))]
        );
    }

    #[test]
    fn target_best_keeps_scope_when_link_local_address_is_duplicated() {
        let target = FibRouteTarget::from_set_with_best_hop(
            FibNextHop::scoped(ip("fe80::1"), 9),
            [
                FibNextHop::scoped(ip("fe80::1"), 7),
                FibNextHop::scoped(ip("fe80::1"), 9),
            ],
        );

        assert_eq!(target.primary(), ip("fe80::1"));
        assert_eq!(
            target.primary_next_hop().scope.map(|scope| scope.ifindex),
            Some(9)
        );
        assert_eq!(target.primary_next_hop().weight, 1);
    }

    #[test]
    fn ecmp_candidate_projects_multipath_target_when_enabled() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(2);
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.2"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        assert_eq!(intent.routes.len(), 1);
        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            addrs(&projected.target),
            vec![ip("203.0.113.1"), ip("203.0.113.2")]
        );
    }

    #[test]
    fn weighted_multipath_projects_per_next_hop_weights() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(2);
        // Best .1 weight 256, sibling .2 weight 64 (a 4:1 bandwidth ratio).
        let candidate = weighted_multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            256,
            &[("203.0.113.2", 64)],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        let projected = intent.routes.values().next().unwrap();
        // Canonical order is by address; weights ride along.
        assert_eq!(
            addr_weights(&projected.target),
            vec![(ip("203.0.113.1"), 256), (ip("203.0.113.2"), 64)]
        );
    }

    #[test]
    fn weighted_group_capped_to_one_normalizes_weight() {
        // A weighted two-path group, but the table only allows one path. The lone
        // survivor's weight must collapse to 1 — a single next-hop carries all
        // traffic and the kernel emits it weightless, so any other value would
        // diff forever against the dumped route.
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(1);
        let candidate = weighted_multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            256,
            &[("203.0.113.2", 64)],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            addr_weights(&projected.target),
            vec![(ip("203.0.113.1"), 1)]
        );
    }

    #[test]
    fn weight_change_breaks_target_equality_so_reconcile_reprograms() {
        // Same next-hop set, different weights ⇒ not equal, so the reconcile diff
        // emits a Replace and the kernel picks up the new distribution.
        let a = FibRouteTarget::from_next_hops([
            FibNextHop {
                addr: ip("203.0.113.1"),
                scope: None,
                weight: 256,
            },
            FibNextHop {
                addr: ip("203.0.113.2"),
                scope: None,
                weight: 64,
            },
        ]);
        let b = FibRouteTarget::from_next_hops([
            FibNextHop {
                addr: ip("203.0.113.1"),
                scope: None,
                weight: 128,
            },
            FibNextHop {
                addr: ip("203.0.113.2"),
                scope: None,
                weight: 128,
            },
        ]);
        assert_ne!(a, b);
        // Identical weights ⇒ equal, no spurious reprogram.
        let c = FibRouteTarget::from_next_hops([
            FibNextHop {
                addr: ip("203.0.113.2"),
                scope: None,
                weight: 64,
            },
            FibNextHop {
                addr: ip("203.0.113.1"),
                scope: None,
                weight: 256,
            },
        ]);
        assert_eq!(a, c);
    }

    #[test]
    fn target_clamps_weights_to_kernel_range() {
        // A corrupt/out-of-range weight (e.g. a hand-edited owned-state file) is
        // clamped into 1..=256 so the target never desires a weight the kernel's
        // u8 rtnh_hops cannot store — which would otherwise diff forever.
        let t = FibRouteTarget::from_next_hops([
            FibNextHop {
                addr: ip("203.0.113.1"),
                scope: None,
                weight: 5000,
            },
            FibNextHop {
                addr: ip("203.0.113.2"),
                scope: None,
                weight: 0,
            },
        ]);
        assert_eq!(
            addr_weights(&t),
            vec![(ip("203.0.113.1"), 256), (ip("203.0.113.2"), 1)]
        );
    }

    #[test]
    fn target_dedup_keeps_larger_weight_on_duplicate_address() {
        // Duplicate addresses only arise from corrupt persisted state or a
        // malformed kernel dump; canonicalization keeps the larger weight per
        // address (deterministic, never silently under-weights a path).
        let t = FibRouteTarget::from_next_hops([
            FibNextHop {
                addr: ip("203.0.113.1"),
                scope: None,
                weight: 64,
            },
            FibNextHop {
                addr: ip("203.0.113.1"),
                scope: None,
                weight: 200,
            },
            FibNextHop {
                addr: ip("203.0.113.2"),
                scope: None,
                weight: 100,
            },
        ]);
        assert_eq!(
            addr_weights(&t),
            vec![(ip("203.0.113.1"), 200), (ip("203.0.113.2"), 100)]
        );
    }

    #[test]
    fn projected_primary_is_best_route_next_hop_not_lowest() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(2);
        // The best route's next-hop (.5) sorts after the sibling (.1). The
        // canonical set is ascending, but the scalar representative must remain
        // the best route's next-hop so it stays consistent with the row's
        // peer / path_id / origin_type.
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.5"), RouteOrigin::Ebgp, 0),
            &["203.0.113.1"],
        );

        let intent = project_fib_intent(std::slice::from_ref(&table), &[candidate]);

        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            addrs(&projected.target),
            vec![ip("203.0.113.1"), ip("203.0.113.5")]
        );
        assert_eq!(projected.target.primary(), ip("203.0.113.5"));

        let key = projected.key;
        let mut kernel = FibKernelSnapshot::default();
        kernel.routes.insert(
            key,
            FibKernelRoute {
                target: projected.target.clone(),
                protocol: crate::config::DEFAULT_FIB_PROTOCOL,
            },
        );
        let mut owned = FibOwnedState {
            routes: intent.routes,
            ..Default::default()
        };
        let swapped = multipath_candidate(
            route(key.prefix, ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.5"],
        );
        let desired = project_fib_intent(&[table], &[swapped]);
        let plan = compute_fib_diff(&desired, &owned, &kernel);
        assert!(matches!(plan.ops.as_slice(), [FibOp::Adopt(_)]));
        assert!(record_fib_success(&mut owned, &plan.ops[0]));
        assert_eq!(owned.routes[&key].target.primary(), ip("203.0.113.1"));
        assert_eq!(compute_fib_diff(&desired, &owned, &kernel).ops, []);
    }

    #[test]
    fn maximum_paths_caps_next_hop_set_best_first() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(2);
        // best .5, siblings .1 then .9 (best-first). Cap 2 keeps best + first
        // sibling (.5, .1); .9 is dropped. Canonical sort orders them ascending.
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.5"), RouteOrigin::Ebgp, 0),
            &["203.0.113.1", "203.0.113.9"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            addrs(&projected.target),
            vec![ip("203.0.113.1"), ip("203.0.113.5")]
        );
    }

    #[test]
    fn default_maximum_paths_keeps_single_best_next_hop() {
        // `maximum_paths` unset == today: even with equal-cost siblings present,
        // only the best next-hop is programmed (single-gateway shape).
        let table = table("edge", 1000, 200, &["ipv4_unicast"]);
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.2", "203.0.113.3"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        let projected = intent.routes.values().next().unwrap();
        assert_eq!(addrs(&projected.target), vec![ip("203.0.113.1")]);
    }

    #[test]
    fn maximum_paths_ebgp_caps_ebgp_group() {
        // Per-class eBGP cap applies even with no overall `maximum_paths`.
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths_ebgp = Some(2);
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.2", "203.0.113.3"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            projected.target.next_hops.len(),
            2,
            "eBGP group capped at maximum_paths_ebgp"
        );
    }

    #[test]
    fn maximum_paths_ibgp_caps_ibgp_group() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths_ibgp = Some(3);
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ibgp, 0),
            &["203.0.113.2", "203.0.113.3", "203.0.113.4"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        let projected = intent.routes.values().next().unwrap();
        assert_eq!(
            projected.target.next_hops.len(),
            3,
            "iBGP group capped at maximum_paths_ibgp"
        );
    }

    #[test]
    fn per_class_overrides_with_maximum_paths_fallback() {
        // `maximum_paths` is the shared fallback; the eBGP override wins for the
        // eBGP group, while the iBGP group (no override) falls back to it.
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(3);
        table.maximum_paths_ebgp = Some(2);
        let ebgp = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.2", "203.0.113.3"],
        );
        let ibgp = multipath_candidate(
            route(v4_prefix(3, 24), ip("203.0.114.1"), RouteOrigin::Ibgp, 0),
            &["203.0.114.2", "203.0.114.3", "203.0.114.4"],
        );

        let intent = project_fib_intent(&[table], &[ebgp, ibgp]);

        let mut lens: Vec<usize> = intent
            .routes
            .values()
            .map(|r| r.target.next_hops.len())
            .collect();
        lens.sort_unstable();
        // eBGP capped at 2 (override), iBGP at 3 (fallback to maximum_paths).
        assert_eq!(lens, vec![2, 3]);
    }

    #[test]
    fn family_filter_keeps_only_matching_family_next_hops() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(4);
        // v4 prefix with a v4 best and a v6 sibling: only the v4 hop survives,
        // and the row is still installed (no drop).
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["2001:db8::1"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        assert_eq!(intent.routes.len(), 1);
        let projected = intent.routes.values().next().unwrap();
        assert_eq!(addrs(&projected.target), vec![ip("203.0.113.1")]);
        assert_eq!(intent.drops.len(), 0);
    }

    #[test]
    fn all_wrong_family_next_hops_drops_the_row() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(4);
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("2001:db8::1"), RouteOrigin::Ebgp, 0),
            &[],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        assert!(intent.routes.is_empty());
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::NextHopFamilyUnsupported { .. }]
        ));
    }

    #[test]
    fn ecmp_excludes_sibling_next_hops_from_disallowed_peers() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(4);
        // Only the best route's peer is allowed. The equal-cost sibling comes
        // from a different (disallowed) peer and must not slip in as an ECMP
        // next-hop just because the best route's peer passed the allow-list.
        table.allowed_neighbors = vec!["198.51.100.1".to_string()];
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.2"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        assert_eq!(intent.routes.len(), 1);
        let projected = intent.routes.values().next().unwrap();
        assert_eq!(addrs(&projected.target), vec![ip("203.0.113.1")]);
        assert_eq!(intent.drops.len(), 0);
    }

    #[test]
    fn row_dropped_when_best_next_hop_filtered_even_if_sibling_survives() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.maximum_paths = Some(4);
        // The selected best route's next-hop is the wrong family for the v4
        // prefix; a sibling is a valid v4 next-hop. Because the *best* path
        // can't be installed, the whole row is dropped (fail-closed) rather
        // than installing the sibling under best-route metadata that would then
        // describe an unprogrammed path.
        let candidate = multipath_candidate(
            route(v4_prefix(2, 24), ip("2001:db8::1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.1"],
        );

        let intent = project_fib_intent(&[table], &[candidate]);

        assert!(intent.routes.is_empty());
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::NextHopFamilyUnsupported { next_hop, .. }] if *next_hop == ip("2001:db8::1")
        ));
    }

    #[test]
    fn reordered_multipath_set_does_not_trigger_replace() {
        // Owned, desired, and kernel all hold the same ECMP set in different
        // pre-canonical orders. Canonicalization must make them compare equal,
        // so the diff is a no-op.
        let key = key(v4_prefix(2, 24));
        let owned_route = FibRoute::new(
            key,
            "edge".to_string(),
            target_from_addrs(["203.0.113.1", "203.0.113.2"]),
            ip("198.51.100.1"),
            AspaContextId::DEFAULT,
            RouteOrigin::Ebgp,
            0,
        );
        let mut desired = owned_route.clone();
        desired.target = target_from_addrs(["203.0.113.2", "203.0.113.1"]);
        let owned = FibOwnedState {
            routes: BTreeMap::from([(key, owned_route)]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                key,
                FibKernelRoute {
                    target: target_from_addrs(["203.0.113.2", "203.0.113.1"]),
                    protocol: crate::config::DEFAULT_FIB_PROTOCOL,
                },
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(key, desired)]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert!(
            plan.ops.is_empty(),
            "reordered-but-equal set should be a no-op: {:?}",
            plan.ops
        );
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn multipath_set_growth_emits_replace() {
        let key = key(v4_prefix(2, 24));
        let previous = one_route(key, "203.0.113.1");
        let mut desired = previous.clone();
        desired.target = target_from_addrs(["203.0.113.1", "203.0.113.2"]);
        let owned = FibOwnedState {
            routes: BTreeMap::from([(key, previous.clone())]),
            ..Default::default()
        };
        let kernel = FibKernelSnapshot {
            routes: BTreeMap::from([(
                key,
                kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
            )]),
            ..Default::default()
        };
        let intent = FibIntent {
            routes: BTreeMap::from([(key, desired.clone())]),
            drops: vec![],
            ..FibIntent::default()
        };

        let plan = compute_fib_diff(&intent, &owned, &kernel);

        assert_eq!(plan.ops, vec![FibOp::Replace { previous, desired }]);
        assert_eq!(plan.drops.len(), 0);
    }

    #[test]
    fn merge_exact_point3_equivalence_matches_main_kernel_ops() {
        let allowed = ip("198.51.100.1");
        let disallowed = ip("198.51.100.2");
        let p_keep = v4_prefix(2, 24);
        let p_reject = v4_prefix(3, 24);
        let p_replace = v4_prefix(4, 24);

        // 1. Non-frozen table: absent prefix stays, exact-rejected leaves
        //    (Remove), exact-updated next hop emits Replace.
        let mut open = table("edge", 1000, 200, &["ipv4_unicast"]);
        open.allowed_neighbors = vec![allowed.to_string()];
        let mut page = project_fib_intent(
            std::slice::from_ref(&open),
            &candidates(vec![
                route_from_peer(p_keep, ip("203.0.113.1"), RouteOrigin::Ebgp, 0, allowed),
                route_from_peer(p_reject, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, allowed),
                route_from_peer(p_replace, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed),
            ]),
        );
        let (exact, present) = project_fib_exact_intent(
            std::slice::from_ref(&open),
            &candidates(vec![
                route_from_peer(
                    p_reject,
                    ip("203.0.113.2"),
                    RouteOrigin::Ebgp,
                    0,
                    disallowed,
                ),
                route_from_peer(p_replace, ip("203.0.113.9"), RouteOrigin::Ebgp, 0, allowed),
            ]),
        );
        let _ = page.merge_exact(exact, &present, &FibOwnedState::default());
        let owned_keep = one_route(key(p_keep), "203.0.113.1");
        let owned_reject = one_route(key(p_reject), "203.0.113.2");
        let owned_replace = one_route(key(p_replace), "203.0.113.3");
        let owned = FibOwnedState {
            routes: BTreeMap::from([
                (owned_keep.key, owned_keep.clone()),
                (owned_reject.key, owned_reject.clone()),
                (owned_replace.key, owned_replace.clone()),
            ]),
            ..Default::default()
        };
        let kernel_snap = FibKernelSnapshot {
            routes: BTreeMap::from([
                (
                    owned_keep.key,
                    kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
                ),
                (
                    owned_reject.key,
                    kernel("203.0.113.2", crate::config::DEFAULT_FIB_PROTOCOL),
                ),
                (
                    owned_replace.key,
                    kernel("203.0.113.3", crate::config::DEFAULT_FIB_PROTOCOL),
                ),
            ]),
            ..Default::default()
        };
        let plan = compute_fib_diff(&page, &owned, &kernel_snap);
        assert_eq!(
            plan.ops.len(),
            2,
            "expected Remove + Replace: {:?}",
            plan.ops
        );
        assert!(matches!(&plan.ops[0], FibOp::Remove(r) if r.key == key(p_reject)));
        assert!(matches!(
            &plan.ops[1],
            FibOp::Replace { desired, .. }
                if desired.key == key(p_replace) && desired.target.primary() == ip("203.0.113.9")
        ));
    }

    #[test]
    fn merge_exact_point3_equivalence_frozen_tables_kernel_ops() {
        let allowed = ip("198.51.100.1");
        let disallowed = ip("198.51.100.2");
        let p_keep = v4_prefix(2, 24);
        let p_reject = v4_prefix(3, 24);
        let p_replace = v4_prefix(4, 24);
        let p_exact_new = v4_prefix(5, 24);
        let owned_keep = one_route(key(p_keep), "203.0.113.1");
        let owned_reject = one_route(key(p_reject), "203.0.113.2");
        let owned_replace = one_route(key(p_replace), "203.0.113.3");
        let owned = FibOwnedState {
            routes: BTreeMap::from([
                (owned_keep.key, owned_keep.clone()),
                (owned_reject.key, owned_reject.clone()),
                (owned_replace.key, owned_replace.clone()),
            ]),
            ..Default::default()
        };
        let kernel_snap = FibKernelSnapshot {
            routes: BTreeMap::from([
                (
                    owned_keep.key,
                    kernel("203.0.113.1", crate::config::DEFAULT_FIB_PROTOCOL),
                ),
                (
                    owned_reject.key,
                    kernel("203.0.113.2", crate::config::DEFAULT_FIB_PROTOCOL),
                ),
                (
                    owned_replace.key,
                    kernel("203.0.113.3", crate::config::DEFAULT_FIB_PROTOCOL),
                ),
            ]),
            ..Default::default()
        };

        let mut frozen = table("edge", 1000, 200, &["ipv4_unicast"]);
        frozen.max_routes = Some(1);
        frozen.allowed_neighbors = vec![allowed.to_string()];
        let mut f_page = project_fib_intent(
            std::slice::from_ref(&frozen),
            &candidates(vec![
                route_from_peer(p_reject, ip("203.0.113.2"), RouteOrigin::Ebgp, 0, allowed),
                route_from_peer(p_replace, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed),
            ]),
        );
        let (f_exact, f_present) = project_fib_exact_intent(
            std::slice::from_ref(&frozen),
            &candidates(vec![
                route_from_peer(
                    p_reject,
                    ip("203.0.113.2"),
                    RouteOrigin::Ebgp,
                    0,
                    disallowed,
                ),
                route_from_peer(p_replace, ip("203.0.113.9"), RouteOrigin::Ebgp, 0, allowed),
            ]),
        );
        let _ = f_page.merge_exact(f_exact, &f_present, &FibOwnedState::default());
        let f_owned = FibOwnedState {
            routes: BTreeMap::from([
                (owned_reject.key, owned_reject.clone()),
                (owned_replace.key, owned_replace.clone()),
            ]),
            ..Default::default()
        };
        let f_plan = compute_fib_diff(&f_page, &f_owned, &kernel_snap);
        assert_eq!(f_plan.ops, vec![FibOp::Remove(owned_reject.clone())]);

        let mut ef_page = project_fib_intent(
            std::slice::from_ref(&frozen),
            &candidates(vec![route_from_peer(
                p_keep,
                ip("203.0.113.1"),
                RouteOrigin::Ebgp,
                0,
                allowed,
            )]),
        );
        let (ef_exact, ef_present) = project_fib_exact_intent(
            &[frozen],
            &candidates(vec![
                route_from_peer(
                    p_reject,
                    ip("203.0.113.2"),
                    RouteOrigin::Ebgp,
                    0,
                    disallowed,
                ),
                route_from_peer(p_replace, ip("203.0.113.3"), RouteOrigin::Ebgp, 0, allowed),
                route_from_peer(
                    p_exact_new,
                    ip("203.0.113.5"),
                    RouteOrigin::Ebgp,
                    0,
                    allowed,
                ),
            ]),
        );
        let _ = ef_page.merge_exact(ef_exact, &ef_present, &FibOwnedState::default());
        let ef_plan = compute_fib_diff(&ef_page, &owned, &kernel_snap);
        assert_eq!(ef_plan.ops, vec![FibOp::Remove(owned_reject)]);
    }

    #[test]
    fn ipv4_and_ipv6_projection_filter_rejections_share_cap_and_exact_totals() {
        let mut dual = table("dual", 1000, 200, &["ipv4_unicast", "ipv6_unicast"]);
        dual.allowed_neighbors = vec!["198.51.100.1".to_string()];
        let allowed = ip("198.51.100.1");
        let disallowed = ip("198.51.100.2");
        let mut routes = Vec::new();
        for i in 0u16..100 {
            let v4 = |b: u8| {
                Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(b, (i >> 8) as u8, (i & 0xff) as u8, 0),
                    24,
                ))
            };
            let v6 = |s: u16| {
                Prefix::V6(Ipv6Prefix::new(
                    Ipv6Addr::new(0x2001, 0x0db8, s, i, 0, 0, 0, 0),
                    64,
                ))
            };
            for (pref, nh, peer) in [
                (v4(10), ip("203.0.113.1"), disallowed),
                (v6(1), ip("2001:db8::1"), disallowed),
                (v4(11), ip("2001:db8::1"), allowed),
                (v6(2), ip("203.0.113.1"), allowed),
                (v4(12), ip("fe80::1"), allowed),
                (v6(3), ip("fe80::1"), allowed),
                (v4(13), ip("0.0.0.0"), allowed),
                (v6(4), ip("::"), allowed),
            ] {
                routes.push(route_from_peer(pref, nh, RouteOrigin::Ebgp, 0, peer));
            }
        }
        let intent = project_fib_intent(&[dual], &candidates(routes));
        let table_key = FibTableKey {
            table_id: 1000,
            metric: 200,
        };
        assert_eq!(intent.drops.len(), 4 * MAX_SAMPLED_DROPS_PER_TABLE_REASON);
        for kind in [
            FibFilterDropKind::PeerNotAllowed,
            FibFilterDropKind::NextHopFamilyUnsupported,
            FibFilterDropKind::LinkLocalNextHopScopeMissing,
            FibFilterDropKind::NextHopUnspecified,
        ] {
            assert_eq!(
                intent.filter_drop_totals.get(&(table_key, kind)).copied(),
                Some(200)
            );
            let rows: Vec<_> = intent
                .drops
                .iter()
                .filter(|d| d.filter_kind() == Some(kind))
                .collect();
            assert_eq!(rows.len(), MAX_SAMPLED_DROPS_PER_TABLE_REASON);
            assert!(
                rows.iter().any(|d| matches!(
                    d.filter_key_and_kind(),
                    Some((rk, _)) if matches!(rk.prefix, Prefix::V4(_))
                )) && rows.iter().any(|d| matches!(
                    d.filter_key_and_kind(),
                    Some((rk, _)) if matches!(rk.prefix, Prefix::V6(_))
                )),
                "sample for {kind:?} should contain both IPv4 and IPv6 examples"
            );
        }
    }

    #[test]
    fn policy_decision_runs_before_route_limit() {
        let p2 = v4_prefix(2, 24);
        let p3 = v4_prefix(3, 24);
        let p4 = v4_prefix(4, 24);
        let table_key = FibTableKey {
            table_id: 1000,
            metric: 200,
        };
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.policy = Some("select".to_string());
        table.max_routes = Some(1);
        let deny_p2 = policies(
            "select",
            prefix_policy(&[(p2, PolicyAction::Deny)], PolicyAction::Permit),
        );

        // A denied route does not use the single slot; an admitted route does.
        let intent = project_with_policies(
            std::slice::from_ref(&table),
            &candidates(vec![
                route(p2, ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
                route(p3, ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
            ]),
            &deny_p2,
        );
        assert_eq!(
            intent
                .routes
                .keys()
                .map(|key| key.prefix)
                .collect::<Vec<_>>(),
            [p3]
        );
        assert_eq!(
            intent
                .filter_drop_totals
                .get(&(table_key, FibFilterDropKind::PolicyDenied)),
            Some(&1)
        );
        assert!(matches!(
            intent.drops.as_slice(),
            [FibDrop::PolicyDenied { prefix, .. }] if *prefix == p2
        ));

        // Once an admitted route fills the slot, a later admitted route freezes
        // the table; the policy-denied route is not counted as over limit.
        let intent = project_with_policies(
            std::slice::from_ref(&table),
            &candidates(vec![
                route(p2, ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
                route(p3, ip("203.0.113.2"), RouteOrigin::Ebgp, 0),
                route(p4, ip("203.0.113.3"), RouteOrigin::Ebgp, 0),
            ]),
            &deny_p2,
        );
        assert!(intent.routes.is_empty());
        assert_eq!(intent.retained_keys, BTreeSet::from([key(p3), key(p4)]));
        assert_eq!(
            intent
                .drops
                .iter()
                .filter(|drop| drop.filter_kind() == Some(FibFilterDropKind::PolicyDenied))
                .count(),
            1
        );
        let limit_keys: BTreeSet<_> = intent
            .drops
            .iter()
            .filter_map(|drop| match drop {
                FibDrop::RouteLimitExceeded { key, .. } => Some(*key),
                _ => None,
            })
            .collect();
        assert_eq!(limit_keys, BTreeSet::from([key(p3), key(p4)]));
    }

    #[test]
    fn peer_and_next_hop_filters_run_before_policy() {
        let p5 = v4_prefix(5, 24);
        let p6 = v4_prefix(6, 24);
        let table_key = key(p5).table_key();
        let mut filtered = table("filtered", 1000, 200, &["ipv4_unicast"]);
        filtered.policy = Some("select".to_string());
        filtered.allowed_neighbors = vec!["198.51.100.1".to_string()];
        let deny_both = policies(
            "select",
            prefix_policy(
                &[(p5, PolicyAction::Deny), (p6, PolicyAction::Deny)],
                PolicyAction::Permit,
            ),
        );
        let intent = project_with_policies(
            &[filtered],
            &candidates(vec![
                route_from_peer(
                    p5,
                    ip("203.0.113.1"),
                    RouteOrigin::Ebgp,
                    0,
                    ip("198.51.100.9"),
                ),
                route(p6, ip("2001:db8::1"), RouteOrigin::Ebgp, 0),
            ]),
            &deny_both,
        );
        assert!(intent.routes.is_empty());
        assert_eq!(
            intent
                .filter_drop_totals
                .get(&(table_key, FibFilterDropKind::PolicyDenied)),
            None
        );
        assert_eq!(
            intent
                .filter_drop_totals
                .get(&(table_key, FibFilterDropKind::PeerNotAllowed)),
            Some(&1)
        );
        assert_eq!(
            intent
                .filter_drop_totals
                .get(&(table_key, FibFilterDropKind::NextHopFamilyUnsupported)),
            Some(&1)
        );
    }

    #[test]
    fn policy_denies_whole_ecmp_row_or_keeps_existing_width() {
        let p = v4_prefix(2, 24);
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.policy = Some("select".to_string());
        table.maximum_paths = Some(2);
        let candidate = multipath_candidate(
            route(p, ip("203.0.113.1"), RouteOrigin::Ebgp, 0),
            &["203.0.113.2"],
        );

        let denied = project_with_policies(
            std::slice::from_ref(&table),
            std::slice::from_ref(&candidate),
            &policies(
                "select",
                prefix_policy(&[(p, PolicyAction::Deny)], PolicyAction::Permit),
            ),
        );
        assert!(
            denied.routes.is_empty(),
            "denial removes the whole ECMP row"
        );
        assert!(matches!(
            denied.drops.as_slice(),
            [FibDrop::PolicyDenied { prefix, .. }] if *prefix == p
        ));

        let permitted = project_with_policies(
            &[table],
            std::slice::from_ref(&candidate),
            &policies("select", prefix_policy(&[], PolicyAction::Permit)),
        );
        let row = &permitted.routes[&key(p)];
        assert_eq!(addrs(&row.target), [ip("203.0.113.1"), ip("203.0.113.2")]);
        assert_eq!(row.target.primary_next_hop(), eq("203.0.113.1"));
    }

    #[test]
    fn policy_denied_samples_are_bounded_like_other_filters() {
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.policy = Some("select".to_string());
        let routes = (0u8..150)
            .map(|octet| {
                route(
                    v4_prefix(octet, 24),
                    ip("203.0.113.1"),
                    RouteOrigin::Ebgp,
                    0,
                )
            })
            .collect();
        let intent = project_with_policies(
            &[table],
            &candidates(routes),
            &policies("select", prefix_policy(&[], PolicyAction::Deny)),
        );
        assert!(intent.routes.is_empty());
        assert_eq!(intent.drops.len(), MAX_SAMPLED_DROPS_PER_TABLE_REASON);
        let table_key = FibTableKey {
            table_id: 1000,
            metric: 200,
        };
        assert_eq!(
            intent
                .filter_drop_totals
                .get(&(table_key, FibFilterDropKind::PolicyDenied))
                .copied(),
            Some(150)
        );
        let FibDrop::PolicyDenied {
            table_name,
            table_key: drop_table,
            peer,
            peer_scope,
            sampling,
            ..
        } = &intent.drops[0]
        else {
            panic!("expected policy denied drop");
        };
        assert_eq!(table_name, "edge");
        assert_eq!(*drop_table, table_key);
        assert_eq!(*peer, ip("198.51.100.1"));
        assert_eq!(*peer_scope, AspaContextId::DEFAULT);
        assert_eq!(
            *sampling,
            FibDropSampling::new(MAX_SAMPLED_DROPS_PER_TABLE_REASON, 150)
        );
        assert_eq!(sampling.suppressed_rows, 22);
        assert_eq!(sampling.total_rows, 150);
    }

    #[test]
    fn missing_policy_binding_fails_closed() {
        let p = v4_prefix(2, 24);
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.policy = Some("select".to_string());
        let rows = candidates(vec![route(p, ip("203.0.113.1"), RouteOrigin::Ebgp, 0)]);

        let with_empty_map =
            project_with_policies(std::slice::from_ref(&table), &rows, &BTreeMap::new());
        let mut builder = FibIntentBuilder::new(std::slice::from_ref(&table), &BTreeMap::new());
        builder.push(&rows);
        let without_binding = builder.finish();
        for intent in [with_empty_map, without_binding] {
            assert!(intent.routes.is_empty());
            assert_eq!(
                intent
                    .filter_drop_totals
                    .get(&(
                        FibTableKey {
                            table_id: 1000,
                            metric: 200,
                        },
                        FibFilterDropKind::PolicyDenied,
                    ))
                    .copied(),
                Some(1)
            );
            assert!(matches!(
                intent.drops.as_slice(),
                [FibDrop::PolicyDenied { prefix, .. }] if *prefix == p
            ));
        }

        let permitted = project_with_policies(
            &[table],
            &rows,
            &policies("select", prefix_policy(&[], PolicyAction::Permit)),
        );
        assert!(permitted.routes.contains_key(&key(p)));
    }

    #[test]
    fn exact_lookup_clears_policy_rejection_when_new_policy_permits() {
        let p = v4_prefix(2, 24);
        let mut table = table("edge", 1000, 200, &["ipv4_unicast"]);
        table.policy = Some("select".to_string());
        let rows = candidates(vec![route(p, ip("203.0.113.1"), RouteOrigin::Ebgp, 0)]);
        let deny = policies(
            "select",
            prefix_policy(&[(p, PolicyAction::Deny)], PolicyAction::Permit),
        );
        let permit = policies("select", prefix_policy(&[], PolicyAction::Permit));
        let mut page_builder =
            FibIntentBuilder::new(std::slice::from_ref(&table), &BTreeMap::new())
                .with_policies(&deny);
        page_builder.push(&rows);
        let mut page = page_builder.finish();
        assert_eq!(
            page.filter_drop_totals
                .values()
                .copied()
                .collect::<Vec<_>>(),
            [1]
        );
        let mut exact_builder =
            FibIntentBuilder::new_exact(&[table], &BTreeMap::new()).with_policies(&permit);
        exact_builder.push(&rows);
        let exact = exact_builder.finish();
        let confirmed = page.merge_exact(exact, &BTreeSet::from([p]), &FibOwnedState::default());
        assert_eq!(confirmed, BTreeSet::from([key(p)]));
        assert!(page.routes.contains_key(&key(p)));
        assert_eq!(page.drops, [] as [FibDrop; 0]);
        assert!(page.filter_drop_totals.is_empty());
    }

    fn main_key(prefix: Prefix) -> FibRouteKey {
        FibRouteKey {
            table_id: MAIN_TABLE,
            metric: 200,
            prefix,
        }
    }

    fn foreign(metric: u32) -> ForeignRow {
        ForeignRow {
            next_hop: Some(ip("203.0.113.254")),
            metric,
            protocol: 4,
            ifindex: Some(2),
            kind: "",
        }
    }

    /// Whether we have the row, want it, and where another program has one.
    #[test]
    fn another_programs_route_keeps_ours_out_of_main_at_any_metric() {
        let prefix = v4_prefix(2, 24);
        let route = one_route(main_key(prefix), "203.0.113.1");
        for (owns, wants, theirs) in [false, true]
            .into_iter()
            .flat_map(|owns| [(owns, false), (owns, true)])
            .flat_map(|(owns, wants)| [0, 100, 200, 300].map(|metric| (owns, wants, metric)))
        {
            let mut owned = FibOwnedState::default();
            let mut kernel = FibKernelSnapshot::default();
            if owns {
                owned.routes.insert(route.key, route.clone());
                kernel.routes.insert(
                    route.key,
                    super::tests::kernel("203.0.113.1", route.protocol),
                );
            }
            let mut intent = FibIntent::default();
            if wants {
                intent.routes.insert(route.key, route.clone());
            }
            kernel.observe_foreign_main(
                prefix,
                &foreign(theirs),
                std::iter::once(200),
                &owned,
                &intent,
            );
            kernel.settle_kept_out(&[200], &owned, &intent);
            let plan = compute_fib_diff(&intent, &owned, &kernel);
            let ops = if owns {
                vec![FibOp::Remove(route.clone())]
            } else {
                Vec::new()
            };
            assert_eq!(plan.ops, ops, "{owns} {wants} {theirs}");
            let drops = if wants {
                vec![FibDrop::KeptOut {
                    route: route.clone(),
                    why: KeptOut::Foreign(foreign(theirs)),
                }]
            } else {
                Vec::new()
            };
            assert_eq!(plan.drops, drops, "{owns} {wants} {theirs}");
        }
    }

    #[test]
    fn unwanted_rows_of_the_main_table_are_not_stored() {
        let mut kernel = FibKernelSnapshot::default();
        let intent = FibIntent {
            protected: BTreeSet::from([ip("203.0.113.1")]),
            ..FibIntent::default()
        };
        for third in 0..=255 {
            kernel.observe_foreign_main(
                v4_prefix(third, 24),
                &foreign(0),
                std::iter::once(200),
                &FibOwnedState::default(),
                &intent,
            );
        }
        assert_eq!(kernel, FibKernelSnapshot::default());
    }

    #[test]
    fn a_route_to_our_own_neighbor_or_next_hop_stays_out_of_main() {
        let parse = |text: &str| {
            let (addr, len) = text.split_once('/').unwrap();
            prefix_of(ip(addr), len.parse().unwrap())
        };
        for (host, ours, expected) in [
            // More specific than the connected route of the neighbor.
            (vec!["203.0.113.0/24"], "203.0.113.0/25", true),
            (vec!["203.0.113.0/24"], "203.0.113.1/32", true),
            // The other half, and a less specific route, leave it alone.
            (vec!["203.0.113.0/24"], "203.0.113.128/25", false),
            (vec!["203.0.113.0/24"], "203.0.112.0/22", false),
            // A static host route keeps the path.
            (vec!["0.0.0.0/0", "203.0.113.1/32"], "203.0.113.0/25", false),
            (vec!["0.0.0.0/0"], "203.0.112.0/20", true),
            // Without any host route there is no path to take over.
            (vec![], "203.0.113.0/25", false),
            (vec!["2001:db8::/64"], "2001:db8::/65", true),
            (vec!["2001:db8::/64"], "2001:db8::/63", false),
        ] {
            let route = one_route(main_key(parse(ours)), "203.0.113.9");
            let neighbors = [ip("203.0.113.1"), ip("2001:db8::1")];
            let intent = FibIntent {
                routes: BTreeMap::from([(route.key, route.clone())]),
                protected: BTreeSet::from(neighbors),
                ..FibIntent::default()
            };
            let owned = FibOwnedState::default();
            let mut kernel = FibKernelSnapshot::default();
            for prefix in &host {
                let row = foreign(0);
                let metrics = std::iter::once(200);
                kernel.observe_foreign_main(parse(prefix), &row, metrics, &owned, &intent);
            }
            kernel.settle_kept_out(&[200], &owned, &intent);
            let plan = compute_fib_diff(&intent, &owned, &kernel);
            assert_eq!(plan.ops.is_empty(), expected, "{host:?} {ours}");
            assert_eq!(
                matches!(
                    plan.drops.as_slice(),
                    [FibDrop::KeptOut { why: KeptOut::CoversOwn(addr), .. }]
                        if neighbors.contains(addr)
                ),
                expected,
                "{host:?} {ours}"
            );
        }
    }

    /// Whether the best route is unchanged or has a new next hop, for a row
    /// that Linux shows with another source, and for a missing address.
    #[test]
    fn a_preferred_source_is_repaired_and_a_missing_one_empties_the_family() {
        let ours = one_route(key(v4_prefix(2, 24)), "203.0.113.1");
        let other = one_route(key(v4_prefix(3, 24)), "203.0.113.1");
        let moved = one_route(ours.key, "203.0.113.2");
        let mut owned = FibOwnedState::default();
        owned.routes.insert(ours.key, ours.clone());
        let replace = |desired: &FibRoute| FibOp::Replace {
            previous: ours.clone(),
            desired: desired.clone(),
        };
        for (desired, wrong, missing, expected) in [
            (&ours, false, false, vec![]),
            (&ours, true, false, vec![replace(&ours)]),
            (&moved, true, false, vec![replace(&moved)]),
            (&moved, false, true, vec![FibOp::Remove(ours.clone())]),
        ] {
            let intent = FibIntent {
                routes: BTreeMap::from([(desired.key, desired.clone())]),
                ..FibIntent::default()
            };
            let mut shown = FibKernelSnapshot::default();
            shown
                .routes
                .insert(ours.key, kernel("203.0.113.1", ours.protocol));
            if wrong {
                shown.wrong_source.insert(ours.key);
            }
            if missing {
                (shown.missing_sources).insert(ours.key.table_family(), ip("192.0.2.7"));
            }
            shown.settle_kept_out(&[], &owned, &intent);
            let plan = compute_fib_diff(&intent, &owned, &shown);
            assert_eq!(plan.ops, expected, "{desired:?} {wrong} {missing}");
            assert_eq!(plan.drops.len(), usize::from(missing));
        }
        // A source is out once the read shows the row without it.
        let family = BTreeSet::from([ours.key.table_family()]);
        let row = kernel("203.0.113.1", ours.protocol);
        let mut shown = FibKernelSnapshot::default();
        assert_eq!(shown.sources_unsure(&owned), family);
        // Foreign rows alone: another next hop, protocol or a nexthop object.
        for foreign in [
            kernel("203.0.113.2", ours.protocol),
            kernel("203.0.113.1", ours.protocol + 1),
        ] {
            shown.routes.insert(ours.key, foreign);
            assert_eq!(shown.sources_unsure(&owned), family);
        }
        shown.routes.insert(ours.key, row.clone());
        shown.nexthop_object_rows.insert((ours.key, 0));
        assert_eq!(shown.sources_unsure(&owned), family);
        shown.nexthop_object_rows.clear();
        assert_eq!(shown.sources_unsure(&owned), BTreeSet::new());
        shown.aliases.insert(ours.key, vec![row]);
        assert_eq!(shown.sources_unsure(&owned), family);
        // Not owned yet, and a family whose address is there.
        for (addr, expected) in [("192.0.2.7", 0), ("2001:db8::7", 1)] {
            let intent = FibIntent {
                routes: BTreeMap::from([(other.key, other.clone())]),
                ..FibIntent::default()
            };
            let mut shown = FibKernelSnapshot::default();
            let addr = ip(addr);
            (shown.missing_sources).insert((other.key.table_key(), addr.is_ipv4()), addr);
            shown.settle_kept_out(&[], &FibOwnedState::default(), &intent);
            let plan = compute_fib_diff(&intent, &FibOwnedState::default(), &shown);
            assert_eq!(plan.ops.len(), expected, "{addr}");
        }
    }

    #[test]
    fn main_table_takes_a_default_route_only_when_allowed() {
        let prefixes = [
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(128, 0, 0, 0), 1)),
            v4_prefix(2, 24),
        ];
        let routes = |prefixes: &[Prefix]| {
            let route = |prefix: &Prefix| route(*prefix, ip("203.0.113.1"), RouteOrigin::Ebgp, 0);
            candidates(prefixes.iter().map(route).collect())
        };
        for (id, allow, installed) in [
            (MAIN_TABLE, false, 1),
            (MAIN_TABLE, true, 3),
            (1000, false, 3),
        ] {
            let mut table = table("edge", id, 200, &["ipv4_unicast"]);
            table.allow_default_route = allow;
            let mut builder = FibIntentBuilder::new(&[table], &BTreeMap::new());
            builder.push(&routes(&prefixes));
            let intent = builder.finish();
            assert_eq!(intent.routes.len(), installed, "table {id} {allow}");
            assert_eq!(intent.drops.len(), 3 - installed);
            assert!(intent.drops.iter().all(|drop| {
                drop.filter_kind() == Some(FibFilterDropKind::DefaultRouteNotAllowed)
            }));
        }
    }
}
