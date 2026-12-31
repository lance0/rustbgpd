//! Loc-RIB — best-path selection results.
//!
//! Stores the single best route per prefix, selected via `best_path_cmp`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::time::SystemTime;

use rustbgpd_wire::{Afi, AsPath, EvpnRouteKey, Prefix};
#[cfg(test)]
use rustbgpd_wire::{Origin, PathAttribute};
// FxHash (rustc-hash) on the route-bearing maps — see `adj_rib_in` for the
// rationale (internal keys, faster hasher on the convergence hot path).
// Aliased to the std name so the storage types read unchanged.

use crate::PeerId;
use crate::best_path::{
    ValidationRanking, best_path_cmp, best_path_cmp_ranked, compare_bgp_identifier, selection_rank,
};
use crate::fast_hash::evpn::{Fingerprint, RouteIndex};
use crate::fast_hash::{FastMap as HashMap, FastSet, ShardedMap};
use crate::prefix_map::FamilyPrefixMap;
use crate::route::{
    BgpLsFamily, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FlowSpecKey, FlowSpecRoute,
    LabeledRibRoute, Route, RtcRibRoute, RtcRibRouteKey, VpnRibRoute,
};
use crate::slab::RouteSlab;
use crate::update::{RouteQueryKey, route_query_key};

/// Floor for the ordered-index journal cap: below this table size, replaying
/// a short journal always beats a rebuild, so don't thrash the rebuild flag.
const ORDERED_JOURNAL_MIN_CAP: usize = 64;

/// One registration turn discovers buckets or services previously changed keys.
pub(crate) const REGISTRATION_PAGE_SIZE: usize = 1024;
/// Candidate paths one page of discovery or departure input may gather before
/// it ends at the next prefix boundary. Repair pages have no such limit.
pub(crate) const PAGE_CANDIDATE_BUDGET: usize = 16_384;
pub(crate) const REGISTRATION_REPAIR_LIMIT: usize = 4096;

/// The rows that one turn of a paged table scan reads.
#[cfg(not(any(test, feature = "history-pages")))]
pub(crate) const fn registration_page_rows() -> usize {
    REGISTRATION_PAGE_SIZE
}

#[cfg(any(test, feature = "history-pages"))]
pub(crate) fn registration_page_rows() -> usize {
    TEST_PAGE_ROWS.get()
}

/// Candidate paths one turn of a candidate-bounded paged walk may gather.
#[cfg(not(any(test, feature = "history-pages")))]
pub(crate) const fn page_candidate_budget() -> usize {
    PAGE_CANDIDATE_BUDGET
}

#[cfg(any(test, feature = "history-pages"))]
pub(crate) fn page_candidate_budget() -> usize {
    TEST_PAGE_CANDIDATES.get()
}

#[cfg(any(test, feature = "history-pages"))]
thread_local! {
    /// Lets a test with a small table send it in many pages.
    pub(crate) static TEST_PAGE_ROWS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(REGISTRATION_PAGE_SIZE) };
    /// Lets a test exercise the candidate-per-page cap on smaller tables.
    pub(crate) static TEST_PAGE_CANDIDATES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(PAGE_CANDIDATE_BUDGET) };
}

#[cfg(test)]
thread_local! {
    /// Physical (bucket probes, repair pops), independently of the page's reported budget.
    pub(crate) static REGISTRATION_VISITS: std::cell::Cell<(usize, usize)> =
        const { std::cell::Cell::new((0, 0)) };
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RegistrationScanStatus {
    Scanning,
    Ready,
    Overflow,
}

pub(crate) struct RegistrationPage {
    pub(crate) keys: Vec<Prefix>,
    pub(crate) bucket_visits: usize,
    pub(crate) repairs: usize,
    pub(crate) displaced: Vec<Route>,
}

/// Keep the normal recompute path to one presence check when no scan is active.
#[derive(Default)]
struct RegistrationScans {
    build: Option<RegistrationScan>,
    // Ordinary distribution maintains the published policy table, including edits behind this cursor.
    published_destination: Option<usize>,
    // A member reconciling on its own.
    members: BTreeMap<PeerId, RegistrationScan>,
    // One circular scan per join cohort, shared by every member riding it.
    cohorts: BTreeMap<u32, RegistrationScan>,
    // The first tables and policy reloads of private clients.
    first_tables: BTreeMap<PeerId, FirstTable>,
    // Private VPNv4, VPNv6 and EVPN use distinct AFIs. The shared owed
    // logs carry changes while each family reads its initial buckets.
    vpn_tables: BTreeMap<(PeerId, u16), RegistrationScan>,
}

/// The first table of a private client, or its whole table again after an
/// export-policy change. The owed-row log records the changes behind its
/// scan, so the scan keeps no repairs.
#[derive(Default)]
struct FirstTable {
    /// Whether this is a policy reload, of a client that has its table.
    reload: bool,
    /// Its place in join order.
    place: u64,
    restarts: u16,
    scan: RegistrationScan,
}

impl RegistrationScans {
    fn repair_scans_mut(&mut self) -> impl Iterator<Item = &mut RegistrationScan> {
        self.build
            .iter_mut()
            .filter(|_| self.published_destination.is_none())
            .chain(self.members.values_mut())
            .chain(self.cohorts.values_mut())
    }
}

/// A place on a cohort's circular scan. The scan has reached it once its
/// cursor is at or past it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ScanBoundary {
    lap: u32,
    position: ScanPosition,
}

/// A pass reads the group table first, then, if a rider needs them or the
/// pass was cut, the Loc-RIB buckets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ScanPosition {
    /// Behind this prefix, whether or not the table still holds it.
    Table(Option<Prefix>),
    /// At the start of this shard.
    Buckets(usize),
}

impl ScanBoundary {
    const START: Self = Self {
        lap: 0,
        position: ScanPosition::Table(None),
    };

    /// One complete pass for riders enrolled before discovery starts.
    pub(crate) const FIRST_LAP: Self = Self {
        lap: 1,
        ..Self::START
    };

    fn next_pass(&mut self) {
        self.lap += 1;
        self.position = ScanPosition::Table(None);
    }
}

/// Repair pages a client's scan takes in a row while its pass is unfinished.
const MAX_REPAIR_PAGES: u8 = 4;
type CandidateLimit<'a> = (usize, &'a mut dyn FnMut(&Prefix) -> usize);

/// Changes behind the cursor include replacements and withdrawals, so callers
/// stage each key against the live Loc-RIB even when it now has no winner.
#[expect(
    clippy::struct_excessive_bools,
    reason = "discovery, repair, candidate tracking and overflow are independent scan states"
)]
#[derive(Default)]
pub(crate) struct RegistrationScan {
    shard: usize,
    bucket: usize,
    discovery_finished: bool,
    // A cohort keeps circling; a private reconcile stops at the first wrap.
    // `shard` and `bucket` are zero while reading the group table.
    circle: Option<ScanBoundary>,
    // How many more table rows this pass reads, fixed when it starts: input
    // that adds rows ahead of the cursor cannot hold up the scan.
    table_left: usize,
    // The last table row of a pass that ran out of them. Its buckets carry
    // the keys behind it.
    cut: Option<Prefix>,
    // What the member was refused when its pass left the table, less the pages
    // taken. A later refusal is of a live route, and its end is a repair.
    refused: Option<Vec<Prefix>>,
    rewinds: u16,
    // Growth is geometric: a few rewinds can discard many pages of work.
    rewound_pages: usize,
    repair_due: bool,
    // Repair pages since the last page of discovery.
    repair_pages: u8,
    // Repairs that pages have taken, in all.
    served: u64,
    track_candidates: bool,
    repairs: VecDeque<Prefix>,
    // Only policy founders need the previous winner of each queued repair.
    displaced: Option<VecDeque<Option<Route>>>,
    queued: FastSet<Prefix>,
    overflow: bool,
    // Clean single-family resends discover stable group slots, not Loc-RIB
    // buckets. New rows beyond this fixed range arrive through repairs.
    group_slots: Option<(Afi, std::ops::Range<usize>)>,
}

impl RegistrationScan {
    fn accepts(&self, prefix: &Prefix) -> bool {
        self.group_slots.as_ref().is_none_or(|(afi, _)| {
            matches!(
                (afi, prefix),
                (Afi::Ipv4, Prefix::V4(_)) | (Afi::Ipv6, Prefix::V6(_))
            )
        })
    }

    fn before_write(
        &mut self,
        routes: &ShardedMap<Prefix, u32>,
        prefix: Prefix,
        previous: Option<&Route>,
    ) {
        self.rewind_before_insert(routes, prefix);
        self.record(prefix, previous);
    }

    /// Whether nothing was read. A scan that rewound has read keys.
    fn unread(&self) -> bool {
        (self.shard, self.bucket, self.rewinds) == (0, 0, 0)
    }

    fn rewind_before_insert<K: Copy + std::hash::Hash, V>(
        &mut self,
        routes: &ShardedMap<K, V>,
        key: K,
    ) {
        if !self.discovery_finished
            && self.bucket != 0
            && routes.insert_may_move_buckets(&key, self.shard)
        {
            // A split of the original single table rewinds its only cursor, shard 0.
            // Full pages, also if the candidate limit ended them early: how
            // many paths the prefixes have doesn't change when a job gives up.
            self.rewound_pages = self
                .rewound_pages
                .saturating_add(self.bucket.div_ceil(registration_page_rows()));
            self.bucket = 0;
            self.rewinds = self.rewinds.saturating_add(1);
        }
    }

    /// Read without advancing: a refused envelope retries the same page.
    fn buckets(
        &self,
        routes: &RouteIndex,
        mut take: impl FnMut(u32) -> bool,
    ) -> Option<(usize, usize)> {
        let (mut shard, mut bucket) = (self.shard, self.bucket);
        let shards = routes.shards();
        for _ in 0..registration_page_rows() {
            let table = shards.get(shard)?;
            let entry = table.get_bucket(bucket);
            #[cfg(test)]
            REGISTRATION_VISITS.with(|v| v.update(|(n, r)| (n + 1, r)));
            bucket += 1;
            if bucket >= table.num_buckets() {
                shard += 1;
                bucket = 0;
            }
            if let Some(&(_, slot)) = entry
                && !take(slot)
            {
                break;
            }
        }
        (shard < shards.len()).then_some((shard, bucket))
    }

    pub(crate) fn record(&mut self, key: Prefix, previous: Option<&Route>) {
        if self.overflow || !self.accepts(&key) {
            return;
        }
        if self.repairs.len() == REGISTRATION_REPAIR_LIMIT {
            self.overflow = !self.queued.contains(&key);
        } else if self.queued.insert(key) {
            self.repairs.push_back(key);
            if let Some(displaced) = &mut self.displaced {
                displaced.push_back(previous.cloned());
            }
        }
    }

    pub(crate) fn overflowed(&self) -> bool {
        self.overflow
    }

    pub(crate) fn take_repairs(&mut self, limit: usize) -> impl Iterator<Item = Prefix> {
        let count = self.repairs.len().min(limit);
        self.repairs.drain(..count).inspect(|key| {
            self.queued.remove(key);
        })
    }

    /// Record keys without winner preimages. An oversized batch of distinct
    /// keys cannot fit, even if some already have a pending repair.
    fn record_changes(&mut self, changes: &HashSet<Prefix>) {
        debug_assert!(self.displaced.is_none());
        // Keep a targeted dataset publication bounded even for a scoped
        // scan: don't walk a whole changed set to count just one family.
        if changes.len() > REGISTRATION_REPAIR_LIMIT {
            self.overflow = true;
        }
        if !self.overflow {
            for &key in changes {
                self.record(key, None);
                if self.overflow {
                    break;
                }
            }
        }
    }

    /// Changes are arriving faster than alternate turns pick them up.
    fn behind(&self) -> bool {
        self.repairs.len() > REGISTRATION_REPAIR_LIMIT / 2
    }

    /// A client's pass gets a page after [`MAX_REPAIR_PAGES`], however many
    /// repairs wait: changes that go on do not hold its first table back.
    fn repair_turn(&self) -> bool {
        let client = self.circle.is_some() || self.group_slots.is_some();
        self.discovery_finished
            || (self.repair_due && !self.repairs.is_empty())
            || (self.behind() && !(client && self.repair_pages >= MAX_REPAIR_PAGES))
    }

    /// The repairs that pages have taken, and that count once the queue of
    /// this moment is served. A key that changes while it is queued keeps its
    /// place, and one that was served goes to the end.
    fn progress(&self) -> (u64, u64) {
        (self.served, self.served + self.repairs.len() as u64)
    }

    fn status(&self) -> RegistrationScanStatus {
        if self.overflow {
            RegistrationScanStatus::Overflow
        } else if self.discovery_finished && self.repairs.is_empty() {
            RegistrationScanStatus::Ready
        } else {
            RegistrationScanStatus::Scanning
        }
    }
}

fn ancestor_probe_lengths(query: &Prefix) -> impl Iterator<Item = u8> {
    let family_max = match query {
        Prefix::V4(_) => 32,
        Prefix::V6(_) => 128,
    };
    (0..=query.prefix_len().min(family_max)).rev()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OrderedIndexMode {
    Lazy,
    StartupRelease,
    Dataplane,
}

// The advertised layout checks cover the shared index and EVPN body.
#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const _: () = assert!(size_of::<Option<(VpnRibRoute, SystemTime)>>() == 160);

/// The local RIB storing the best route per prefix.
pub struct LocRib {
    /// Registration scans walk these buckets by prefix. Handles never leave
    /// the table: repairs retain the displaced route, not its reusable slot.
    routes: ShardedMap<Prefix, u32>,
    /// Best route and its wall-clock install time, captured together only
    /// when the winner changes. BMP dumps use this stamp even after NTP steps.
    winners: RouteSlab<(Route, SystemTime)>,
    registration_scans: Option<Box<RegistrationScans>>,
    /// Compact ordered prefix index for resumable listings and release walks.
    /// The lookup-hot best-path table stays hash-backed; this second index
    /// adds ordered continuation without retaining per-walk snapshots.
    ///
    /// Maintained lazily: `recompute` only journals membership changes
    /// (trie inserts on this lookup-hot path regressed `loc_rib_recompute`
    /// by ~45-180%, the same reason `routes` is not trie-backed), and the
    /// journal is replayed the next time a listing runs.
    ordered_prefixes: FamilyPrefixMap<()>,
    /// Prefixes whose `routes` membership changed since `ordered_prefixes`
    /// was last synced. Replayed against the live table on the next listing,
    /// so stale entries (re-added, re-removed) resolve to the final state.
    ordered_journal: Vec<Prefix>,
    /// Set when the journal outgrew the table (replay would cost more than
    /// rebuilding, and an unqueried flapping table must not grow the journal
    /// without bound). The next listing rebuilds the index from scratch.
    ordered_rebuild: bool,
    /// Dataplane readers keep the index eager throughout. A startup
    /// unicast gate needs it only until the last family releases.
    ordered_index_mode: OrderedIndexMode,
    /// `FlowSpec` Loc-RIB: best route per `FlowSpec` rule.
    flowspec_routes: HashMap<FlowSpecKey, FlowSpecRoute>,
    /// EVPN Loc-RIB: best route per RFC 7432 route identity.
    evpn_routes: RouteIndex,
    evpn_bodies: RouteSlab<EvpnRibRoute>,
    /// Keys of the Type 4 (Ethernet Segment) rows in `evpn_routes`, so ES
    /// readers cost O(Type 4) instead of a walk of a Type 2-dominated table.
    evpn_es_keys: std::collections::BTreeSet<EvpnRouteKey>,
    /// BGP-LS Loc-RIB: best route per opaque RFC 9552 identity.
    bgpls_routes: HashMap<BgpLsRouteKey, BgpLsRibRoute>,
    /// VPNv4/VPNv6 Loc-RIB: best route per RFC 4364 RD + prefix identity.
    /// Selected VPN routes keyed by RD+prefix identity alone: Loc-RIB best
    /// selection collapses Add-Path path IDs — the winning route's own
    /// `path_id` records which received path won. Paired with the
    /// wall-clock install time, like `routes`.
    vpn_routes: RouteIndex,
    vpn_bodies: RouteSlab<(VpnRibRoute, SystemTime)>,
    /// Labeled-unicast Loc-RIB: best route per prefix identity, collapsing
    /// Add-Path path IDs like `vpn_routes` — the winning route's own
    /// `path_id` records which received path won. Deliberately separate from
    /// the unicast `routes` map (ADR-0077 §2).
    labeled_routes: ShardedMap<Prefix, LabeledRibRoute>,
    /// RT-Constrain Loc-RIB: best route per RFC 4684 RT membership identity.
    rtc_routes: HashMap<RtcRibRouteKey, RtcRibRoute>,
    /// Second-family counts for the mixed-AFI maps, maintained at every
    /// insert/remove so per-family gauges never walk a table: IPv6 unicast,
    /// IPv6 `FlowSpec`, VPN-IPv6, IPv6 labeled unicast, and BGP-LS VPN.
    second_family: SecondFamilyCounts,
    /// The one copy of `[rpki] rank_by_validation` in the RIB; every other
    /// unicast ranking reads it from here.
    validation_ranking: ValidationRanking,
}

/// Per-family-pair table sizes; see [`LocRib::family_lens`] and
/// [`crate::adj_rib_out::AdjRibOut::family_lens`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FamilyLens {
    /// `[ipv4_unicast, ipv6_unicast]`.
    pub unicast: [usize; 2],
    /// `[ipv4_flowspec, ipv6_flowspec]`: global (SAFI 133) rules only.
    pub flowspec: [usize; 2],
    /// `[l3vpn_ipv4_flowspec, l3vpn_ipv6_flowspec]`: SAFI 134 rules.
    pub flowspec_vpn: [usize; 2],
    /// `[l3vpn_ipv4_unicast, l3vpn_ipv6_unicast]`.
    pub vpn: [usize; 2],
    /// `[ipv4_labeled_unicast, ipv6_labeled_unicast]`.
    pub labeled: [usize; 2],
    /// `[linkstate, linkstate_vpn]`.
    pub bgpls: [usize; 2],
}

/// Count of the second (`IPv6` / BGP-LS VPN) family in each mixed-AFI map.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SecondFamilyCounts {
    pub(crate) unicast: usize,
    pub(crate) flowspec: usize,
    /// VPN `FlowSpec` (SAFI 134) rules by AFI, beside the two global AFIs.
    pub(crate) flowspec_vpn: [usize; 2],
    pub(crate) vpn: usize,
    pub(crate) labeled: usize,
    pub(crate) bgpls: usize,
}

/// Adjust one second-family count after a map insert (`added`) or remove.
pub(crate) fn track(count: &mut usize, second: bool, added: bool, removed: bool) {
    if second {
        if added {
            *count += 1;
        }
        if removed {
            *count -= 1;
        }
    }
}

pub(crate) fn split(total: usize, second: usize) -> [usize; 2] {
    [total - second, second]
}

impl LocRib {
    /// Create an empty Loc-RIB.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(0)
    }

    /// Create a Loc-RIB with pre-sized capacity for the routes map.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            routes: ShardedMap::with_capacity(capacity),
            winners: RouteSlab::with_capacity(capacity),
            registration_scans: None,
            ordered_prefixes: FamilyPrefixMap::default(),
            // Pre-reserve the journal floor so recompute's membership note
            // never allocates on the hot path.
            ordered_journal: Vec::with_capacity(ORDERED_JOURNAL_MIN_CAP),
            ordered_rebuild: false,
            ordered_index_mode: OrderedIndexMode::Lazy,
            flowspec_routes: HashMap::default(),
            evpn_routes: RouteIndex::default(),
            evpn_bodies: RouteSlab::default(),
            evpn_es_keys: std::collections::BTreeSet::new(),
            bgpls_routes: HashMap::default(),
            vpn_routes: RouteIndex::default(),
            vpn_bodies: RouteSlab::default(),
            labeled_routes: ShardedMap::default(),
            rtc_routes: HashMap::default(),
            second_family: SecondFamilyCounts::default(),
            validation_ranking: ValidationRanking::Off,
        }
    }

    /// Whether validation states take part in unicast selection.
    #[must_use]
    pub fn validation_ranking(&self) -> ValidationRanking {
        self.validation_ranking
    }

    /// Set [`Self::validation_ranking`] before the first route: nothing
    /// re-ranks prefixes that are already selected.
    ///
    /// # Panics
    ///
    /// Panics if a unicast route is already installed.
    pub fn set_validation_ranking(&mut self, ranking: ValidationRanking) {
        assert!(self.routes.is_empty(), "ranking is fixed at startup");
        self.validation_ranking = ranking;
    }

    /// Recompute the best route for `prefix` from the given candidates.
    ///
    /// Returns `true` if the best route changed (installed, updated, or removed).
    ///
    /// # Panics
    ///
    /// Panics if the prefix index references a vacant slot or the winner
    /// slab exhausts its `u32` handle space.
    pub fn recompute<'a>(
        &mut self,
        prefix: Prefix,
        candidates: impl Iterator<Item = &'a Route>,
    ) -> bool {
        // Rank each candidate once rather than twice per comparison.
        let ranking = self.validation_ranking;
        let best = candidates
            .filter(|route| crate::srv6::unicast_eligible(route))
            .map(|route| (route, selection_rank(route, ranking)))
            .min_by(|&(a, rank_a), &(b, rank_b)| best_path_cmp_ranked(a, rank_a, b, rank_b))
            .map(|(route, _)| route.clone());

        if let Some(new_best) = best {
            // Detect preference-relevant changes AND same-peer payload
            // churn. `best_path_cmp` compares only the fields that drive
            // selection and tiebreaks on route identity, so the same
            // peer re-advertising the prefix with a new next-hop or
            // changed attributes (communities, equal-length AS_PATH
            // content, ...) would compare Equal and the stale payload
            // would never be redistributed to single-best downstream
            // peers or FIB install candidates. Mirrors the
            // `recompute_evpn` payload comparison below.
            let handle = self.routes.get(&prefix).copied();
            let previous = handle.map(|h| &self.winners.get(h).expect("live winner").0);
            let changed = previous.is_none_or(|old| {
                best_path_cmp(old, &new_best, ranking) != std::cmp::Ordering::Equal
                    // A full pass also publishes retention status (BMP and hold release).
                    || old.is_stale != new_best.is_stale
                    || old.is_llgr_stale != new_best.is_llgr_stale
                    // Export policy can tell apart states that tie in selection.
                    || old.validation_state != new_best.validation_state
                    || old.aspa_state != new_best.aspa_state
                    || old.next_hop != new_best.next_hop
                    || old.link_local_next_hop != new_best.link_local_next_hop
                    || old.next_hop_scope != new_best.next_hop_scope
                    || old.path_id != new_best.path_id
                    || old.peer_router_id != new_best.peer_router_id
                    || old.attributes != new_best.attributes
                    // FlowSpec validation reads the received path of the best
                    // route, which can change under equal stored attributes.
                    || old.received_as_path != new_best.received_as_path
            });
            if changed {
                if let Some(scans) = &mut self.registration_scans {
                    if scans.published_destination.is_some()
                        && let Some(build) = &mut scans.build
                    {
                        build.rewind_before_insert(&self.routes, prefix);
                    }
                    for table in scans.first_tables.values_mut() {
                        table.scan.rewind_before_insert(&self.routes, prefix);
                    }
                    for scan in scans.repair_scans_mut() {
                        scan.before_write(&self.routes, prefix, previous);
                    }
                }
                let winner = (new_best, SystemTime::now());
                let slot = if let Some(h) = handle {
                    self.winners.set(h, winner);
                    h
                } else {
                    self.winners.insert(winner)
                };
                // Even replacement can grow a full shard. Keep the map write
                // paired with the scan's pre-insert rewind above.
                let was_absent = self.routes.insert(prefix, slot).is_none();
                let v6 = matches!(prefix, Prefix::V6(_));
                track(&mut self.second_family.unicast, v6, was_absent, false);
                if was_absent {
                    self.note_membership_change(prefix);
                }
            }
            changed
        } else {
            let handle = self.routes.remove(&prefix);
            let removed = handle.is_some();
            let v6 = matches!(prefix, Prefix::V6(_));
            track(&mut self.second_family.unicast, v6, false, removed);
            if let Some(h) = handle {
                let (previous, _) = self.winners.remove(h).expect("live winner");
                if let Some(scans) = &mut self.registration_scans {
                    // Removing a bucket leaves other entries in place.
                    for scan in scans.repair_scans_mut() {
                        scan.record(prefix, Some(&previous));
                    }
                }
                self.note_membership_change(prefix);
            }
            removed
        }
    }

    /// Ordinary GR does not change the winner, including among Add-Path
    /// siblings. Keep the selected copy current without replacing its age.
    pub(crate) fn copy_winner_staleness(&mut self, route: &Route) {
        let Some(&handle) = self.routes.get(&route.prefix) else {
            return;
        };
        let (best, _) = self.winners.get_mut(handle).expect("live winner");
        if best.peer == route.peer && best.path_id == route.path_id {
            best.is_stale = route.is_stale;
        }
    }

    pub(crate) fn copy_flowspec_staleness(&mut self, route: &FlowSpecRoute) {
        if let Some(best) = self.flowspec_routes.get_mut(&route.selection_key())
            && best.peer == route.peer
            && best.path_id == route.path_id
        {
            best.is_stale = route.is_stale;
        }
    }

    pub(crate) fn copy_vpn_staleness(&mut self, route: &VpnRibRoute) {
        if let Some((best, _)) = self
            .vpn_routes
            .lookup_mut(&mut self.vpn_bodies, &route.nlri.key())
            && best.peer == route.peer
            && best.path_id == route.path_id
        {
            best.is_stale = route.is_stale;
        }
    }

    pub(crate) fn copy_labeled_staleness(&mut self, route: &LabeledRibRoute) {
        if let Some(best) = self.labeled_routes.get_mut(&route.nlri.key())
            && best.peer == route.peer
            && best.path_id == route.path_id
        {
            best.is_stale = route.is_stale;
        }
    }

    pub(crate) fn copy_bgpls_staleness(&mut self, route: &BgpLsRibRoute) {
        if let Some(best) = self.bgpls_routes.get_mut(&route.key())
            && best.peer == route.peer
            && best.path_id == route.path_id
        {
            best.is_stale = route.is_stale;
        }
    }

    pub(crate) fn copy_rtc_staleness(&mut self, route: &RtcRibRoute) {
        if let Some(best) = self.rtc_routes.get_mut(&route.key())
            && best.peer == route.peer
            && best.path_id == route.path_id
        {
            best.is_stale = route.is_stale;
        }
    }

    /// EVPN event history needs both versions of a changed winner.
    pub(crate) fn set_evpn_gr(
        &mut self,
        key: &EvpnRouteKey,
        peer: PeerId,
        stale: bool,
    ) -> Option<EvpnRibRoute> {
        let best = self.evpn_routes.lookup_mut(&mut self.evpn_bodies, key)?;
        if best.peer != peer || best.is_stale == stale || best.is_llgr_stale {
            return None;
        }
        let previous = best.clone();
        best.is_stale = stale;
        Some(previous)
    }

    pub(crate) fn start_registration_scan(&mut self) {
        let scans = self.registration_scans.get_or_insert_with(Box::default);
        assert!(scans.build.is_none(), "one group build at a time");
        scans.build = Some(RegistrationScan::default());
    }

    pub(crate) fn track_displaced_registration_winners(&mut self) {
        let scan = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.build.as_mut())
            .expect("fresh private scan");
        debug_assert!(scan.repairs.is_empty());
        scan.displaced = Some(VecDeque::new());
    }

    /// A per-client-best table depends on all candidate paths, including paths
    /// that lose global best-path selection. Only its private build owns these
    /// repairs; member replay scans consume changes to the installed table.
    pub(crate) fn track_registration_candidates(&mut self) {
        let scan = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.build.as_mut())
            .expect("fresh private scan");
        debug_assert!(scan.repairs.is_empty() && scan.displaced.is_none());
        scan.track_candidates = true;
    }

    /// Whether a private group build depends on every candidate path.
    pub(crate) fn tracks_registration_candidates(&self) -> bool {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .is_some_and(|scan| scan.track_candidates)
    }

    fn candidate_registration_scan(&mut self) -> Option<&mut RegistrationScan> {
        self.registration_scans
            .as_mut()
            .and_then(|scans| scans.build.as_mut())
            .filter(|scan| scan.track_candidates)
    }

    pub(crate) fn record_registration_candidate_changes(&mut self, affected: &HashSet<Prefix>) {
        if let Some(scan) = self.candidate_registration_scan() {
            scan.record_changes(affected);
        }
    }

    /// A selection release opened these prefixes. The build staged them without
    /// the rows that the hold kept back, and a winner from before the hold
    /// changes nothing here, so the release has to name it. It changes a
    /// published policy table itself.
    pub(crate) fn record_released_registration(&mut self, prefixes: &HashSet<Prefix>) {
        if let Some(build) = self
            .registration_scans
            .as_mut()
            .filter(|scans| scans.published_destination.is_none())
            .and_then(|scans| scans.build.as_mut())
        {
            for prefix in prefixes {
                build.record(
                    *prefix,
                    self.routes
                        .get(prefix)
                        .map(|&h| &self.winners.get(h).expect("live winner").0),
                );
            }
        }
    }

    /// Bulk recompute can receive a sparse set reserved from the entire
    /// Adj-RIB-In. Record keys during its existing traversal, avoiding a
    /// second scan of all the empty buckets.
    pub(crate) fn begin_bulk_candidate_changes(&mut self, count: usize) -> bool {
        self.candidate_registration_scan().is_some_and(|scan| {
            scan.overflow |= count > REGISTRATION_REPAIR_LIMIT;
            !scan.overflow
        })
    }

    pub(crate) fn record_registration_candidate_change(&mut self, prefix: Prefix) {
        self.candidate_registration_scan()
            .expect("bulk recompute owns the candidate scan")
            .record(prefix, None);
    }

    /// A partial candidate walk holds live Adj-RIB-In positions. Before
    /// resuming it, leave the next visit to an outstanding repair if any
    /// candidate for this prefix changed since the walk started.
    pub(crate) fn registration_candidate_queued(&self, prefix: &Prefix) -> bool {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .is_some_and(|scan| {
                scan.track_candidates && (scan.overflow || scan.queued.contains(prefix))
            })
    }

    pub(crate) fn stop_registration_scan(&mut self) -> VecDeque<Option<Route>> {
        let displaced = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.build.take())
            .and_then(|scan| scan.displaced)
            .unwrap_or_default();
        self.release_idle_registration_scans();
        displaced
    }

    pub(crate) fn registration_scan_status(&self) -> RegistrationScanStatus {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .expect("registration owns a scan")
            .status()
    }

    pub(crate) fn registration_scan_overflowed(&self) -> bool {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .is_some_and(RegistrationScan::overflowed)
    }

    pub(crate) fn registration_discovery_finished(&self) -> bool {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .is_some_and(|scan| scan.discovery_finished)
    }

    pub(crate) fn registration_rewound_pages(&self) -> usize {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .map_or(0, |scan| scan.rewound_pages)
    }

    pub(crate) fn registration_scan_rewinds(&self) -> u16 {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .map_or(0, |scan| scan.rewinds)
    }

    /// Position a test insertion in a previously visited physical bucket.
    #[cfg(test)]
    pub(crate) fn behind_discovery_cursor(&self, prefix: Prefix) -> bool {
        use std::hash::BuildHasher;
        let scan = self
            .registration_scans
            .as_ref()
            .unwrap()
            .build
            .as_ref()
            .unwrap();
        let [shard] = self.routes.shards() else {
            panic!("fixture uses one shard")
        };
        let hash = crate::fast_hash::FastState::default().hash_one(prefix);
        let bucket = if let Some(index) = shard.find_bucket_index(hash, |(key, _)| *key == prefix) {
            index
        } else {
            let index =
                usize::try_from(hash & u64::try_from(shard.num_buckets() - 1).unwrap()).unwrap();
            if shard.get_bucket(index).is_some() {
                return false;
            }
            index
        };
        scan.shard == 0 && bucket < scan.bucket
    }

    #[cfg(test)]
    pub(crate) fn set_policy_discovery_rewinds(&mut self, gid: usize, count: u16) {
        let scans = self.registration_scans.as_mut().expect("active scan");
        // A reload build's private destination is not published.
        assert!(
            scans
                .published_destination
                .is_none_or(|published| published == gid)
        );
        scans.build.as_mut().unwrap().rewinds = count;
    }

    #[cfg(test)]
    pub(crate) fn overflow_registration_scan(&mut self) {
        let scans = self.registration_scans.as_mut().expect("active scan");
        scans.build.as_mut().unwrap().overflow = true;
    }

    /// Repairs own every turn, and discovery waits for the changes to slow.
    pub(crate) fn registration_scan_behind(&self) -> bool {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.build.as_ref())
            .is_some_and(RegistrationScan::behind)
    }

    pub(crate) fn take_registration_page(&mut self) -> RegistrationPage {
        self.take_registration_page_inner(None)
    }

    pub(crate) fn take_registration_page_bounded(
        &mut self,
        mut candidate_count: impl FnMut(&Prefix) -> usize,
    ) -> RegistrationPage {
        self.take_registration_page_inner(Some((page_candidate_budget(), &mut candidate_count)))
    }

    fn take_registration_page_inner(
        &mut self,
        candidate_limit: Option<CandidateLimit<'_>>,
    ) -> RegistrationPage {
        let scan = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.build.as_mut())
            .expect("registration owns a scan");
        let skip_queued = scan.displaced.is_some() || scan.track_candidates;
        Self::take_scan_page(&self.routes, scan, skip_queued, true, candidate_limit)
    }

    pub(crate) fn start_policy_discovery(&mut self, gid: usize) {
        self.start_registration_scan();
        self.registration_scans
            .as_mut()
            .expect("started above")
            .published_destination = Some(gid);
    }

    pub(crate) fn stop_policy_discovery(&mut self, gid: usize) {
        if let Some(scans) = &mut self.registration_scans
            && scans.published_destination == Some(gid)
        {
            scans.published_destination = None;
            self.stop_registration_scan();
        }
    }

    pub(crate) fn start_member_replay_scan(&mut self, peer: PeerId, group: Option<(Afi, usize)>) {
        let scans = self.registration_scans.get_or_insert_with(Box::default);
        let scan = RegistrationScan {
            circle: group.is_none().then_some(ScanBoundary::START),
            group_slots: group.map(|(afi, slots)| (afi, 0..slots)),
            ..RegistrationScan::default()
        };
        let previous = scans.members.insert(peer, scan);
        assert!(previous.is_none(), "replay already registered");
    }

    pub(crate) fn member_replay_scan_status(&self, peer: PeerId) -> RegistrationScanStatus {
        self.registration_scans
            .as_ref()
            .expect("active replay")
            .members[&peer]
            .status()
    }

    /// Whether the member has finished discovery; repairs may still be queued.
    pub(crate) fn member_replay_discovery_finished(&self, peer: PeerId) -> bool {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.members.get(&peer))
            .is_some_and(|scan| scan.discovery_finished)
    }

    /// The repairs taken so far, and the count that serves all of this moment.
    pub(crate) fn member_replay_progress(&self, peer: PeerId) -> Option<(u64, u64)> {
        let scan = self.registration_scans.as_ref()?.members.get(&peer)?;
        Some(scan.progress())
    }

    pub(crate) fn member_replay_change_recorded(&self, peer: PeerId, prefix: Prefix) -> bool {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.members.get(&peer))
            .is_some_and(|scan| scan.queued.contains(&prefix))
    }

    /// The member's queued repairs.
    pub(crate) fn member_replay_repairs(&self, peer: PeerId) -> Option<usize> {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.members.get(&peer))
            .map(|scan| scan.repairs.len())
    }

    /// Queue a repair for a group change that wrote no Loc-RIB row. `false`
    /// once the member's repair log has overflowed.
    pub(crate) fn record_member_replay_change(&mut self, peer: PeerId, prefix: Prefix) -> bool {
        let scan = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.members.get_mut(&peer))
            .expect("active replay");
        scan.record(prefix, None);
        !scan.overflow
    }

    /// `peer`'s next page from its own scan: queued repairs, or the next part
    /// of its one pass. `listed` gives every key that the member was refused.
    /// They follow the table in pages, and a pass that was not cut skips the
    /// Loc-RIB buckets.
    pub(crate) fn take_member_replay_page(
        &mut self,
        peer: PeerId,
        table: &crate::adj_rib_out::AdjRibOut,
        denials: bool,
        listed: impl FnOnce() -> Vec<Prefix>,
    ) -> RegistrationPage {
        let scan = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.members.get_mut(&peer))
            .expect("active replay");
        if scan.overflow || scan.repair_turn() {
            // A repair includes withdrawals, even for keys no longer in the Loc-RIB.
            return Self::take_scan_page(&self.routes, scan, true, true, None);
        }
        if let Some((_, slots)) = &mut scan.group_slots {
            let visits = slots.len().min(registration_page_rows());
            let keys = slots
                .by_ref()
                .take(visits)
                .filter_map(|slot| table.unicast_slot(slot))
                .filter(|route| !scan.queued.contains(&route.prefix))
                .map(|route| route.prefix)
                .collect();
            scan.discovery_finished = slots.start == slots.end;
            scan.repair_due = true;
            return RegistrationPage {
                keys,
                bucket_visits: visits,
                repairs: 0,
                displaced: Vec::new(),
            };
        }
        // Behind the table come the keys without a row. A pass that was cut
        // finds the live ones among the buckets, with the rows it left out.
        if let Some(cursor) = &mut scan.circle
            && (cursor.position, scan.bucket) == (ScanPosition::Buckets(0), 0)
            && (scan.cut.is_none() || scan.refused.as_ref().is_none_or(|keys| !keys.is_empty()))
        {
            let refused = scan.refused.get_or_insert_with(listed);
            let left = refused.len().saturating_sub(registration_page_rows());
            let mut keys = refused.split_off(left);
            let bucket_visits = keys.len();
            keys.retain(|key| {
                // One without a route has its refusal ended.
                !scan.queued.contains(key) && table.iter_prefix(key).next().is_none()
            });
            if left == 0 && scan.cut.is_none() {
                cursor.next_pass();
                scan.discovery_finished = true;
            }
            scan.repair_due = true;
            return RegistrationPage {
                keys,
                bucket_visits,
                repairs: 0,
                displaced: Vec::new(),
            };
        }
        // Keep the old discovery scope: a group can retain rows whose
        // Loc-RIB winner is gone. The proof sweep still checks admissions.
        let page = Self::take_ordered_replay_page(&self.routes, scan, table, denials, |key| {
            self.routes.contains_key(key)
        });
        scan.discovery_finished = scan.circle == Some(ScanBoundary::FIRST_LAP);
        page
    }

    /// A dataset can restage a group without changing a Loc-RIB winner.
    /// `cohorts` are the shared scans the targets ride.
    pub(crate) fn record_targeted_replay_changes(
        &mut self,
        targets: &HashSet<PeerId>,
        cohorts: &[u32],
        changes: &HashSet<Prefix>,
    ) {
        let Some(scans) = &mut self.registration_scans else {
            return;
        };
        for (peer, scan) in &mut scans.members {
            if targets.contains(peer) {
                scan.record_changes(changes);
            }
        }
        for id in cohorts {
            if let Some(scan) = scans.cohorts.get_mut(id) {
                scan.record_changes(changes);
            }
        }
    }

    /// Start cohort `id`'s circular scan at the head of its group table.
    pub(crate) fn start_cohort_replay_scan(&mut self, id: u32) {
        let scans = self.registration_scans.get_or_insert_with(Box::default);
        let scan = RegistrationScan {
            circle: Some(ScanBoundary::START),
            ..RegistrationScan::default()
        };
        let previous = scans.cohorts.insert(id, scan);
        assert!(previous.is_none(), "cohort scan already registered");
    }

    pub(crate) fn stop_cohort_replay_scan(&mut self, id: u32) {
        if let Some(scans) = self.registration_scans.as_mut() {
            scans.cohorts.remove(&id);
            self.release_idle_registration_scans();
        }
    }

    fn cohort_scan(&self, id: u32) -> &RegistrationScan {
        self.registration_scans
            .as_ref()
            .and_then(|scans| scans.cohorts.get(&id))
            .expect("live cohort scan")
    }

    /// Where a member joining cohort `id`'s scan now completes: the same
    /// place one pass later. Among the buckets that place is the first shard
    /// boundary at or after the cursor. From here to there the scan passes
    /// every shard whole at least once, so a rehash that rewinds a shard's
    /// pass cannot split the member's view of it. A member that joins inside
    /// a shard sees the rest of that shard twice.
    ///
    /// The bound on that rounding: at most one shard read again, which is
    /// one extra pass of a table below 16,384 routes, still a single shard.
    pub(crate) fn cohort_replay_lap_end(&self, id: u32) -> ScanBoundary {
        let scan = self.cohort_scan(id);
        let mut end = scan.circle.expect("circular scan");
        end.lap += 1;
        if let ScanPosition::Buckets(shard) = &mut end.position {
            *shard += usize::from(scan.bucket != 0);
            if *shard == self.routes.shards().len() {
                end.next_pass();
            }
        }
        end
    }

    /// Whether cohort `id`'s scan has reached `end`. A pass cut before `end`
    /// reaches it only when it wraps. The member may have joined among the
    /// buckets, behind the shard of a key that had a row then and that lies
    /// behind the cut now.
    pub(crate) fn cohort_replay_lap_reached(&self, id: u32, end: ScanBoundary) -> bool {
        let scan = self.cohort_scan(id);
        let cursor = scan.circle.expect("circular scan");
        let cut = scan.cut.filter(|_| cursor.lap == end.lap);
        cursor >= end && cut.is_none_or(|cut| end.position <= ScanPosition::Table(Some(cut)))
    }

    pub(crate) fn cohort_replay_progress(&self, id: u32) -> (u64, u64) {
        self.cohort_scan(id).progress()
    }

    pub(crate) fn cohort_replay_overflowed(&self, id: u32) -> bool {
        self.cohort_scan(id).overflow
    }

    /// The changed keys on cohort `id`'s scan that no page has taken.
    pub(crate) fn cohort_replay_repairs(&self, id: u32) -> usize {
        self.cohort_scan(id).repairs.len()
    }

    pub(crate) fn cohort_replay_change_recorded(&self, id: u32, prefix: Prefix) -> bool {
        self.cohort_scan(id).queued.contains(&prefix)
    }

    /// Queue a repair for a group change that wrote no Loc-RIB row. `false`
    /// once the cohort's repair log has overflowed.
    pub(crate) fn record_cohort_replay_change(&mut self, id: u32, prefix: Prefix) -> bool {
        let scan = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.cohorts.get_mut(&id))
            .expect("live cohort scan");
        scan.record(prefix, None);
        !scan.overflow
    }

    /// The cohort's next page: queued repairs, or with `discover` the next
    /// part of its pass. A pass reads the rows of `table`, the cohort's group
    /// table, in prefix order, so that neighbors with equal attributes share
    /// UPDATEs. With `buckets` it then reads the Loc-RIB for the keys that
    /// have no row there. A page never crosses the end of a pass, and one
    /// without keys does not mean the pass has ended.
    ///
    /// A pass reads as many rows as the table had at its start and a quarter
    /// more, so that ordinary churn does not cut it. If there are still rows
    /// left, the buckets carry the rest, whatever `buckets` says.
    pub(crate) fn take_cohort_replay_page(
        &mut self,
        id: u32,
        discover: bool,
        table: &crate::adj_rib_out::AdjRibOut,
        buckets: bool,
    ) -> RegistrationPage {
        let scan = self
            .registration_scans
            .as_mut()
            .and_then(|scans| scans.cohorts.get_mut(&id))
            .expect("live cohort scan");
        if scan.overflow || !discover || scan.repair_turn() {
            return Self::take_scan_page(&self.routes, scan, true, discover, None);
        }
        Self::take_ordered_replay_page(&self.routes, scan, table, buckets, |_| true)
    }

    fn take_ordered_replay_page(
        routes: &ShardedMap<Prefix, u32>,
        scan: &mut RegistrationScan,
        table: &crate::adj_rib_out::AdjRibOut,
        buckets: bool,
        in_scope: impl Fn(&Prefix) -> bool,
    ) -> RegistrationPage {
        let cursor = scan.circle.as_mut().expect("circular scan");
        let mut page = RegistrationPage {
            keys: Vec::new(),
            bucket_visits: 0,
            repairs: 0,
            displaced: Vec::new(),
        };
        if let ScanPosition::Table(after) = cursor.position {
            // The cursor is the last prefix visited, not the last one kept: a
            // pending repair owns the others.
            let mut last = after;
            if after.is_none() {
                let rows =
                    table.unicast_prefix_count(Afi::Ipv4) + table.unicast_prefix_count(Afi::Ipv6);
                scan.table_left = rows + rows / 4 + registration_page_rows();
                scan.cut = None;
            }
            let limit = registration_page_rows().min(scan.table_left);
            for prefix in table.unicast_prefixes_after(after).take(limit) {
                last = Some(prefix);
                page.bucket_visits += 1;
                if !scan.queued.contains(&prefix) && in_scope(&prefix) {
                    page.keys.push(prefix);
                }
            }
            scan.table_left -= page.bucket_visits;
            if page.bucket_visits == limit && scan.table_left != 0 {
                cursor.position = ScanPosition::Table(last);
            } else if page.bucket_visits == limit {
                #[cfg(test)]
                crate::manager::record_work("cohort_scan_cuts", 1);
                scan.cut = last;
                cursor.position = ScanPosition::Buckets(0);
            } else if buckets {
                cursor.position = ScanPosition::Buckets(0);
            } else {
                cursor.next_pass();
            }
            scan.repair_due = true;
            return page;
        }
        if !buckets && scan.cut.is_none() {
            // The last member that needed the buckets has left.
            cursor.next_pass();
            (scan.shard, scan.bucket) = (0, 0);
            return page;
        }
        page = Self::take_scan_page(routes, scan, true, true, None);
        // The table part of the pass covers these. Reading them twice would
        // send each member that sourced routes its table twice.
        page.keys.retain(|prefix| {
            scan.cut.is_some_and(|cut| *prefix > cut) || table.iter_prefix(prefix).next().is_none()
        });
        page
    }

    pub(crate) fn stop_member_replay_scan(&mut self, peer: PeerId) {
        if let Some(scans) = self.registration_scans.as_mut() {
            scans.members.remove(&peer);
            self.release_idle_registration_scans();
        }
    }

    /// Scan the table for `peer`'s first table, or for its policy reload,
    /// behind every client already scanning.
    pub(crate) fn start_first_table_scan(&mut self, peer: PeerId, reload: bool) {
        let place = self.first_tables().map(|(place, _)| place + 1).max();
        self.registration_scans
            .get_or_insert_with(Box::default)
            .first_tables
            .insert(
                peer,
                FirstTable {
                    reload,
                    place: place.unwrap_or(0),
                    ..FirstTable::default()
                },
            );
    }

    /// Clients whose first table is not fully read, with their places in join
    /// order.
    pub(crate) fn first_tables(&self) -> impl Iterator<Item = (u64, PeerId)> {
        self.registration_scans
            .iter()
            .flat_map(|scans| &scans.first_tables)
            .map(|(&peer, table)| (table.place, peer))
    }

    fn first_table(&self, peer: PeerId) -> Option<&FirstTable> {
        self.registration_scans.as_ref()?.first_tables.get(&peer)
    }

    /// Whether the open scan of `peer` is a policy reload's, not the one of its
    /// first table.
    pub(crate) fn private_reload_open(&self, peer: PeerId) -> bool {
        self.first_table(peer).is_some_and(|table| table.reload)
    }

    /// Whether `peer`'s first table is not fully read.
    pub(crate) fn first_table_open(&self, peer: PeerId) -> bool {
        self.first_table(peer).is_some()
    }

    /// Whether no page of `peer`'s first table was read yet.
    pub(crate) fn first_table_unread(&self, peer: PeerId) -> bool {
        self.first_table(peer)
            .is_some_and(|table| table.restarts == 0 && table.scan.unread())
    }

    /// Read `peer`'s first table from its start again. `None` when it was
    /// restarted `limit` times, else whether pages were read since the last
    /// start.
    pub(crate) fn restart_first_table(&mut self, peer: PeerId, limit: u16) -> Option<bool> {
        let scans = self.registration_scans.as_mut()?;
        let table = scans.first_tables.get_mut(&peer)?;
        let read = !table.scan.unread();
        if read {
            if table.restarts == limit {
                return None;
            }
            table.restarts += 1;
            table.scan = RegistrationScan::default();
        }
        Some(read)
    }

    /// How often inserts moved the buckets under `peer`'s first table, so that
    /// it read a shard from its start again.
    pub(crate) fn first_table_rewinds(&self, peer: PeerId) -> u16 {
        self.first_table(peer).map_or(0, |table| table.scan.rewinds)
    }

    /// Whether `peer`'s first table has pages to read.
    pub(crate) fn first_table_pages_left(&self, peer: PeerId) -> bool {
        self.first_table(peer)
            .is_some_and(|table| !table.scan.discovery_finished)
    }

    #[cfg(test)]
    pub(crate) fn set_first_table_rewinds(&mut self, peer: PeerId, count: u16) {
        let scans = self.registration_scans.as_mut().unwrap();
        scans.first_tables.get_mut(&peer).unwrap().scan.rewinds = count;
    }

    /// The next page of `peer`'s first table, ending at the next prefix
    /// boundary once `candidate_count` reaches [`page_candidate_budget`]. The
    /// call behind the last page ends the scan, so it stays open until that
    /// page is sent.
    pub(crate) fn take_first_table_page(
        &mut self,
        peer: PeerId,
        mut candidate_count: impl FnMut(&Prefix) -> usize,
    ) -> Option<Vec<Prefix>> {
        let scans = self.registration_scans.as_mut()?;
        let scan = &mut scans.first_tables.get_mut(&peer)?.scan;
        if scan.discovery_finished {
            self.stop_first_table_scan(peer);
            return Some(Vec::new());
        }
        Some(
            Self::take_scan_page(
                &self.routes,
                scan,
                false,
                true,
                Some((page_candidate_budget(), &mut candidate_count)),
            )
            .keys,
        )
    }

    /// Whether a scan ended.
    pub(crate) fn stop_first_table_scan(&mut self, peer: PeerId) -> bool {
        let stopped = self
            .registration_scans
            .as_mut()
            .is_some_and(|scans| scans.first_tables.remove(&peer).is_some());
        if stopped {
            self.release_idle_registration_scans();
        }
        stopped
    }

    fn release_idle_registration_scans(&mut self) {
        if self.registration_scans.as_ref().is_some_and(|scans| {
            scans.build.is_none()
                && scans.members.is_empty()
                && scans.cohorts.is_empty()
                && scans.first_tables.is_empty()
                && scans.vpn_tables.is_empty()
        }) {
            self.registration_scans = None;
        }
    }

    pub(crate) fn vpn_scan_rewinds(&self, peer: PeerId, afi: Afi) -> Option<u16> {
        let scans = self.registration_scans.as_ref()?;
        Some(scans.vpn_tables.get(&(peer, afi as u16))?.rewinds)
    }

    pub(crate) fn set_vpn_scan(&mut self, peer: PeerId, afi: Afi, next: Option<(usize, usize)>) {
        let key = (peer, afi as u16);
        if let Some(position) = next {
            let scans = self.registration_scans.get_or_insert_with(Box::default);
            let scan = scans.vpn_tables.entry(key).or_default();
            (scan.shard, scan.bucket) = position;
        } else if let Some(scans) = &mut self.registration_scans {
            scans.vpn_tables.remove(&key);
            self.release_idle_registration_scans();
        }
    }

    pub(crate) fn vpn_scan_page(
        &self,
        peer: PeerId,
        afi: Afi,
        mut take_l3: impl FnMut(rustbgpd_wire::VpnRouteKey) -> bool,
        mut take_evpn: impl FnMut(EvpnRouteKey) -> bool,
    ) -> Option<(usize, usize)> {
        let scan = &self.registration_scans.as_ref()?.vpn_tables[&(peer, afi as u16)];
        if afi == Afi::L2Vpn {
            scan.buckets(&self.evpn_routes, |slot| {
                take_evpn(
                    self.evpn_bodies
                        .get(slot)
                        .expect("route index names a live slot")
                        .key(),
                )
            })
        } else {
            scan.buckets(&self.vpn_routes, |slot| {
                let (route, _) = self
                    .vpn_bodies
                    .get(slot)
                    .expect("route index names a live slot");
                take_l3(route.nlri.key())
            })
        }
    }

    fn take_scan_page(
        routes: &ShardedMap<Prefix, u32>,
        scan: &mut RegistrationScan,
        skip_queued: bool,
        discover: bool,
        mut candidate_limit: Option<CandidateLimit<'_>>,
    ) -> RegistrationPage {
        let mut page = RegistrationPage {
            keys: Vec::new(),
            bucket_visits: 0,
            repairs: 0,
            displaced: Vec::new(),
        };
        if scan.overflow {
            return page;
        }
        // Alternate when both have work. Deferring all repairs until the last
        // bucket lets even a trickle of distinct changes overflow a long scan.
        // Past half the log, repairs take every turn. A page then serves as
        // many keys as one route chunk can change, so a peer whose messages
        // span several chunks cannot fill the log. Discovery keeps the turns
        // on which the log is at most half full, at least one per message.
        if !discover || scan.repair_turn() {
            scan.repair_pages = if scan.repair_due {
                1
            } else {
                scan.repair_pages.saturating_add(1)
            };
            scan.repair_due = false;
            // No candidate limit here: input adds keys, however many paths they
            // have, and a page that serves fewer of them loses ground to it.
            let count = scan.repairs.len().min(registration_page_rows());
            page.keys.reserve_exact(count);
            // Changes to just-serviced keys rejoin behind older outstanding repairs.
            for key in scan.take_repairs(count) {
                #[cfg(test)]
                REGISTRATION_VISITS
                    .with(|visits| visits.update(|(buckets, repairs)| (buckets, repairs + 1)));
                page.keys.push(key);
            }
            if let Some(displaced) = &mut scan.displaced {
                page.displaced.extend(displaced.drain(..count).flatten());
            }
            page.repairs = count;
            scan.served += count as u64;
            return page;
        }
        let mut candidates = 0usize;
        let mut stopped = false;
        let shards = routes.shards();
        while let Some(shard) = shards.get(scan.shard) {
            let end = shard.num_buckets();
            let count = (end - scan.bucket).min(registration_page_rows() - page.bucket_visits);
            let mut visited = 0;
            for index in scan.bucket..scan.bucket + count {
                if let Some((key, _)) = shard.get_bucket(index)
                    && (!skip_queued || !scan.queued.contains(key))
                {
                    if let Some((limit, ref mut count_for)) = candidate_limit {
                        let cost = count_for(key);
                        if !page.keys.is_empty() && candidates.saturating_add(cost) > limit {
                            stopped = true;
                            break;
                        }
                        candidates = candidates.saturating_add(cost);
                    }
                    // A pending repair owns this winner for policy accounting
                    // or delivery. The normal discovery page must not emit it first.
                    page.keys.push(*key);
                }
                #[cfg(test)]
                REGISTRATION_VISITS
                    .with(|visits| visits.update(|(buckets, repairs)| (buckets + 1, repairs)));
                visited += 1;
            }
            page.bucket_visits += visited;
            scan.bucket += visited;
            if scan.bucket == end {
                scan.shard += 1;
                scan.bucket = 0;
            }
            if stopped || page.bucket_visits == registration_page_rows() {
                break;
            }
        }
        if let Some(cursor) = &mut scan.circle {
            if scan.shard == shards.len() {
                cursor.next_pass();
                scan.shard = 0;
            } else {
                cursor.position = ScanPosition::Buckets(scan.shard);
            }
        } else {
            scan.discovery_finished = scan.shard == shards.len();
        }
        scan.repair_due = true;
        page
    }

    /// Record that `prefix` entered or left `routes`, deferring the ordered
    /// index update to the next listing. Once the journal would cost as much
    /// to replay as a rebuild, switch to the rebuild flag and drop it — this
    /// also bounds journal memory when no listing ever runs.
    #[inline]
    fn note_membership_change(&mut self, prefix: Prefix) {
        if self.ordered_index_mode != OrderedIndexMode::Lazy {
            if self.routes.contains_key(&prefix) {
                self.ordered_prefixes.entry_or_default(prefix);
            } else {
                self.ordered_prefixes.remove(&prefix);
            }
            return;
        }
        if self.ordered_rebuild {
            return;
        }
        // Count the entry about to be pushed: once the journal would match
        // the table size, replay costs the same as a rebuild — and during
        // bulk table growth the journal otherwise chases the table from one
        // entry behind, duplicating every prefix for nothing.
        if self.ordered_journal.len() + 1 >= self.routes.len().max(ORDERED_JOURNAL_MIN_CAP) {
            self.ordered_rebuild = true;
            // Release the outgrown buffer but keep the floor warm: the next
            // notes after the rebuild must not re-pay the first allocation.
            self.ordered_journal = Vec::with_capacity(ORDERED_JOURNAL_MIN_CAP);
            return;
        }
        self.ordered_journal.push(prefix);
    }

    /// Bring `ordered_prefixes` back in sync with `routes` membership.
    fn sync_ordered_index(&mut self) {
        if self.ordered_rebuild {
            self.ordered_prefixes.clear();
            for prefix in self.routes.keys() {
                self.ordered_prefixes.entry_or_default(*prefix);
            }
            self.ordered_rebuild = false;
        } else {
            let Self {
                routes,
                ordered_prefixes,
                ordered_journal,
                ..
            } = self;
            for prefix in ordered_journal.drain(..) {
                if routes.contains_key(&prefix) {
                    ordered_prefixes.entry_or_default(prefix);
                } else {
                    ordered_prefixes.remove(&prefix);
                }
            }
        }
    }

    /// Iterate over all best routes.
    ///
    /// # Panics
    ///
    /// Iteration panics if the prefix index references a vacant slot.
    pub fn iter(&self) -> impl Iterator<Item = &Route> {
        self.routes.values().map(|&h| {
            #[cfg(test)]
            crate::manager::grouped_move_work::count("best route iter visits", 1);
            &self.winners.get(h).expect("live winner").0
        })
    }

    /// The prefixes of the best routes with their places `(shard, bucket)`,
    /// once around the table from `place`. A place from before the table
    /// grew is only a worse start.
    pub(crate) fn prefixes_around(
        &self,
        place: (usize, usize),
    ) -> impl Iterator<Item = ((usize, usize), Prefix)> {
        let shards = self.routes.shards();
        (0..=shards.len()).flat_map(move |step| {
            let at = (place.0 + step) % shards.len();
            let buckets = shards[at].num_buckets();
            let start = if step == 0 { place.1 } else { 0 };
            let end = if step < shards.len() {
                buckets
            } else {
                place.1.min(buckets)
            };
            let row = move |bucket| Some(((at, bucket), shards[at].get_bucket(bucket)?.0));
            (start..end).filter_map(row)
        })
    }

    /// Every prefix with a unicast best route, each exactly once (the
    /// table's own keys).
    #[cfg(test)]
    pub(crate) fn prefixes(&self) -> impl ExactSizeIterator<Item = Prefix> + '_ {
        self.routes.keys().copied()
    }

    /// Iterate best routes in route-query identity order, excluding rows at
    /// or before `after`. There is one best per prefix, so the compact prefix
    /// index supplies the full ordering. Resolve each prefix through the
    /// current winner map, never a handle retained across mutations.
    ///
    /// Takes `&mut self` to fold journaled membership changes into the
    /// ordered index before walking it — the index is only guaranteed to
    /// mirror `routes` while a listing runs.
    pub fn iter_ordered_from(
        &mut self,
        after: Option<RouteQueryKey>,
    ) -> impl Iterator<Item = &Route> {
        self.iter_ordered_family_from(after, None)
    }

    pub(crate) fn iter_ordered_family_from(
        &mut self,
        after: Option<RouteQueryKey>,
        family: Option<Afi>,
    ) -> impl Iterator<Item = &Route> {
        self.sync_ordered_index();
        self.ordered_prefixes
            .iter_from(crate::update::route_query_start_prefix(after, family))
            .filter_map(|(prefix, ())| self.winner(&prefix).map(|(route, _)| route))
            .filter(move |route| after.is_none_or(|cursor| route_query_key(route) > cursor))
    }

    /// Called when the startup roster is installed, before the actor runs.
    /// An embedding that installs it on a seeded manager pays any existing
    /// listing-index synchronization here, outside the release turn.
    pub(crate) fn set_release_index_eager(&mut self, enabled: bool) {
        match (self.ordered_index_mode, enabled) {
            (OrderedIndexMode::Lazy, true) => {
                self.sync_ordered_index();
                self.ordered_index_mode = OrderedIndexMode::StartupRelease;
            }
            (OrderedIndexMode::StartupRelease, false) => {
                self.ordered_index_mode = OrderedIndexMode::Lazy;
            }
            _ => {}
        }
    }

    pub(crate) fn release_prefixes_from(
        &self,
        start: Option<Prefix>,
    ) -> impl Iterator<Item = Prefix> {
        debug_assert!(self.ordered_index_mode != OrderedIndexMode::Lazy);
        self.ordered_prefixes.iter_from(start).map(|(key, ())| key)
    }

    /// Enable eager ordered-prefix maintenance for internal dataplane pages.
    ///
    /// The caller must select this mode before any unicast best route exists;
    /// switching a populated lazy table would otherwise require an unbounded
    /// synchronous rebuild.
    pub(crate) fn enable_dataplane_prefix_index(&mut self) -> bool {
        if !self.routes.is_empty()
            || self.ordered_prefixes.iter_from(None).next().is_some()
            || !self.ordered_journal.is_empty()
            || self.ordered_rebuild
        {
            return false;
        }
        self.ordered_index_mode = OrderedIndexMode::Dataplane;
        true
    }

    /// Whether bounded dataplane pages may read the eager index.
    pub(crate) const fn dataplane_prefix_index_enabled(&self) -> bool {
        matches!(self.ordered_index_mode, OrderedIndexMode::Dataplane)
    }

    /// Iterate live best routes strictly after a prefix cursor without
    /// synchronizing or rebuilding the ordered index.
    ///
    /// Callers must first check [`Self::dataplane_prefix_index_enabled`].
    pub(crate) fn iter_dataplane_ordered_after(
        &self,
        after: Option<Prefix>,
    ) -> impl Iterator<Item = &Route> {
        debug_assert!(self.dataplane_prefix_index_enabled());
        self.ordered_prefixes
            .iter_after(after)
            .filter_map(|(prefix, ())| self.winner(&prefix).map(|(route, _)| route))
    }

    /// Physical hash buckets across the unicast Loc-RIB shards. Tests use it
    /// to check that a bucket-page walk charges empty buckets.
    #[cfg(test)]
    pub(crate) fn physical_buckets(&self) -> usize {
        self.routes
            .shards()
            .iter()
            .map(hashbrown::HashTable::num_buckets)
            .sum()
    }

    /// Return the number of unicast best routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Best routes across all families, including non-prefix keys.
    pub(crate) fn total_best_routes(&self) -> usize {
        self.len()
            + self.flowspec_len()
            + self.evpn_len()
            + self.bgpls_len()
            + self.vpn_len()
            + self.labeled_len()
            + self.rtc_len()
    }

    /// Make room for `prefixes` in a table that never had a row. Without it
    /// the parts of the table, which fill alike, all grow within a few pages.
    /// An empty table that had rows still has buckets, and an open scan can be
    /// at one of them. Without buckets every scan is at the start of a part.
    pub(crate) fn reserve_prefixes(&mut self, prefixes: usize, checkpoint: &mut impl FnMut()) {
        let mut parts = self.routes.shards().iter();
        if parts.all(|part| part.allocation_size() == 0) {
            self.routes.reserve_count_with(prefixes, checkpoint);
        }
    }

    /// Best routes per family pair, `[first, second]`: unicast, `FlowSpec`,
    /// VPN and labeled split `[IPv4, IPv6]`; BGP-LS splits
    /// `[linkstate, linkstate_vpn]`. O(1) from maintained counts.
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
            labeled: split(self.labeled_routes.len(), second.labeled),
            bgpls: split(self.bgpls_routes.len(), second.bgpls),
        }
    }

    /// Return the backing capacity of the unicast best-path map.
    ///
    /// Exposed only to benchmark / memory-profile harnesses so they can
    /// distinguish route-count growth from hash-table capacity cliffs.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn bench_route_capacity(&self) -> usize {
        self.routes.capacity()
    }

    /// Ordered-index staleness probe: `(indexed prefixes, journaled changes)`.
    ///
    /// Exposed only to the test asserting that `recompute` stays off the
    /// ordered index (journaling membership changes for the next listing to
    /// replay). That test fails if eager index maintenance is ever restored
    /// to the recompute hot path.
    #[cfg(test)]
    pub(crate) fn ordered_index_probe(&self) -> (usize, usize) {
        (
            self.ordered_prefixes.iter_from(None).count(),
            self.ordered_journal.len(),
        )
    }

    /// Eager-index state probe for deterministic dataplane paging tests.
    #[cfg(test)]
    pub(crate) fn dataplane_index_probe(&self) -> (bool, usize, usize, bool) {
        (
            self.dataplane_prefix_index_enabled(),
            self.ordered_prefixes.iter_from(None).count(),
            self.ordered_journal.len(),
            self.ordered_rebuild,
        )
    }

    /// Compact ordered-index memory receipt for the dataplane benchmark.
    #[cfg(feature = "bench-internals")]
    pub(crate) fn bench_ordered_index_receipt(&self) -> (usize, usize) {
        (
            self.ordered_prefixes.len(),
            self.ordered_prefixes.mem_size(),
        )
    }

    /// Return `true` if no best routes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    fn winner(&self, prefix: &Prefix) -> Option<&(Route, SystemTime)> {
        let &h = self.routes.get(prefix)?;
        Some(self.winners.get(h).expect("live winner"))
    }

    /// Look up the best route for a prefix.
    #[must_use]
    pub fn get(&self, prefix: &Prefix) -> Option<&Route> {
        #[cfg(test)]
        crate::manager::grouped_move_work::count("best route lookups", 1);
        self.winner(prefix).map(|(route, _)| route)
    }

    /// Return the closest installed ancestor of `query` and its selected route.
    ///
    /// The lookup-hot Loc-RIB deliberately stays hash-backed, so a point LPM
    /// query walks canonical ancestors from most to least specific. This is
    /// bounded to 33 probes for IPv4 and 129 for IPv6 and adds no hot-path
    /// index maintenance.
    #[must_use]
    pub fn longest_match(&self, query: &Prefix) -> Option<(Prefix, &Route)> {
        match query {
            Prefix::V4(query) => ancestor_probe_lengths(&Prefix::V4(*query)).find_map(|len| {
                let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(query.addr, len));
                self.get(&prefix).map(|route| (prefix, route))
            }),
            Prefix::V6(query) => ancestor_probe_lengths(&Prefix::V6(*query)).find_map(|len| {
                let prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(query.addr, len));
                self.get(&prefix).map(|route| (prefix, route))
            }),
        }
    }

    /// Look up the best route for a prefix together with its
    /// wall-clock Loc-RIB install time (RFC 9069 per-peer header
    /// timestamp for the BMP dump path).
    #[must_use]
    pub fn get_with_install_time(&self, prefix: &Prefix) -> Option<(&Route, SystemTime)> {
        self.winner(prefix)
            .map(|(route, installed_at)| (route, *installed_at))
    }

    /// Wall-clock install time of the current best for `prefix`,
    /// captured when the best last changed.
    #[must_use]
    pub fn install_time(&self, prefix: &Prefix) -> Option<SystemTime> {
        self.winner(prefix).map(|(_, installed_at)| *installed_at)
    }

    // --- FlowSpec methods ---

    /// Recompute the best `FlowSpec` route for a rule from the given candidates.
    ///
    /// Uses the same full BGP preference chain as `flowspec_tiebreak()`.
    /// Returns `true` if the selection changed.
    pub fn recompute_flowspec<'a>(
        &mut self,
        key: FlowSpecKey,
        candidates: impl Iterator<Item = &'a FlowSpecRoute>,
    ) -> bool {
        let Some(best) = candidates.min_by(|a, b| flowspec_tiebreak(a, b)) else {
            return self.remove_flowspec(&key);
        };
        // Keep ordinary GR status visible without sending the same rule
        // again. A change to the action in extended communities still counts.
        if let Some(old) = self.flowspec_routes.get_mut(&key)
            && old.same_advertisement(best)
        {
            old.is_stale = best.is_stale;
            return false;
        }
        let (v6, vpn) = (key.afi == Afi::Ipv6, key.rd.is_some());
        let added = self.flowspec_routes.insert(key, best.clone()).is_none();
        track(&mut self.second_family.flowspec, v6 && !vpn, added, false);
        track(
            &mut self.second_family.flowspec_vpn[usize::from(v6)],
            vpn,
            added,
            false,
        );
        true
    }

    /// Look up the best `FlowSpec` route for a rule.
    #[must_use]
    pub fn get_flowspec(&self, key: &FlowSpecKey) -> Option<&FlowSpecRoute> {
        self.flowspec_routes.get(key)
    }

    /// Iterate over all best `FlowSpec` routes.
    pub fn iter_flowspec(&self) -> impl Iterator<Item = &FlowSpecRoute> {
        self.flowspec_routes.values()
    }

    /// Return the number of best `FlowSpec` routes.
    #[must_use]
    pub fn flowspec_len(&self) -> usize {
        self.flowspec_routes.len()
    }

    /// Remove the best `FlowSpec` route for a rule. Returns `true` if it existed.
    pub fn remove_flowspec(&mut self, key: &FlowSpecKey) -> bool {
        let removed = self.flowspec_routes.remove(key).is_some();
        track(
            &mut self.second_family.flowspec,
            key.afi == Afi::Ipv6 && key.rd.is_none(),
            false,
            removed,
        );
        track(
            &mut self.second_family.flowspec_vpn[usize::from(key.afi == Afi::Ipv6)],
            key.rd.is_some(),
            false,
            removed,
        );
        removed
    }

    // --- EVPN methods (RFC 7432) ---

    /// Recompute the best EVPN route for a key from the given candidates.
    ///
    /// Tie-break: Type 2 routes first run the MAC Mobility head (sticky
    /// flag + sequence number per RFC 7432 §15.1); all types then fall
    /// through to the standard BGP chain (see `evpn_tiebreak_simple`).
    /// DF-election hints for Type 1/4 are left to downstream VTEPs; the
    /// RR just reflects.
    ///
    /// Returns `true` if the selection changed.
    pub fn recompute_evpn<'a>(
        &mut self,
        key: EvpnRouteKey,
        candidates: impl Iterator<Item = &'a EvpnRibRoute>,
    ) -> bool {
        let best = candidates
            .filter(|route| crate::srv6::evpn_eligible(route))
            .min_by(|a, b| evpn_tiebreak_simple(a, b))
            .cloned();
        match best {
            Some(new_best) => {
                // Detect peer switches, GR/LLGR stale flips, AND same-peer
                // payload / attribute churn. A single originator updating a
                // Type 2 route with a new MAC Mobility sequence, sticky
                // flag flip, label/VNI change, Router MAC, ESI Label, or
                // any other attribute change must trigger redistribution —
                // `peer` alone would miss all of these cases.
                let existing = self.evpn_routes.lookup_mut(&mut self.evpn_bodies, &key);
                let changed = existing.as_deref().is_none_or(|old| {
                    old.peer != new_best.peer
                        || old.is_stale != new_best.is_stale
                        || old.is_llgr_stale != new_best.is_llgr_stale
                        || old.next_hop != new_best.next_hop
                        || old.peer_router_id != new_best.peer_router_id
                        || old.route != new_best.route
                        || old.attributes != new_best.attributes
                });
                if changed {
                    if let Some(old) = existing {
                        *old = new_best;
                        return true;
                    }
                    if matches!(key, EvpnRouteKey::Es { .. }) {
                        self.evpn_es_keys.insert(key);
                    }
                    // Asked once: an insert that moves nothing costs the same
                    // however many tables are being read.
                    if let Some(scans) = &mut self.registration_scans
                        && !scans.vpn_tables.is_empty()
                        && self
                            .evpn_routes
                            .insert_may_move_own_shard(&Fingerprint::of(&key))
                    {
                        for (&(_, afi), scan) in &mut scans.vpn_tables {
                            if afi == Afi::L2Vpn as u16 {
                                scan.rewind_before_insert(&self.evpn_routes, Fingerprint::of(&key));
                            }
                        }
                    }
                    self.evpn_routes
                        .insert_route(&mut self.evpn_bodies, &key, new_best, |_| ());
                }
                changed
            }
            None => self.remove_evpn(&key),
        }
    }

    /// Look up the best EVPN route for a key.
    #[must_use]
    pub fn get_evpn(&self, key: &EvpnRouteKey) -> Option<&EvpnRibRoute> {
        self.evpn_routes
            .lookup(&self.evpn_bodies, key)
            .map(|(_, route)| route)
    }

    /// Iterate over all best EVPN routes.
    pub fn iter_evpn(&self) -> impl Iterator<Item = &EvpnRibRoute> {
        self.evpn_routes.rows(&self.evpn_bodies)
    }

    /// Return the number of best EVPN routes.
    #[must_use]
    pub fn evpn_len(&self) -> usize {
        self.evpn_bodies.len()
    }

    /// Iterate over the best Type 4 (Ethernet Segment) routes only, in
    /// O(Type 4) through the key index.
    pub fn iter_evpn_es(&self) -> impl Iterator<Item = &EvpnRibRoute> {
        self.evpn_es_keys
            .iter()
            .filter_map(|key| self.get_evpn(key))
    }

    /// Remove the best EVPN route for a key. Returns `true` if it existed.
    pub fn remove_evpn(&mut self, key: &EvpnRouteKey) -> bool {
        self.evpn_es_keys.remove(key);
        self.evpn_routes.discard_route(&mut self.evpn_bodies, key)
    }

    // --- BGP-LS methods (RFC 9552) ---

    /// Recompute the selected BGP-LS route for a key from the given candidates.
    ///
    /// Selection uses the preference chain in `bgpls_tiebreak`: stale rank,
    /// `LOCAL_PREF`, `AS_PATH` length, ORIGIN, MED, eBGP over iBGP, effective
    /// BGP Identifier (`ORIGINATOR_ID` when present; a locally originated route
    /// ranks first), `CLUSTER_LIST` length, then peer address. The opaque
    /// BGP-LS NLRI identity remains the map key and is not parsed for selection.
    pub fn recompute_bgpls<'a>(
        &mut self,
        key: BgpLsRouteKey,
        candidates: impl Iterator<Item = &'a BgpLsRibRoute>,
    ) -> bool {
        let best = candidates.min_by(|a, b| bgpls_tiebreak(a, b)).cloned();
        match best {
            Some(new_best) => {
                let changed = self.bgpls_routes.get(&key).is_none_or(|old| {
                    old.peer != new_best.peer
                        || old.path_id != new_best.path_id
                        || old.is_stale != new_best.is_stale
                        || old.is_llgr_stale != new_best.is_llgr_stale
                        || old.next_hop != new_best.next_hop
                        || old.peer_router_id != new_best.peer_router_id
                        || old.attributes != new_best.attributes
                });
                if changed {
                    let vpn = key.family == BgpLsFamily::LinkStateVpn;
                    let added = self.bgpls_routes.insert(key, new_best).is_none();
                    track(&mut self.second_family.bgpls, vpn, added, false);
                }
                changed
            }
            None => self.remove_bgpls(&key),
        }
    }

    /// Insert or replace the selected BGP-LS route for a key.
    pub fn insert_bgpls(&mut self, route: BgpLsRibRoute) {
        let key = route.key();
        let vpn = key.family == BgpLsFamily::LinkStateVpn;
        let added = self.bgpls_routes.insert(key, route).is_none();
        track(&mut self.second_family.bgpls, vpn, added, false);
    }

    /// Look up the selected BGP-LS route for a key.
    #[must_use]
    pub fn get_bgpls(&self, key: &BgpLsRouteKey) -> Option<&BgpLsRibRoute> {
        self.bgpls_routes.get(key)
    }

    /// Iterate over all selected BGP-LS routes.
    pub fn iter_bgpls(&self) -> impl Iterator<Item = &BgpLsRibRoute> {
        self.bgpls_routes.values()
    }

    /// Return the number of selected BGP-LS routes.
    #[must_use]
    pub fn bgpls_len(&self) -> usize {
        self.bgpls_routes.len()
    }

    /// Remove the selected BGP-LS route for a key. Returns `true` if it existed.
    pub fn remove_bgpls(&mut self, key: &BgpLsRouteKey) -> bool {
        let removed = self.bgpls_routes.remove(key).is_some();
        let vpn = key.family == BgpLsFamily::LinkStateVpn;
        track(&mut self.second_family.bgpls, vpn, false, removed);
        removed
    }

    /// Recompute the best VPNv4/VPNv6 route for `key` from the candidates.
    ///
    /// Selection uses the preference chain in `vpn_cmp_chain` (no ORR costs):
    /// stale rank, `LOCAL_PREF`, `AS_PATH` length, ORIGIN, MED, eBGP over iBGP,
    /// effective BGP Identifier (`ORIGINATOR_ID` when present; a locally
    /// originated route ranks first), `CLUSTER_LIST` length, peer address, then
    /// inbound Add-Path path identifier, then the stable handle for two live
    /// handles of one endpoint. The MPLS label stack is route data, not
    /// a selection input; a same-peer relabel is caught by the `nlri` change
    /// check so the reflected label stays current.
    pub fn recompute_vpn<'a>(
        &mut self,
        key: rustbgpd_wire::VpnRouteKey,
        candidates: impl Iterator<Item = &'a VpnRibRoute>,
    ) -> bool {
        let best = candidates
            .filter(|route| crate::srv6::vpn_eligible(route))
            .min_by(|a, b| vpn_tiebreak(a, b));
        match best {
            Some(new_best) => {
                let changed = self.get_vpn(&key).is_none_or(|old| {
                    old.peer != new_best.peer
                        || old.path_id != new_best.path_id
                        || old.is_stale != new_best.is_stale
                        || old.is_llgr_stale != new_best.is_llgr_stale
                        || old.next_hop != new_best.next_hop
                        || old.link_local_next_hop != new_best.link_local_next_hop
                        || old.next_hop_scope != new_best.next_hop_scope
                        || old.origin_type != new_best.origin_type
                        || old.peer_router_id != new_best.peer_router_id
                        || old.nlri != new_best.nlri
                        || old.attributes != new_best.attributes
                });
                if changed {
                    self.store_vpn(key, new_best.clone());
                }
                changed
            }
            None => self.remove_vpn(&key),
        }
    }

    /// Selection for a key whose stored best an UPDATE left in place: only
    /// `challengers`, the paths the UPDATE changed, can displace it, since
    /// the stored best was the minimum of the other paths. A challenger
    /// replaces it only when strictly better. Equal paths from the same
    /// peer/path identity keep the stored best; two live handles on one
    /// endpoint order by the immutable `PeerId` after the endpoint and path
    /// identifier, matching a full rescan. Returns whether the selection
    /// changed.
    ///
    /// The stored copy stands in for the Adj-RIB-In copy: every writer that
    /// changes a stored path in place or removes it recomputes its key in
    /// full.
    pub(crate) fn challenge_vpn<'a>(
        &mut self,
        key: rustbgpd_wire::VpnRouteKey,
        challengers: impl Iterator<Item = &'a VpnRibRoute>,
    ) -> bool {
        let Some(best) = self.get_vpn(&key) else {
            return false;
        };
        let Some(winner) = challengers
            .filter(|route| crate::srv6::vpn_eligible(route))
            .min_by(|a, b| vpn_tiebreak(a, b))
            .filter(|winner| vpn_tiebreak(winner, best) == Ordering::Less)
        else {
            return false;
        };
        self.store_vpn(key, winner.clone());
        true
    }

    /// Insert or replace the selected VPN route for a key.
    pub fn insert_vpn(&mut self, route: VpnRibRoute) {
        self.store_vpn(route.nlri.key(), route);
    }

    /// The one VPN insert path, keeping the VPN-IPv6 count in step.
    fn store_vpn(&mut self, key: rustbgpd_wire::VpnRouteKey, route: VpnRibRoute) {
        // Asked once: an insert that moves nothing costs the same however many
        // tables are being read.
        if let Some(scans) = &mut self.registration_scans
            && !scans.vpn_tables.is_empty()
            && self
                .vpn_routes
                .insert_may_move_own_shard(&Fingerprint::of(&key))
        {
            // Both AFIs share the map, so either can move the other's keys.
            for (&(_, afi), scan) in &mut scans.vpn_tables {
                if afi != Afi::L2Vpn as u16 {
                    scan.rewind_before_insert(&self.vpn_routes, Fingerprint::of(&key));
                }
            }
        }
        let v6 = matches!(key.prefix, rustbgpd_wire::VpnPrefix::V6 { .. });
        let added = self
            .vpn_routes
            .insert_route(
                &mut self.vpn_bodies,
                &key,
                (route, SystemTime::now()),
                |_| (),
            )
            .is_none();
        track(&mut self.second_family.vpn, v6, added, false);
    }

    /// Look up the selected VPN route for an RD+prefix identity.
    #[must_use]
    pub fn get_vpn(&self, key: &rustbgpd_wire::VpnRouteKey) -> Option<&VpnRibRoute> {
        self.get_vpn_with_install_time(key).map(|(route, _)| route)
    }

    /// Look up the selected VPN route together with its wall-clock
    /// Loc-RIB install time (RFC 9069 per-peer header timestamp for
    /// the BMP dump path).
    #[must_use]
    pub fn get_vpn_with_install_time(
        &self,
        key: &rustbgpd_wire::VpnRouteKey,
    ) -> Option<(&VpnRibRoute, SystemTime)> {
        self.vpn_routes
            .lookup(&self.vpn_bodies, key)
            .map(|(_, (route, installed_at))| (route, *installed_at))
    }

    /// Wall-clock install time of the current selected VPN route for
    /// `key`, captured when the selection last changed.
    #[must_use]
    pub fn vpn_install_time(&self, key: &rustbgpd_wire::VpnRouteKey) -> Option<SystemTime> {
        self.get_vpn_with_install_time(key).map(|(_, time)| time)
    }

    /// Iterate over all selected VPN routes.
    pub fn iter_vpn(&self) -> impl Iterator<Item = &VpnRibRoute> {
        self.vpn_routes.rows(&self.vpn_bodies).map(|(route, _)| {
            #[cfg(test)]
            crate::manager::grouped_move_work::count("vpn route iter visits", 1);
            route
        })
    }

    /// Return the number of selected VPN routes.
    #[must_use]
    pub fn vpn_len(&self) -> usize {
        self.vpn_bodies.len()
    }

    /// Remove the selected VPN route for a key. Returns `true` if it existed.
    pub fn remove_vpn(&mut self, key: &rustbgpd_wire::VpnRouteKey) -> bool {
        let removed = self.vpn_routes.discard_route(&mut self.vpn_bodies, key);
        let v6 = matches!(key.prefix, rustbgpd_wire::VpnPrefix::V6 { .. });
        track(&mut self.second_family.vpn, v6, false, removed);
        removed
    }

    /// Recompute the best labeled-unicast route for `key` from the
    /// candidates.
    ///
    /// Selection uses the preference chain in `labeled_cmp_chain` (no ORR
    /// costs): stale rank, `LOCAL_PREF`, `AS_PATH` length, ORIGIN, MED, eBGP
    /// over iBGP, effective BGP Identifier (`ORIGINATOR_ID` when present; a
    /// locally originated route ranks first), `CLUSTER_LIST` length, peer
    /// address, then inbound Add-Path path identifier, then the stable handle
    /// for two live handles of one endpoint. The MPLS label stack is route
    /// data, not a selection input; a same-peer relabel is caught by the
    /// `nlri` change check so the reflected label stays current.
    pub fn recompute_labeled<'a>(
        &mut self,
        key: Prefix,
        candidates: impl Iterator<Item = &'a LabeledRibRoute>,
    ) -> bool {
        let best = candidates.min_by(|a, b| labeled_tiebreak(a, b));
        match best {
            Some(new_best) => {
                let changed = self.labeled_routes.get(&key).is_none_or(|old| {
                    old.peer != new_best.peer
                        || old.path_id != new_best.path_id
                        || old.is_stale != new_best.is_stale
                        || old.is_llgr_stale != new_best.is_llgr_stale
                        || old.next_hop != new_best.next_hop
                        || old.link_local_next_hop != new_best.link_local_next_hop
                        || old.next_hop_scope != new_best.next_hop_scope
                        || old.origin_type != new_best.origin_type
                        || old.peer_router_id != new_best.peer_router_id
                        || old.nlri != new_best.nlri
                        || old.attributes != new_best.attributes
                });
                if changed {
                    let v6 = matches!(key, Prefix::V6(_));
                    let added = self.labeled_routes.insert(key, new_best.clone()).is_none();
                    track(&mut self.second_family.labeled, v6, added, false);
                }
                changed
            }
            None => self.remove_labeled(&key),
        }
    }

    /// The labeled-unicast analog of [`Self::challenge_vpn`].
    pub(crate) fn challenge_labeled<'a>(
        &mut self,
        key: Prefix,
        challengers: impl Iterator<Item = &'a LabeledRibRoute>,
    ) -> bool {
        let Some(best) = self.labeled_routes.get(&key) else {
            return false;
        };
        let Some(winner) = challengers
            .min_by(|a, b| labeled_tiebreak(a, b))
            .filter(|winner| labeled_tiebreak(winner, best) == Ordering::Less)
        else {
            return false;
        };
        self.labeled_routes.insert(key, winner.clone());
        true
    }

    /// Insert or replace the selected labeled route for a key.
    pub fn insert_labeled(&mut self, route: LabeledRibRoute) {
        let key = route.nlri.key();
        let v6 = matches!(key, Prefix::V6(_));
        let added = self.labeled_routes.insert(key, route).is_none();
        track(&mut self.second_family.labeled, v6, added, false);
    }

    /// Look up the selected labeled route for a prefix identity.
    #[must_use]
    pub fn get_labeled(&self, key: &Prefix) -> Option<&LabeledRibRoute> {
        self.labeled_routes.get(key)
    }

    /// Iterate over all selected labeled routes.
    pub fn iter_labeled(&self) -> impl Iterator<Item = &LabeledRibRoute> {
        self.labeled_routes.values()
    }

    /// Return the number of selected labeled routes.
    #[must_use]
    pub fn labeled_len(&self) -> usize {
        self.labeled_routes.len()
    }

    /// Remove the selected labeled route for a key. Returns `true` if it
    /// existed.
    pub fn remove_labeled(&mut self, key: &Prefix) -> bool {
        let removed = self.labeled_routes.remove(key).is_some();
        track(
            &mut self.second_family.labeled,
            matches!(key, Prefix::V6(_)),
            false,
            removed,
        );
        removed
    }

    /// Recompute the best RT-Constrain route for `key` from the candidates.
    ///
    /// `rtc_tiebreak` prefers the locally originated default first. Among
    /// learned routes it compares stale rank, `LOCAL_PREF`, `AS_PATH` length,
    /// ORIGIN, MED, eBGP over iBGP, effective BGP Identifier (`ORIGINATOR_ID`
    /// when present), `CLUSTER_LIST` length, then peer address.
    pub fn recompute_rtc<'a>(
        &mut self,
        key: RtcRibRouteKey,
        candidates: impl Iterator<Item = &'a RtcRibRoute>,
    ) -> bool {
        let best = candidates.min_by(|a, b| rtc_tiebreak(a, b)).cloned();
        match best {
            Some(new_best) => {
                let changed = self.rtc_routes.get(&key).is_none_or(|old| {
                    old.peer != new_best.peer
                        || old.path_id != new_best.path_id
                        || old.is_stale != new_best.is_stale
                        || old.is_llgr_stale != new_best.is_llgr_stale
                        || old.next_hop != new_best.next_hop
                        || old.peer_router_id != new_best.peer_router_id
                        || old.nlri != new_best.nlri
                        || old.attributes != new_best.attributes
                });
                if changed {
                    self.rtc_routes.insert(key, new_best);
                }
                changed
            }
            None => self.rtc_routes.remove(&key).is_some(),
        }
    }

    /// Insert or replace the selected RTC route for a key.
    pub fn insert_rtc(&mut self, route: RtcRibRoute) {
        self.rtc_routes.insert(route.key(), route);
    }

    /// Look up the selected RTC route for a key.
    #[must_use]
    pub fn get_rtc(&self, key: &RtcRibRouteKey) -> Option<&RtcRibRoute> {
        self.rtc_routes.get(key)
    }

    /// Iterate over all selected RTC routes.
    pub fn iter_rtc(&self) -> impl Iterator<Item = &RtcRibRoute> {
        self.rtc_routes.values()
    }

    /// Return the number of selected RTC routes.
    #[must_use]
    pub fn rtc_len(&self) -> usize {
        self.rtc_routes.len()
    }

    /// Remove the selected RTC route for a key. Returns `true` if it existed.
    pub fn remove_rtc(&mut self, key: &RtcRibRouteKey) -> bool {
        self.rtc_routes.remove(key).is_some()
    }
}

/// EVPN uses the same ranks as unicast: fresh and GR-stale (0), then
/// locally LLGR-stale or carrying `LLGR_STALE` (2).
#[must_use]
pub fn evpn_stale_rank(route: &EvpnRibRoute) -> u8 {
    crate::best_path::stale_tier(route.is_llgr_stale, || {
        route.attributes.summary().llgr_stale
    })
}

/// BGP-preference + EVPN-aware tie-break for EVPN routes (RFC 7432 §15).
///
/// For Type 2 (MAC/IP Advertisement) routes, runs a MAC Mobility head
/// after freshness: higher sequence number wins, with sticky-MAC preservation —
/// a sticky MAC is not displaced by a non-sticky advertisement even at
/// a higher sequence number. Absence of the MAC Mobility community is
/// treated as sequence=0, sticky=false per RFC 7432 §7.7.
///
/// All route types then fall through to the same chain as unicast
/// `best_path_cmp` and the other family chains:
/// stale → `LocalPref` → `AS_PATH` length → ORIGIN → MED →
/// eBGP > iBGP → effective BGP Identifier → `CLUSTER_LIST` length →
/// peer address → immutable peer handle for two live handles of one endpoint.
///
/// The identifier step compares `ORIGINATOR_ID` when present, else the
/// advertising peer's BGP Identifier (RFC 4456 §9), and ranks a locally
/// originated VTEP route ahead of every received route: its
/// `peer_router_id` is an injection placeholder, not a BGP Identifier.
///
/// Two routes with different RDs both stay in the Loc-RIB. The dataplane
/// uses this order too when only one of them can go into the kernel.
#[must_use]
pub fn evpn_tiebreak_simple(a: &EvpnRibRoute, b: &EvpnRibRoute) -> Ordering {
    evpn_cmp_with_reason(a, b).0
}

pub(crate) fn evpn_cmp_with_reason(
    a: &EvpnRibRoute,
    b: &EvpnRibRoute,
) -> (Ordering, crate::best_path::BestPathReason) {
    use crate::best_path::BestPathReason as R;
    // LLGR precedes Type 2 sticky and sequence, ordinary GR does not.
    let (tier_a, tier_b) = (evpn_stale_rank(a), evpn_stale_rank(b));
    match tier_a.cmp(&tier_b) {
        Ordering::Equal => {}
        Ordering::Less => {
            return (
                Ordering::Less,
                crate::best_path::stale_tier_reason(b.is_llgr_stale),
            );
        }
        Ordering::Greater => {
            return (
                Ordering::Greater,
                crate::best_path::stale_tier_reason(a.is_llgr_stale),
            );
        }
    }

    // Type-specific head for Type 2 (MAC/IP): MAC Mobility sequence + sticky.
    if a.route_type() == 2 && b.route_type() == 2 {
        let (a_sticky, a_seq) = extract_mac_mobility(a);
        let (b_sticky, b_seq) = extract_mac_mobility(b);
        // Sticky protects against displacement by non-sticky. If one is
        // sticky and the other isn't, the sticky wins regardless of seq.
        match (a_sticky, b_sticky) {
            (true, false) => return (Ordering::Less, R::EvpnMacMobility),
            (false, true) => return (Ordering::Greater, R::EvpnMacMobility),
            _ => {}
        }
        // Higher sequence wins — reverse for `min_by`.
        match b_seq.cmp(&a_seq) {
            Ordering::Equal => {}
            other => return (other, R::EvpnMacMobility),
        }
    }

    // 1. Higher LocalPref is better — reverse for `min_by`.
    match b.local_pref().cmp(&a.local_pref()) {
        Ordering::Equal => {}
        other => return (other, R::HigherLocalPref),
    }
    // 2. Shorter AS_PATH is better.
    let a_len = a.as_path().map_or(0, AsPath::len);
    let b_len = b.as_path().map_or(0, AsPath::len);
    match a_len.cmp(&b_len) {
        Ordering::Equal => {}
        other => return (other, R::ShorterAsPath),
    }
    // 3. Lowest ORIGIN (IGP=0 < EGP=1 < Incomplete=2).
    match a.origin().cmp(&b.origin()) {
        Ordering::Equal => {}
        other => return (other, R::LowerOrigin),
    }
    // 4. Lower MED is better.
    match a.med().cmp(&b.med()) {
        Ordering::Equal => {}
        other => return (other, R::LowerMed),
    }
    // 5. eBGP preferred over iBGP.
    match (a.is_ebgp(), b.is_ebgp()) {
        (true, false) => return (Ordering::Less, R::EbgpOverIbgp),
        (false, true) => return (Ordering::Greater, R::EbgpOverIbgp),
        _ => {}
    }
    // 6. Lowest effective BGP Identifier (RFC 4271 §9.1.2.2 step (f);
    //    ORIGINATOR_ID substitutes per RFC 4456 §9). A locally originated
    //    route ranks ahead of any identifier.
    if let Some((cmp, reason)) = compare_bgp_identifier(
        (a.origin_type, a.originator_id(), a.peer_router_id),
        (b.origin_type, b.originator_id(), b.peer_router_id),
    ) {
        return (cmp, reason);
    }
    // 7. Shorter CLUSTER_LIST wins (RFC 4456 §9).
    match a.cluster_list().len().cmp(&b.cluster_list().len()) {
        Ordering::Equal => {}
        other => return (other, R::ShorterClusterList),
    }
    // 8. Final tiebreak: lower peer address, then the immutable handle for
    //    two live handles of one endpoint. EVPN has no path identifier, so
    //    reuse the shared peer tie-break with the common path ID zero.
    let (cmp, _) = crate::best_path::peer_tiebreak((a.peer, 0), (b.peer, 0));
    (cmp, R::LowerPeerAddress)
}

/// Values for the decisive EVPN comparator step, in winner / comparison order.
pub(crate) fn evpn_reason_detail(
    reason: crate::best_path::BestPathReason,
    a: &EvpnRibRoute,
    b: &EvpnRibRoute,
) -> String {
    use crate::best_path::BestPathReason as R;
    match reason {
        R::StalePreference => format!(
            "freshness rank {} versus {} (fresh/GR-stale=0, LLGR-stale=2)",
            evpn_stale_rank(a),
            evpn_stale_rank(b)
        ),
        R::LlgrStaleCommunity => format!(
            "freshness rank {} versus {} (fresh/GR-stale=0, LLGR-stale=2; \
             received LLGR_STALE community)",
            evpn_stale_rank(a),
            evpn_stale_rank(b)
        ),
        R::EvpnMacMobility => {
            let (a_sticky, a_sequence) = extract_mac_mobility(a);
            let (b_sticky, b_sequence) = extract_mac_mobility(b);
            format!(
                "MAC mobility sticky={a_sticky} sequence={a_sequence} versus sticky={b_sticky} sequence={b_sequence}"
            )
        }
        R::HigherLocalPref => format!("local_pref {} versus {}", a.local_pref(), b.local_pref()),
        R::ShorterAsPath => format!(
            "as_path length {} versus {}",
            a.as_path().map_or(0, AsPath::len),
            b.as_path().map_or(0, AsPath::len)
        ),
        R::LowerOrigin => format!("origin {:?} versus {:?}", a.origin(), b.origin()),
        R::LowerMed => format!("med {} versus {}", a.med(), b.med()),
        R::EbgpOverIbgp => format!("eBGP {} versus {}", a.is_ebgp(), b.is_ebgp()),
        R::LowerOriginatorId | R::LowerBgpIdentifier => {
            let show = |route: &EvpnRibRoute| {
                crate::best_path::effective_bgp_identifier(
                    route.origin_type,
                    route.originator_id(),
                    route.peer_router_id,
                )
                .map_or_else(|| "local".to_string(), |id| id.to_string())
            };
            format!("effective BGP identifier {} versus {}", show(a), show(b))
        }
        R::ShorterClusterList => format!(
            "cluster_list length {} versus {}",
            a.cluster_list().len(),
            b.cluster_list().len()
        ),
        R::LowerPeerAddress => match crate::best_path::scope_tie(a.peer, b.peer) {
            Some((x, y)) => format!("peer {x} versus {y} (scope tie-break)"),
            None if a.peer != b.peer && a.peer.endpoint() == b.peer.endpoint() => {
                let (left, right) = (a.peer.handle_parts(), b.peer.handle_parts());
                format!(
                    "peer {} handle {}.{} versus {}.{} (handle tie-break)",
                    a.peer, left.0, left.1, right.0, right.1
                )
            }
            None => format!("peer {} versus {}", a.peer, b.peer),
        },
        _ => reason.code().to_string(),
    }
}

/// Extract `(sticky, sequence_number)` from the MAC Mobility extended
/// community, if present. Absent community → `(false, 0)` per RFC 7432 §7.7.
fn extract_mac_mobility(route: &EvpnRibRoute) -> (bool, u32) {
    for ec in route.extended_communities() {
        if let Some((sticky, seq)) = ec.as_mac_mobility() {
            return (sticky, seq);
        }
    }
    (false, 0)
}

fn flowspec_stale_rank(route: &FlowSpecRoute) -> u8 {
    crate::best_path::stale_tier(route.is_llgr_stale, || {
        crate::best_path::carries_llgr_stale(route.communities())
    })
}

/// Full BGP best-path comparison for `FlowSpec` routes.
///
/// Uses the unicast `best_path_cmp` chain without its RPKI and ASPA steps,
/// which do not apply to `FlowSpec` routes: stale → `LOCAL_PREF` →
/// `AS_PATH` length → ORIGIN → MED → eBGP>iBGP → effective BGP Identifier →
/// `CLUSTER_LIST` length → peer address → inbound Add-Path path identifier.
fn flowspec_tiebreak(a: &FlowSpecRoute, b: &FlowSpecRoute) -> Ordering {
    let cmp = flowspec_stale_rank(a).cmp(&flowspec_stale_rank(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 1. Highest LOCAL_PREF wins → reverse comparison
    let cmp = b.local_pref().cmp(&a.local_pref());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 2. Shortest AS_PATH
    let a_len = a.as_path().map_or(0, AsPath::len);
    let b_len = b.as_path().map_or(0, AsPath::len);
    let cmp = a_len.cmp(&b_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 3. Lowest ORIGIN (IGP=0 < EGP=1 < Incomplete=2)
    let cmp = a.origin().cmp(&b.origin());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 4. Lowest MED (always-compare)
    let cmp = a.med().cmp(&b.med());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 5. eBGP over iBGP
    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 5.5. Lowest effective BGP Identifier (RFC 4271 §9.1.2.2 step (f);
    //      ORIGINATOR_ID substitutes per RFC 4456 §9)
    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, a.originator_id(), a.peer_router_id),
        (b.origin_type, b.originator_id(), b.peer_router_id),
    ) {
        return cmp;
    }

    // 5.6. Shortest CLUSTER_LIST length (RFC 4456 §9)
    let cmp = a.cluster_list().len().cmp(&b.cluster_list().len());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 6. Lowest peer address, then inbound Add-Path identifier (always
    //    zero today: FlowSpec does not negotiate Add-Path). The identifier
    //    has no preference semantics (RFC 7911 §2); it only makes distinct
    //    same-peer routes a total order.
    crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

fn bgpls_tiebreak(a: &BgpLsRibRoute, b: &BgpLsRibRoute) -> Ordering {
    let cmp = bgpls_stale_rank(a).cmp(&bgpls_stale_rank(b));
    if cmp != Ordering::Equal {
        return cmp;
    }
    let (sa, sb) = (a.attributes.summary(), b.attributes.summary());

    let cmp = sb.local_pref.cmp(&sa.local_pref);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.as_path_len.cmp(&sb.as_path_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.origin.cmp(&sb.origin);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.med.cmp(&sb.med);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, sa.originator_id, a.peer_router_id),
        (b.origin_type, sb.originator_id, b.peer_router_id),
    ) {
        return cmp;
    }

    let cmp = sa.cluster_list_len.cmp(&sb.cluster_list_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

fn bgpls_stale_rank(route: &BgpLsRibRoute) -> u8 {
    crate::best_path::stale_tier(route.is_llgr_stale, || {
        route.attributes.summary().llgr_stale
    })
}

pub(crate) fn vpn_tiebreak(a: &VpnRibRoute, b: &VpnRibRoute) -> Ordering {
    vpn_cmp_chain(a, b, None)
}

/// Compare two VPN routes under RFC 9107 Optimal Route Reflection.
///
/// The standard [`vpn_tiebreak`] chain with one extra step between the
/// eBGP/iBGP step and the BGP Identifier step — the same slot as
/// [`crate::best_path::best_path_cmp_orr`]: the configured vantage's
/// interior (SPF) cost to each route's `NEXT_HOP`. Lower cost wins; a
/// known cost beats an unknown one (RFC 9107 §3.1); equal or
/// both-unknown falls through.
pub(crate) fn vpn_tiebreak_orr(
    a: &VpnRibRoute,
    b: &VpnRibRoute,
    cost_a: Option<u64>,
    cost_b: Option<u64>,
) -> Ordering {
    vpn_cmp_chain(a, b, Some((cost_a, cost_b)))
}

/// The shared decision chain behind [`vpn_tiebreak`] (`orr_costs = None`,
/// the Loc-RIB selection — byte-identical to the pre-ORR chain) and
/// [`vpn_tiebreak_orr`] (`orr_costs = Some(..)`, per-vantage staging).
fn vpn_cmp_chain(
    a: &VpnRibRoute,
    b: &VpnRibRoute,
    orr_costs: Option<(Option<u64>, Option<u64>)>,
) -> Ordering {
    let cmp = vpn_stale_rank(a).cmp(&vpn_stale_rank(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    // The attribute steps read the sets' cached selection summaries, which
    // hold the first matching attribute and the comparator's defaults.
    let (sa, sb) = (a.attributes.summary(), b.attributes.summary());

    let cmp = sb.local_pref.cmp(&sa.local_pref);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.as_path_len.cmp(&sb.as_path_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.origin.cmp(&sb.origin);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.med.cmp(&sb.med);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // RFC 9107 ORR interior cost to NEXT_HOP — only when the caller
    // supplies vantage costs (the Loc-RIB never does). Lower cost wins;
    // Some beats None (unknown metric MUST be least preferred); equal
    // or both-None falls through.
    if let Some((cost_a, cost_b)) = orr_costs {
        let cmp = match (cost_a, cost_b) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if cmp != Ordering::Equal {
            return cmp;
        }
    }

    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, sa.originator_id, a.peer_router_id),
        (b.origin_type, sb.originator_id, b.peer_router_id),
    ) {
        return cmp;
    }

    let cmp = sa.cluster_list_len.cmp(&sb.cluster_list_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // Lowest peer address, then inbound Add-Path identifier, then the
    // immutable peer handle: the family negotiates Add-Path, so one peer
    // can hold several otherwise-tied routes. The identifier has no
    // preference semantics (RFC 7911 §2); it only makes the order total,
    // independent of candidate order.
    crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

/// The chain as it read the attribute list on every comparison: the
/// reference `vpn_cmp_chain` must match. Do not refactor this copy.
#[cfg(test)]
fn vpn_cmp_chain_legacy(
    a: &VpnRibRoute,
    b: &VpnRibRoute,
    orr_costs: Option<(Option<u64>, Option<u64>)>,
) -> Ordering {
    let cmp = vpn_stale_rank(a).cmp(&vpn_stale_rank(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b
        .local_pref_attr()
        .unwrap_or(100)
        .cmp(&a.local_pref_attr().unwrap_or(100));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let a_len = a.as_path().map_or(0, AsPath::len);
    let b_len = b.as_path().map_or(0, AsPath::len);
    let cmp = a_len.cmp(&b_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = vpn_origin(a).cmp(&vpn_origin(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = a.med_attr().unwrap_or(0).cmp(&b.med_attr().unwrap_or(0));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // RFC 9107 ORR interior cost to NEXT_HOP — only when the caller
    // supplies vantage costs (the Loc-RIB never does). Lower cost wins;
    // Some beats None (unknown metric MUST be least preferred); equal
    // or both-None falls through.
    if let Some((cost_a, cost_b)) = orr_costs {
        let cmp = match (cost_a, cost_b) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if cmp != Ordering::Equal {
            return cmp;
        }
    }

    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, vpn_originator_id(a), a.peer_router_id),
        (b.origin_type, vpn_originator_id(b), b.peer_router_id),
    ) {
        return cmp;
    }

    let cmp = vpn_cluster_list_len(a).cmp(&vpn_cluster_list_len(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    // Lowest peer address, then inbound Add-Path identifier, then the
    // immutable peer handle: the family negotiates Add-Path, so one peer
    // can hold several otherwise-tied routes. The identifier has no
    // preference semantics (RFC 7911 §2); it only makes the order total,
    // independent of candidate order.
    crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

pub(crate) fn vpn_stale_rank(route: &VpnRibRoute) -> u8 {
    crate::best_path::stale_tier(route.is_llgr_stale, || {
        route.attributes.summary().llgr_stale
    })
}

#[cfg(test)]
fn vpn_origin(route: &VpnRibRoute) -> Origin {
    route
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::Origin(value) => Some(*value),
            _ => None,
        })
        .unwrap_or(Origin::Incomplete)
}

#[cfg(test)]
fn vpn_cluster_list_len(route: &VpnRibRoute) -> usize {
    route
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::ClusterList(ids) => Some(ids.len()),
            _ => None,
        })
        .unwrap_or(0)
}

#[cfg(test)]
fn vpn_originator_id(route: &VpnRibRoute) -> Option<std::net::Ipv4Addr> {
    route.attributes.iter().find_map(|attr| match attr {
        PathAttribute::OriginatorId(id) => Some(*id),
        _ => None,
    })
}

pub(crate) fn labeled_tiebreak(a: &LabeledRibRoute, b: &LabeledRibRoute) -> Ordering {
    labeled_cmp_chain(a, b, None)
}

/// Compare two labeled-unicast routes under RFC 9107 Optimal Route
/// Reflection.
///
/// The standard [`labeled_tiebreak`] chain with one extra step between the
/// eBGP/iBGP step and the BGP Identifier step — the same slot as
/// [`crate::best_path::best_path_cmp_orr`]: the configured vantage's
/// interior (SPF) cost to each route's `NEXT_HOP`. Lower cost wins; a
/// known cost beats an unknown one (RFC 9107 §3.1); equal or
/// both-unknown falls through.
pub(crate) fn labeled_tiebreak_orr(
    a: &LabeledRibRoute,
    b: &LabeledRibRoute,
    cost_a: Option<u64>,
    cost_b: Option<u64>,
) -> Ordering {
    labeled_cmp_chain(a, b, Some((cost_a, cost_b)))
}

/// The shared decision chain behind [`labeled_tiebreak`] (`orr_costs =
/// None`, the Loc-RIB selection) and [`labeled_tiebreak_orr`] (`orr_costs =
/// Some(..)`, per-vantage staging), mirroring `vpn_cmp_chain`.
fn labeled_cmp_chain(
    a: &LabeledRibRoute,
    b: &LabeledRibRoute,
    orr_costs: Option<(Option<u64>, Option<u64>)>,
) -> Ordering {
    let cmp = labeled_stale_rank(a).cmp(&labeled_stale_rank(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    // The attribute steps read the sets' cached selection summaries, which
    // hold the first matching attribute and the comparator's defaults.
    let (sa, sb) = (a.attributes.summary(), b.attributes.summary());

    let cmp = sb.local_pref.cmp(&sa.local_pref);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.as_path_len.cmp(&sb.as_path_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.origin.cmp(&sb.origin);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.med.cmp(&sb.med);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // RFC 9107 ORR interior cost to NEXT_HOP — only when the caller
    // supplies vantage costs (the Loc-RIB never does). Lower cost wins;
    // Some beats None (unknown metric MUST be least preferred); equal
    // or both-None falls through.
    if let Some((cost_a, cost_b)) = orr_costs {
        let cmp = match (cost_a, cost_b) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if cmp != Ordering::Equal {
            return cmp;
        }
    }

    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, sa.originator_id, a.peer_router_id),
        (b.origin_type, sb.originator_id, b.peer_router_id),
    ) {
        return cmp;
    }

    let cmp = sa.cluster_list_len.cmp(&sb.cluster_list_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // Lowest peer address, then inbound Add-Path identifier, then the
    // immutable peer handle: the family negotiates Add-Path, so one peer
    // can hold several otherwise-tied routes. The identifier has no
    // preference semantics (RFC 7911 §2); it only makes the order total,
    // independent of candidate order.
    crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

/// The chain as it read the attribute list on every comparison: the
/// reference `labeled_cmp_chain` must match. Do not refactor this copy.
#[cfg(test)]
fn labeled_cmp_chain_legacy(
    a: &LabeledRibRoute,
    b: &LabeledRibRoute,
    orr_costs: Option<(Option<u64>, Option<u64>)>,
) -> Ordering {
    let cmp = labeled_stale_rank(a).cmp(&labeled_stale_rank(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b
        .local_pref_attr()
        .unwrap_or(100)
        .cmp(&a.local_pref_attr().unwrap_or(100));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let a_len = a.as_path().map_or(0, AsPath::len);
    let b_len = b.as_path().map_or(0, AsPath::len);
    let cmp = a_len.cmp(&b_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = labeled_origin(a).cmp(&labeled_origin(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = a.med_attr().unwrap_or(0).cmp(&b.med_attr().unwrap_or(0));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // RFC 9107 ORR interior cost to NEXT_HOP — only when the caller
    // supplies vantage costs (the Loc-RIB never does). Lower cost wins;
    // Some beats None (unknown metric MUST be least preferred); equal
    // or both-None falls through.
    if let Some((cost_a, cost_b)) = orr_costs {
        let cmp = match (cost_a, cost_b) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if cmp != Ordering::Equal {
            return cmp;
        }
    }

    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, labeled_originator_id(a), a.peer_router_id),
        (b.origin_type, labeled_originator_id(b), b.peer_router_id),
    ) {
        return cmp;
    }

    let cmp = labeled_cluster_list_len(a).cmp(&labeled_cluster_list_len(b));
    if cmp != Ordering::Equal {
        return cmp;
    }

    // Lowest peer address, then inbound Add-Path identifier, then the
    // immutable peer handle: the family negotiates Add-Path, so one peer
    // can hold several otherwise-tied routes. The identifier has no
    // preference semantics (RFC 7911 §2); it only makes the order total,
    // independent of candidate order.
    crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

fn labeled_stale_rank(route: &LabeledRibRoute) -> u8 {
    crate::best_path::stale_tier(route.is_llgr_stale, || {
        route.attributes.summary().llgr_stale
    })
}

#[cfg(test)]
fn labeled_origin(route: &LabeledRibRoute) -> Origin {
    route
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::Origin(value) => Some(*value),
            _ => None,
        })
        .unwrap_or(Origin::Incomplete)
}

#[cfg(test)]
fn labeled_cluster_list_len(route: &LabeledRibRoute) -> usize {
    route
        .attributes
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::ClusterList(ids) => Some(ids.len()),
            _ => None,
        })
        .unwrap_or(0)
}

#[cfg(test)]
fn labeled_originator_id(route: &LabeledRibRoute) -> Option<std::net::Ipv4Addr> {
    route.attributes.iter().find_map(|attr| match attr {
        PathAttribute::OriginatorId(id) => Some(*id),
        _ => None,
    })
}

fn rtc_tiebreak(a: &RtcRibRoute, b: &RtcRibRoute) -> Ordering {
    use crate::route::RouteOrigin;

    // A peer's wildcard cannot stand in for ours: we would suppress it
    // back to that peer and stop receiving its VPN routes.
    let cmp = (b.origin_type == RouteOrigin::Local).cmp(&(a.origin_type == RouteOrigin::Local));
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = rtc_stale_rank(a).cmp(&rtc_stale_rank(b));
    if cmp != Ordering::Equal {
        return cmp;
    }
    let (sa, sb) = (a.attributes.summary(), b.attributes.summary());

    let cmp = sb.local_pref.cmp(&sa.local_pref);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.as_path_len.cmp(&sb.as_path_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.origin.cmp(&sb.origin);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = sa.med.cmp(&sb.med);
    if cmp != Ordering::Equal {
        return cmp;
    }

    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, sa.originator_id, a.peer_router_id),
        (b.origin_type, sb.originator_id, b.peer_router_id),
    ) {
        return cmp;
    }

    let cmp = sa.cluster_list_len.cmp(&sb.cluster_list_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

fn rtc_stale_rank(route: &RtcRibRoute) -> u8 {
    crate::best_path::stale_tier(route.is_llgr_stale, || {
        route.attributes.summary().llgr_stale
    })
}

impl Default for LocRib {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    mod best_slots;
    mod registration_repairs;

    use crate::PeerId;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Instant;

    use rustbgpd_wire::{
        Afi, AsPath, AsPathSegment, ExtendedCommunity, FlowSpecComponent, FlowSpecRule, Ipv4Prefix,
        Ipv6Prefix, LabeledNlri, MplsLabelEntry, NumericMatch, Origin, PathAttribute,
        RouteDistinguisher, RtcNlri, VpnNlri, VpnPrefix,
    };

    use super::*;
    use crate::attr_set::AttrSet;
    use crate::route::{BgpLsFamily, RouteOrigin};

    /// The BENCHMARKS.md type-size table quotes `size_of` for `AdjRibIn`
    /// and `LocRib`, and — unlike the other rows — nothing regenerates
    /// them: both structs grow through nested per-family types with no
    /// edit in their own files, and the documented figures went stale
    /// silently (LAN-957). Fence the two rows the harness JSON cannot
    /// see, the same include-the-doc pattern as the gRPC method
    /// inventory fence in `crates/api/src/authz.rs`. The `Route` row is
    /// fenced too: the harness prints it but nothing compared it, and it
    /// went stale (128 → 136 bytes) when `received_as_path` was added.
    /// So is `PathAttribute`, which stayed at 208 bytes in the doc after
    /// the MP payloads were boxed (48 bytes).
    #[test]
    fn benchmarks_doc_type_size_rows_match_compiler() {
        let doc = include_str!("../../../docs/benchmarks.md");
        for (name, size) in [
            ("Route", size_of::<Route>()),
            ("PathAttribute", size_of::<PathAttribute>()),
            ("AdjRibIn", size_of::<crate::adj_rib_in::AdjRibIn>()),
            ("LocRib", size_of::<LocRib>()),
        ] {
            let row = format!("| `{name}` | {size} bytes |");
            assert!(
                doc.contains(&row),
                "docs/benchmarks.md type-size table is missing the row {row:?}: \
                 the struct changed size or the doc was edited; update the \
                 table (and its growth prose) to match the compiler"
            );
        }
    }

    fn make_route(peer_oct: u8, prefix: Ipv4Prefix, local_pref: u32) -> Route {
        crate::test_support::make_route_with_lp(
            prefix,
            Ipv4Addr::new(10, 0, 0, peer_oct),
            local_pref,
        )
    }

    fn registration_route(n: u32) -> Route {
        make_route(1, Ipv4Prefix::new(Ipv4Addr::from(n), 32), 100)
    }

    #[test]
    fn reused_winner_slot_keeps_the_displaced_route_and_resets_install_time() {
        let mut loc = LocRib::new();
        let old = registration_route(1);
        assert!(loc.recompute(old.prefix, [&old].into_iter()));
        let slot = loc.routes[&old.prefix];
        // No sleeps or assumptions about the clock's resolution.
        loc.winners.get_mut(slot).unwrap().1 = SystemTime::UNIX_EPOCH;
        assert!(!loc.recompute(old.prefix, [&old].into_iter()));
        assert_eq!(loc.install_time(&old.prefix), Some(SystemTime::UNIX_EPOCH));

        loc.start_registration_scan();
        loc.track_displaced_registration_winners();
        assert_eq!(loc.take_registration_page().keys, [old.prefix]);
        assert!(loc.recompute(old.prefix, std::iter::empty()));
        let mut fresh = registration_route(2);
        fresh.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
        assert!(loc.recompute(fresh.prefix, [&fresh].into_iter()));
        assert_eq!(loc.routes[&fresh.prefix], slot);
        assert!(loc.get_with_install_time(&old.prefix).is_none());
        let (installed, stamp) = loc.get_with_install_time(&fresh.prefix).unwrap();
        assert_eq!(installed.prefix, fresh.prefix);
        assert_ne!(stamp, SystemTime::UNIX_EPOCH);

        // Reinstall the withdrawn prefix while the first repair still owns
        // its old payload. Neither live route may alias that preimage.
        let mut replacement = old.clone();
        replacement.path_id = 42;
        assert!(loc.recompute(old.prefix, [&replacement].into_iter()));
        let page = loc.take_registration_page();
        assert_eq!(page.keys, [old.prefix, fresh.prefix]);
        assert_eq!(page.displaced.len(), 1);
        assert_eq!(page.displaced[0].prefix, old.prefix);
        assert_eq!(page.displaced[0].path_id, old.path_id);
        assert_eq!(loc.get(&old.prefix).unwrap().path_id, 42);
        assert_eq!(loc.install_time(&fresh.prefix), Some(stamp));
        assert_eq!(loc.winners.slot_count(), 2);
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Ready
        );
    }

    #[test]
    fn restart_marks_only_the_current_winner_after_slot_reuse() {
        let mut loc = LocRib::new();
        let mut old = registration_route(1);
        assert!(loc.recompute(old.prefix, [&old].into_iter()));
        let slot = loc.routes[&old.prefix];
        assert!(loc.recompute(old.prefix, std::iter::empty()));
        let other = registration_route(2);
        assert!(loc.recompute(other.prefix, [&other].into_iter()));
        assert_eq!(loc.routes[&other.prefix], slot);

        // The next page can find no winner, a different path of the same
        // source, or a different source using the same path ID.
        old.is_stale = true;
        loc.copy_winner_staleness(&old);
        assert!(!loc.get(&other.prefix).unwrap().is_stale);
        let mut current = registration_route(1);
        current.path_id = 7;
        assert!(loc.recompute(current.prefix, [&current].into_iter()));
        loc.copy_winner_staleness(&old);
        assert!(!loc.get(&current.prefix).unwrap().is_stale);
        old.path_id = current.path_id;
        old.peer = PeerId::LOCAL;
        loc.copy_winner_staleness(&old);
        assert!(!loc.get(&current.prefix).unwrap().is_stale);

        let live = loc.routes[&current.prefix];
        loc.winners.get_mut(live).unwrap().1 = SystemTime::UNIX_EPOCH;
        current.is_stale = true;
        loc.copy_winner_staleness(&current);
        let (marked, stamp) = loc.get_with_install_time(&current.prefix).unwrap();
        assert!(marked.is_stale);
        assert_eq!(stamp, SystemTime::UNIX_EPOCH);
        assert!(!loc.get(&other.prefix).unwrap().is_stale);
    }

    #[test]
    fn ordered_pages_follow_prefixes_across_winner_slot_reuse() {
        for dataplane in [false, true] {
            let mut loc = LocRib::new();
            if dataplane {
                assert!(loc.enable_dataplane_prefix_index());
            }
            let [first, old, new] = [1, 2, 3].map(registration_route);
            for route in [&first, &old] {
                assert!(loc.recompute(route.prefix, [route].into_iter()));
            }
            let cursor = route_query_key(loc.iter_ordered_from(None).next().unwrap());
            let slot = loc.routes[&old.prefix];
            assert!(loc.recompute(old.prefix, std::iter::empty()));
            assert!(loc.recompute(new.prefix, [&new].into_iter()));
            assert_eq!(loc.routes[&new.prefix], slot);
            if dataplane {
                let mut page = loc.iter_dataplane_ordered_after(Some(first.prefix));
                assert_eq!(page.next().unwrap().prefix, new.prefix);
                assert!(page.next().is_none());
            }
            let mut page = loc.iter_ordered_from(Some(cursor));
            assert_eq!(page.next().unwrap().prefix, new.prefix);
            assert!(page.next().is_none());
        }
    }

    #[test]
    fn registration_repairs_fresh_insert_behind_cursor_replace_and_withdraw() {
        use std::hash::BuildHasher;
        let mut loc = LocRib::with_capacity(1500);
        for n in 0..1200 {
            let route = registration_route(n);
            loc.recompute(route.prefix, [&route].into_iter());
        }
        let mut built = HashMap::default();
        loc.start_registration_scan();
        let first = loc.take_registration_page();
        assert_eq!(first.bucket_visits, REGISTRATION_PAGE_SIZE);
        assert!(
            first.keys.len() < first.bucket_visits,
            "charge empty buckets"
        );
        for &key in &first.keys {
            built.insert(key, loc.get(&key).unwrap().path_id);
        }
        let [withdrawn, replaced, ..] = first.keys[..] else {
            panic!("populated first page")
        };
        loc.recompute(withdrawn, std::iter::empty());
        let mut replacement = loc.get(&replaced).unwrap().clone();
        replacement.path_id = 42;
        assert!(loc.recompute(replaced, [&replacement].into_iter()));

        let shard = &loc.routes.shards()[0];
        let hasher = crate::fast_hash::FastState::default();
        let mask = u64::try_from(shard.num_buckets() - 1).unwrap();
        let fresh = (1200..100_000)
            .map(registration_route)
            .find(|route| {
                let bucket = usize::try_from(hasher.hash_one(route.prefix) & mask).unwrap();
                bucket < first.bucket_visits && shard.get_bucket(bucket).is_none()
            })
            .unwrap();
        assert!(loc.recompute(fresh.prefix, [&fresh].into_iter()));
        let installed = loc.routes.shards()[0]
            .find_bucket_index(hasher.hash_one(fresh.prefix), |(key, _)| {
                *key == fresh.prefix
            })
            .unwrap();
        assert!(
            installed < first.bucket_visits,
            "fresh key must be behind cursor"
        );

        let mut repairs = 0;
        while loc.registration_scan_status() == RegistrationScanStatus::Scanning {
            let page = loc.take_registration_page();
            assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
            repairs += page.repairs;
            for key in page.keys {
                if let Some(route) = loc.get(&key) {
                    built.insert(key, route.path_id);
                } else {
                    built.remove(&key);
                }
            }
        }
        assert_eq!(repairs, 3);
        let wanted = loc
            .iter()
            .map(|route| (route.prefix, route.path_id))
            .collect();
        assert_eq!(built, wanted);
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Ready
        );
        loc.stop_registration_scan();
    }

    #[test]
    fn registration_rewinds_a_partially_scanned_table_that_grows_on_replacement() {
        for published in [false, true] {
            let mut loc = LocRib::with_capacity(1500);
            let capacity = u32::try_from(loc.routes.capacity()).unwrap();
            for n in 0..capacity {
                let route = registration_route(n);
                loc.recompute(route.prefix, [&route].into_iter());
            }
            let before = loc.routes.shards()[0].num_buckets();
            if published {
                loc.start_policy_discovery(11);
                loc.stop_policy_discovery(12); // another destination's discard
            } else {
                loc.start_registration_scan();
            }
            let (buckets_before, repairs_before) = REGISTRATION_VISITS.with(std::cell::Cell::get);
            let first = loc.take_registration_page();
            assert_eq!(first.bucket_visits, REGISTRATION_PAGE_SIZE);
            let mut route = registration_route(0);
            route.path_id = 17;
            assert!(loc.recompute(route.prefix, [&route].into_iter()));
            assert!(loc.routes.shards()[0].num_buckets() > before);
            assert_eq!(loc.registration_scan_rewinds(), 1);
            assert_eq!(loc.registration_rewound_pages(), 1);
            let mut repairs = 0;
            let mut rediscovered = FastSet::default();
            while loc.registration_scan_status() == RegistrationScanStatus::Scanning {
                let page = loc.take_registration_page();
                repairs += page.repairs;
                if page.bucket_visits > 0 {
                    rediscovered.extend(page.keys);
                }
            }
            assert_eq!(
                rediscovered.len(),
                loc.len(),
                "rescan every relocated winner"
            );
            assert_eq!(repairs, usize::from(!published));
            let (buckets_after, repairs_after) = REGISTRATION_VISITS.with(std::cell::Cell::get);
            assert_eq!(
                buckets_after - buckets_before,
                REGISTRATION_PAGE_SIZE + loc.routes.shards()[0].num_buckets(),
                "one discarded page, then exactly one physical pass"
            );
            assert_eq!(repairs_after - repairs_before, repairs);
        }
    }

    #[test]
    fn registration_finishes_discovery_and_repairs_under_continuing_changes() {
        // Spare capacity keeps the bucket layout fixed throughout the scan.
        let mut loc = LocRib::with_capacity(12_000);
        let buckets = loc.routes.shards()[0].num_buckets();
        let pages = buckets.div_ceil(REGISTRATION_PAGE_SIZE);
        let mut seen = FastSet::default();
        let mut changes = 0_u32;
        let mut visited = 0;
        let mut repairs_during_discovery = 0;
        loc.start_registration_scan();
        for _ in 0..=2 * pages {
            if loc.registration_scan_status() != RegistrationScanStatus::Scanning {
                break;
            }
            // Two turns' arrivals fit in a repair page, but all arrivals
            // across the discovery walk do not fit in the repair backlog.
            for _ in 0..320 {
                let route = registration_route(changes);
                assert!(loc.recompute(route.prefix, [&route].into_iter()));
                changes += 1;
            }
            let page = loc.take_registration_page();
            assert!(page.bucket_visits + page.repairs <= REGISTRATION_PAGE_SIZE);
            visited += page.bucket_visits;
            if visited < buckets {
                repairs_during_discovery += page.repairs;
            }
            seen.extend(page.keys);
        }
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Ready
        );
        assert_eq!(visited, buckets);
        assert!(repairs_during_discovery > REGISTRATION_REPAIR_LIMIT);
        assert_eq!(seen, loc.prefixes().collect());
    }

    #[test]
    fn registration_coalesces_repairs_and_invalidates_on_the_first_excess_key() {
        let mut loc = LocRib::new();
        loc.start_registration_scan();
        loc.take_registration_page();
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Ready
        );
        for n in 0..u32::try_from(REGISTRATION_REPAIR_LIMIT).unwrap() {
            let route = registration_route(n);
            loc.recompute(route.prefix, [&route].into_iter());
        }
        let mut route = registration_route(0);
        route.path_id = 2;
        assert!(loc.recompute(route.prefix, [&route].into_iter()));
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Scanning
        );
        let fresh = registration_route(u32::try_from(REGISTRATION_REPAIR_LIMIT).unwrap());
        assert!(loc.recompute(fresh.prefix, [&fresh].into_iter()));
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Overflow
        );
        let scan = loc
            .registration_scans
            .as_ref()
            .unwrap()
            .build
            .as_ref()
            .unwrap();
        assert_eq!(scan.repairs.len(), REGISTRATION_REPAIR_LIMIT);
        assert_eq!(scan.queued.len(), REGISTRATION_REPAIR_LIMIT);
        assert_eq!(loc.take_registration_page().keys, []);
        loc.stop_registration_scan();
        loc.start_registration_scan();
        assert_eq!(
            loc.registration_scan_status(),
            RegistrationScanStatus::Scanning
        );
        assert_eq!(
            loc.registration_scans
                .as_ref()
                .unwrap()
                .build
                .as_ref()
                .unwrap()
                .repairs,
            []
        );
    }

    /// A scan that opened before the first row reads all rows after room was
    /// made. A table that had rows keeps its buckets.
    #[test]
    fn room_is_made_only_before_the_first_row() {
        let rows = u32::try_from(REGISTRATION_REPAIR_LIMIT).unwrap();
        for read in [false, true] {
            let mut loc = LocRib::new();
            loc.start_registration_scan();
            if read {
                assert_eq!(loc.take_registration_page().keys, []);
            }
            loc.reserve_prefixes(40_000, &mut || {});
            let buckets = loc.physical_buckets();
            assert!(buckets > 40_000);
            for n in 0..rows {
                let route = registration_route(n);
                loc.recompute(route.prefix, [&route].into_iter());
            }
            let mut seen = HashSet::new();
            while loc.registration_scan_status() == RegistrationScanStatus::Scanning {
                seen.extend(loc.take_registration_page().keys);
            }
            assert_eq!(seen, loc.prefixes().collect());
            for prefix in seen {
                loc.recompute(prefix, std::iter::empty());
            }
            loc.reserve_prefixes(400_000, &mut || {});
            assert!(loc.is_empty() && loc.physical_buckets() == buckets);
        }
    }

    /// The per-family gauges read these counts instead of walking a table:
    /// dropping either the insert or the remove adjustment makes this red.
    #[test]
    fn family_lens_follow_each_afi_through_install_replace_and_withdraw() {
        let mut loc = LocRib::new();
        let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        let v6 = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8::".parse().unwrap(),
            32,
        ));
        let mut v4_route = make_route(1, Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8), 100);
        let mut v6_route = v4_route.clone();
        v6_route.prefix = v6;
        assert!(loc.recompute(v4, std::iter::once(&v4_route)));
        assert!(loc.recompute(v6, std::iter::once(&v6_route)));
        assert_eq!(loc.family_lens().unicast, [1, 1]);
        // A replacement best is not a new member.
        v4_route.path_id = 7;
        v6_route.path_id = 7;
        assert!(loc.recompute(v4, std::iter::once(&v4_route)));
        assert!(loc.recompute(v6, std::iter::once(&v6_route)));
        assert_eq!(loc.family_lens().unicast, [1, 1]);
        assert!(loc.recompute(v6, std::iter::empty()));
        assert!(!loc.recompute(v6, std::iter::empty()));
        assert_eq!(loc.family_lens().unicast, [1, 0]);
        assert!(loc.recompute(v4, std::iter::empty()));
        assert_eq!(loc.family_lens().unicast, [0, 0]);
    }

    /// `insert_vpn` must share the selection path's VPN-IPv6 accounting:
    /// a bypass reports a VPN-IPv6 route as `[1, 0]` and the remove underflows.
    #[test]
    fn family_lens_follow_vpnv6_through_insert_vpn_replace_and_remove() {
        let mut loc = LocRib::new();
        let mut nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        nlri.prefix = VpnPrefix::v6("2001:db8::".parse().unwrap(), 32).unwrap();
        let key = nlri.key();
        loc.insert_vpn(make_vpn_route(nlri.clone(), 1, 100));
        assert_eq!(loc.family_lens().vpn, [0, 1]);
        // A replacement is not a new member.
        loc.insert_vpn(make_vpn_route(nlri, 2, 200));
        assert_eq!(loc.family_lens().vpn, [0, 1]);
        assert!(loc.remove_vpn(&key));
        assert!(!loc.remove_vpn(&key));
        assert_eq!(loc.family_lens().vpn, [0, 0]);
    }

    #[test]
    fn longest_match_is_family_bounded_and_prefers_the_closest_installed_ancestor() {
        let mut loc = LocRib::new();
        let default = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
        let covering = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8);
        let closest = Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16);
        let more_specific = Ipv4Prefix::new(Ipv4Addr::new(10, 1, 2, 0), 24);
        let default_route = make_route(1, default, 100);
        let covering_route = make_route(2, covering, 100);
        let closest_route = make_route(3, closest, 100);
        let more_specific_route = make_route(4, more_specific, 100);
        for (prefix, route) in [
            (default, &default_route),
            (covering, &covering_route),
            (closest, &closest_route),
            (more_specific, &more_specific_route),
        ] {
            assert!(loc.recompute(Prefix::V4(prefix), std::iter::once(route)));
        }

        let query = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 3, 0), 24));
        let (matched, winner) = loc.longest_match(&query).expect("IPv4 ancestor");
        assert_eq!(matched, Prefix::V4(closest));
        assert_eq!(winner.peer, closest_route.peer);
        assert_eq!(
            loc.longest_match(&Prefix::V4(closest)).unwrap().0,
            Prefix::V4(closest)
        );
        assert_eq!(
            loc.longest_match(&Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(192, 0, 2, 0),
                24,
            )))
            .unwrap()
            .0,
            Prefix::V4(default),
            "default must match only after every more-specific probe misses"
        );

        let v6 = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
        let mut v6_route = make_route(5, default, 100);
        v6_route.prefix = Prefix::V6(v6);
        assert!(loc.recompute(Prefix::V6(v6), std::iter::once(&v6_route)));
        assert_eq!(
            loc.longest_match(&Prefix::V6(Ipv6Prefix::new(
                "2001:db8:1::".parse().unwrap(),
                48,
            )))
            .unwrap()
            .0,
            Prefix::V6(v6)
        );
        assert!(
            loc.longest_match(&Prefix::V6(Ipv6Prefix::new(
                "2001:db9::".parse().unwrap(),
                32,
            )))
            .is_none(),
            "IPv4 state and more-specific prefixes must never satisfy an unrelated IPv6 query"
        );
    }

    #[test]
    fn longest_match_clamps_forged_public_lengths_to_the_absolute_probe_ceiling() {
        let forged_v4 = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::LOCALHOST,
            len: u8::MAX,
        });
        let forged_v6 = Prefix::V6(Ipv6Prefix {
            addr: "2001:db8::1".parse().unwrap(),
            len: u8::MAX,
        });
        assert_eq!(ancestor_probe_lengths(&forged_v4).count(), 33);
        assert_eq!(ancestor_probe_lengths(&forged_v6).count(), 129);
        assert!(LocRib::new().longest_match(&forged_v4).is_none());
        assert!(LocRib::new().longest_match(&forged_v6).is_none());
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
            origin_type: RouteOrigin::Ibgp,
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

    fn make_vpn_route(nlri: VpnNlri, peer_oct: u8, local_pref: u32) -> VpnRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        VpnRibRoute {
            nlri,
            next_hop: peer.addr(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer,
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::LocalPref(local_pref),
            ]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, peer_oct),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    #[test]
    fn recompute_vpn_higher_local_pref_wins() {
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let r1 = make_vpn_route(nlri.clone(), 1, 100);
        let r2 = make_vpn_route(nlri, 2, 200);
        let mut loc = LocRib::new();

        assert!(loc.recompute_vpn(key, [&r1, &r2].into_iter()));
        assert_eq!(loc.vpn_len(), 1);
        assert_eq!(
            loc.get_vpn(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            "higher LOCAL_PREF candidate must win"
        );
    }

    #[test]
    fn vpn_gr_keeps_higher_local_pref() {
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let mut r_stale = make_vpn_route(nlri.clone(), 1, 200);
        r_stale.is_stale = true;
        let r_fresh = make_vpn_route(nlri, 2, 100);
        let mut loc = LocRib::new();

        loc.recompute_vpn(key, [&r_stale, &r_fresh].into_iter());
        assert_eq!(
            loc.get_vpn(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            "ordinary GR preserves LOCAL_PREF"
        );
    }

    #[test]
    fn recompute_vpn_empty_candidates_removes_existing_key() {
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let route = make_vpn_route(nlri, 1, 100);
        let mut loc = LocRib::new();

        loc.recompute_vpn(key, [&route].into_iter());
        assert_eq!(loc.vpn_len(), 1);

        let empty: Vec<&VpnRibRoute> = vec![];
        assert!(
            loc.recompute_vpn(key, empty.into_iter()),
            "removing an existing key returns true"
        );
        assert_eq!(loc.vpn_len(), 0);
        assert!(loc.get_vpn(&key).is_none());

        let empty: Vec<&VpnRibRoute> = vec![];
        assert!(
            !loc.recompute_vpn(key, empty.into_iter()),
            "removing an absent key returns false"
        );
    }

    /// Oracle: the public `vpn_tiebreak` chain is byte-identical to the
    /// pre-ORR behavior — `vpn_tiebreak_orr` with equal or both-unknown
    /// costs yields the same ordering across a matrix of pairs that
    /// exercise every decision step.
    #[test]
    fn vpn_tiebreak_unchanged_without_orr() {
        let nlri = vpn_nlri([10, 0, 3, 0], 24, 100);
        let base = make_vpn_route(nlri.clone(), 1, 100);
        let higher_lp = make_vpn_route(nlri.clone(), 2, 200);
        let mut stale = make_vpn_route(nlri.clone(), 3, 100);
        stale.is_stale = true;
        let mut longer_path = make_vpn_route(nlri.clone(), 4, 100);
        AttrSet::edit(&mut longer_path.attributes, |attrs| {
            attrs.push(PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 65002])],
            }));
        });
        let mut clustered = make_vpn_route(nlri.clone(), 5, 100);
        AttrSet::edit(&mut clustered.attributes, |attrs| {
            attrs.push(PathAttribute::ClusterList(vec![
                Ipv4Addr::new(10, 255, 0, 1),
                Ipv4Addr::new(10, 255, 0, 2),
            ]));
        });
        let peer_tiebreak = make_vpn_route(nlri, 6, 100);
        let routes = [
            base,
            higher_lp,
            stale,
            longer_path,
            clustered,
            peer_tiebreak,
        ];

        for a in &routes {
            for b in &routes {
                let plain = vpn_tiebreak(a, b);
                assert_eq!(vpn_tiebreak_orr(a, b, None, None), plain);
                assert_eq!(vpn_tiebreak_orr(a, b, Some(7), Some(7)), plain);
            }
        }
    }

    /// The ORR interior-cost step decides ONLY at its slot — below the
    /// eBGP/iBGP step (`LOCAL_PREF` etc. still win first) and above
    /// `CLUSTER_LIST` / peer-address (which it overrides on a tie).
    #[test]
    fn vpn_orr_cost_only_breaks_ties_below_ebgp_step() {
        let nlri = vpn_nlri([10, 0, 4, 0], 24, 100);
        // LOCAL_PREF outranks a better interior cost.
        let preferred = make_vpn_route(nlri.clone(), 1, 200);
        let closer = make_vpn_route(nlri.clone(), 2, 100);
        assert_eq!(
            vpn_tiebreak_orr(&preferred, &closer, Some(1000), Some(0)),
            Ordering::Less,
            "LOCAL_PREF wins before the interior-cost step"
        );
        // On a full upper-chain tie, the lower cost beats the lower peer
        // address (route 1 would win the final tiebreak).
        let a = make_vpn_route(nlri.clone(), 1, 100);
        let b = make_vpn_route(nlri, 2, 100);
        assert_eq!(
            vpn_tiebreak_orr(&a, &b, Some(10), Some(5)),
            Ordering::Greater
        );
        assert_eq!(vpn_tiebreak_orr(&a, &b, Some(5), Some(10)), Ordering::Less);
        // Equal costs fall through to the peer-address tiebreak.
        assert_eq!(vpn_tiebreak_orr(&a, &b, Some(5), Some(5)), Ordering::Less);
    }

    /// RFC 9107 §3.1: an unknown metric-to-next-hop MUST be least
    /// preferred — a known cost beats None regardless of magnitude.
    #[test]
    fn vpn_orr_unknown_cost_least_preferred() {
        let nlri = vpn_nlri([10, 0, 5, 0], 24, 100);
        let a = make_vpn_route(nlri.clone(), 1, 100);
        let b = make_vpn_route(nlri, 2, 100);
        assert_eq!(
            vpn_tiebreak_orr(&a, &b, Some(u64::MAX), None),
            Ordering::Less
        );
        assert_eq!(
            vpn_tiebreak_orr(&a, &b, None, Some(u64::MAX)),
            Ordering::Greater
        );
        // Both unknown falls through (peer address decides).
        assert_eq!(vpn_tiebreak_orr(&a, &b, None, None), Ordering::Less);
    }

    fn link_local_scope(ifindex: u32) -> crate::route::NextHopScope {
        crate::route::NextHopScope {
            interface: Arc::from("eth1"),
            ifindex,
        }
    }

    /// The same selected route relearned with only its link-local companion
    /// or its receiving-interface scope changed is a payload change: export
    /// decides from both whether the link-local reaches a peer.
    #[test]
    fn recompute_vpn_and_labeled_replace_a_link_local_or_scope_only_change() {
        let link_local = Some("fe80::1".parse().unwrap());
        let variants = [
            (link_local, Some(Box::new(link_local_scope(7)))),
            (link_local, Some(Box::new(link_local_scope(8)))),
            (link_local, None),
            (Some("fe80::2".parse().unwrap()), None),
            (None, None),
        ];
        let mut loc = LocRib::new();
        let vpn_nlri = vpn_nlri([10, 0, 3, 0], 24, 100);
        let vpn_key = vpn_nlri.key();
        let labeled_nlri = labeled_nlri([10, 0, 3, 0], 24, 100);
        let labeled_key = labeled_nlri.prefix;
        for (step, (link_local_next_hop, next_hop_scope)) in variants.into_iter().enumerate() {
            let mut vpn = make_vpn_route(vpn_nlri.clone(), 1, 100);
            vpn.link_local_next_hop = link_local_next_hop;
            vpn.next_hop_scope = next_hop_scope.clone();
            assert!(
                loc.recompute_vpn(vpn_key, [&vpn].into_iter()),
                "vpn step {step}"
            );
            assert!(
                !loc.recompute_vpn(vpn_key, [&vpn].into_iter()),
                "vpn step {step} repeat"
            );
            let stored = loc.get_vpn(&vpn_key).unwrap();
            assert_eq!(stored.link_local_next_hop, link_local_next_hop);
            assert_eq!(stored.next_hop_scope, next_hop_scope);

            let mut labeled = make_labeled_route(labeled_nlri.clone(), 1, 100);
            labeled.link_local_next_hop = link_local_next_hop;
            labeled.next_hop_scope = next_hop_scope.clone();
            assert!(
                loc.recompute_labeled(labeled_key, [&labeled].into_iter()),
                "labeled step {step}"
            );
            assert!(
                !loc.recompute_labeled(labeled_key, [&labeled].into_iter()),
                "labeled step {step} repeat"
            );
            let stored = loc.get_labeled(&labeled_key).unwrap();
            assert_eq!(stored.link_local_next_hop, link_local_next_hop);
            assert_eq!(stored.next_hop_scope, next_hop_scope);
        }
    }

    #[test]
    fn vpn_loc_rib_is_isolated_from_unicast_best_routes() {
        let mut loc = LocRib::new();
        loc.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 2, 0], 24, 100), 1, 100));

        assert_eq!(loc.vpn_len(), 1);
        assert_eq!(loc.len(), 0);
        assert!(loc.is_empty(), "legacy unicast emptiness is unchanged");
    }

    fn labeled_nlri(addr: [u8; 4], len: u8, label: u32) -> LabeledNlri {
        LabeledNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(addr), len)),
        }
    }

    fn make_labeled_route(nlri: LabeledNlri, peer_oct: u8, local_pref: u32) -> LabeledRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        LabeledRibRoute {
            nlri,
            next_hop: peer.addr(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer,
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::LocalPref(local_pref),
            ]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, peer_oct),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    #[test]
    fn recompute_labeled_higher_local_pref_wins() {
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let r1 = make_labeled_route(nlri.clone(), 1, 100);
        let r2 = make_labeled_route(nlri, 2, 200);
        let mut loc = LocRib::new();

        assert!(loc.recompute_labeled(key, [&r1, &r2].into_iter()));
        assert_eq!(loc.labeled_len(), 1);
        assert_eq!(
            loc.get_labeled(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
    }

    #[test]
    fn labeled_gr_keeps_higher_local_pref() {
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let mut r_stale = make_labeled_route(nlri.clone(), 1, 200);
        r_stale.is_stale = true;
        let r_fresh = make_labeled_route(nlri, 2, 100);
        let mut loc = LocRib::new();

        loc.recompute_labeled(key, [&r_stale, &r_fresh].into_iter());
        assert_eq!(
            loc.get_labeled(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            "ordinary GR preserves LOCAL_PREF"
        );
    }

    /// A route that arrived with `LLGR_STALE` keeps its attributes when the
    /// long-lived time starts and ends. Only the local flag changes.
    #[test]
    fn recompute_labeled_long_lived_flag_triggers_change() {
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let mut route = make_labeled_route(nlri, 1, 100);
        route.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ])]);
        let mut loc = LocRib::new();
        assert!(loc.recompute_labeled(key, [&route].into_iter()));
        for stale in [true, false] {
            route.is_llgr_stale = stale;
            assert!(loc.recompute_labeled(key, [&route].into_iter()));
            assert_eq!(loc.get_labeled(&key).unwrap().is_llgr_stale, stale);
        }
    }

    #[test]
    fn recompute_labeled_same_peer_relabel_triggers_change() {
        // The label stack is route data, not identity: a same-peer relabel of
        // the same prefix must still report a change (nlri differs) so the
        // reflected label stays current.
        let key = labeled_nlri([10, 0, 1, 0], 24, 100).key();
        let r1 = make_labeled_route(labeled_nlri([10, 0, 1, 0], 24, 100), 1, 100);
        let r2 = make_labeled_route(labeled_nlri([10, 0, 1, 0], 24, 999), 1, 100);
        let mut loc = LocRib::new();

        assert!(loc.recompute_labeled(key, [&r1].into_iter()));
        assert!(
            loc.recompute_labeled(key, [&r2].into_iter()),
            "relabel must be a change"
        );
        assert_eq!(loc.get_labeled(&key).unwrap().nlri.labels[0].label, 999);
        assert!(
            !loc.recompute_labeled(key, [&r2].into_iter()),
            "identical candidate must not be a change"
        );
    }

    #[test]
    fn recompute_labeled_empty_candidates_removes_existing_key() {
        let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let route = make_labeled_route(nlri, 1, 100);
        let mut loc = LocRib::new();

        loc.recompute_labeled(key, [&route].into_iter());
        assert_eq!(loc.labeled_len(), 1);

        let empty: [&LabeledRibRoute; 0] = [];
        assert!(
            loc.recompute_labeled(key, empty.into_iter()),
            "removal is a change"
        );
        assert_eq!(loc.labeled_len(), 0);
        assert!(loc.get_labeled(&key).is_none());

        let empty: [&LabeledRibRoute; 0] = [];
        assert!(
            !loc.recompute_labeled(key, empty.into_iter()),
            "removing an absent key is not a change"
        );
    }

    /// Oracle: the public `labeled_tiebreak` chain is byte-identical to the
    /// plain (no-ORR) behavior — `labeled_tiebreak_orr` with equal or
    /// both-unknown costs must agree with `labeled_tiebreak` on every pair,
    /// including the stale-rank step.
    #[test]
    fn labeled_tiebreak_unchanged_without_orr() {
        let nlri = labeled_nlri([10, 0, 3, 0], 24, 100);
        let base = make_labeled_route(nlri.clone(), 1, 100);
        let higher_lp = make_labeled_route(nlri.clone(), 2, 200);
        let mut stale = make_labeled_route(nlri.clone(), 3, 100);
        stale.is_stale = true;
        let mut llgr_stale = make_labeled_route(nlri.clone(), 4, 100);
        llgr_stale.is_llgr_stale = true;
        let mut longer_path = make_labeled_route(nlri.clone(), 5, 100);
        AttrSet::edit(&mut longer_path.attributes, |attrs| {
            attrs.push(PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 65002])],
            }));
        });
        let mut clustered = make_labeled_route(nlri.clone(), 6, 100);
        AttrSet::edit(&mut clustered.attributes, |attrs| {
            attrs.push(PathAttribute::ClusterList(vec![
                Ipv4Addr::new(10, 255, 0, 1),
                Ipv4Addr::new(10, 255, 0, 2),
            ]));
        });
        let peer_tiebreak = make_labeled_route(nlri, 7, 100);
        let routes = [
            base,
            higher_lp,
            stale,
            llgr_stale,
            longer_path,
            clustered,
            peer_tiebreak,
        ];

        for a in &routes {
            for b in &routes {
                let plain = labeled_tiebreak(a, b);
                assert_eq!(labeled_tiebreak_orr(a, b, None, None), plain);
                assert_eq!(labeled_tiebreak_orr(a, b, Some(7), Some(7)), plain);
            }
        }
    }

    /// The ORR interior-cost step decides ONLY at its slot — below the
    /// eBGP/iBGP step (`LOCAL_PREF` etc. still win first) and above
    /// `CLUSTER_LIST` / peer-address (which it overrides on a tie), with a
    /// known cost beating an unknown one (RFC 9107 §3.1).
    #[test]
    fn labeled_orr_cost_only_breaks_ties_below_ebgp_step() {
        let nlri = labeled_nlri([10, 0, 4, 0], 24, 100);
        // LOCAL_PREF outranks a better interior cost.
        let preferred = make_labeled_route(nlri.clone(), 1, 200);
        let closer = make_labeled_route(nlri.clone(), 2, 100);
        assert_eq!(
            labeled_tiebreak_orr(&preferred, &closer, Some(1000), Some(0)),
            Ordering::Less,
            "LOCAL_PREF must outrank interior cost"
        );

        // On an otherwise-tied pair, cost decides before the peer address.
        let a = make_labeled_route(nlri.clone(), 1, 100);
        let b = make_labeled_route(nlri, 2, 100);
        assert_eq!(
            labeled_tiebreak_orr(&a, &b, Some(10), Some(5)),
            Ordering::Greater
        );
        assert_eq!(
            labeled_tiebreak_orr(&a, &b, Some(5), Some(10)),
            Ordering::Less
        );
        // Equal costs fall through to the peer-address step.
        assert_eq!(
            labeled_tiebreak_orr(&a, &b, Some(5), Some(5)),
            Ordering::Less
        );
        // Known beats unknown regardless of magnitude.
        assert_eq!(
            labeled_tiebreak_orr(&a, &b, Some(u64::MAX), None),
            Ordering::Less
        );
        assert_eq!(
            labeled_tiebreak_orr(&a, &b, None, Some(u64::MAX)),
            Ordering::Greater
        );
    }

    #[test]
    fn labeled_loc_rib_is_isolated_from_unicast_best_routes() {
        let mut loc = LocRib::new();
        loc.insert_labeled(make_labeled_route(
            labeled_nlri([10, 0, 2, 0], 24, 100),
            1,
            100,
        ));

        assert_eq!(loc.labeled_len(), 1);
        assert_eq!(loc.len(), 0);
        assert!(loc.is_empty(), "legacy unicast emptiness is unchanged");

        assert!(loc.remove_labeled(&labeled_nlri([10, 0, 2, 0], 24, 100).key()));
        assert_eq!(loc.labeled_len(), 0);
    }

    // ---- Add-Path path identifier as the terminal tiebreaker -----------
    //
    // VPN (SAFI 128) and labeled unicast (SAFI 4) negotiate Add-Path, so
    // one peer can hold several routes for the same identity. Two such
    // routes with identical attributes tie through the whole ladder; the
    // inbound path identifier must decide, as it does for unicast, or the
    // winner depends on candidate iteration order.

    /// Candidate set for the order-independence checks: a same-peer
    /// Add-Path group that ties to the path identifier, a second peer that
    /// ties on everything but the address, and one clearly worse route.
    /// Entries are `(peer_oct, path_id, local_pref)`.
    const PATH_ID_TIE_SET: [(u8, u32, u32); 6] = [
        (2, 9, 100),
        (1, 9, 100),
        (1, 3, 50),
        (2, 7, 100),
        (1, 7, 100),
        (1, 8, 100),
    ];

    /// Count the ordered pairs that tie through every step before the path
    /// identifier: distinct identifiers, and `Equal` once they are made
    /// equal. Proves the order checks reach the comparator tail.
    fn path_id_decided_pairs<T: Clone>(
        routes: &[T],
        path_id: impl Fn(&T) -> u32,
        set_path_id: impl Fn(&mut T, u32),
        cmp: impl Fn(&T, &T) -> Ordering,
    ) -> usize {
        let mut decided = 0;
        for a in routes {
            for b in routes {
                if path_id(a) == path_id(b) {
                    continue;
                }
                let mut b_same_id = b.clone();
                set_path_id(&mut b_same_id, path_id(a));
                if cmp(a, &b_same_id) == Ordering::Equal {
                    decided += 1;
                }
            }
        }
        decided
    }

    /// Every rotation of the candidates, forwards and reversed, must select
    /// the same winner and produce the same ranking. Each candidate leads
    /// in some rotation, so any tie `min_by` resolves by position shows up.
    fn assert_selection_order_independent<T: Clone, K: std::fmt::Debug + PartialEq>(
        routes: &[T],
        select: impl Fn(&[T]) -> K,
        rank: impl Fn(&mut [T]) -> Vec<K>,
    ) {
        let mut expected = None;
        for mut order in [routes.to_vec(), routes.iter().rev().cloned().collect()] {
            for _ in 0..order.len() {
                order.rotate_left(1);
                let got = (select(order.as_slice()), rank(order.clone().as_mut_slice()));
                match &expected {
                    None => expected = Some(got),
                    Some(want) => assert_eq!(&got, want, "selection depends on candidate order"),
                }
            }
        }
    }

    #[test]
    fn vpn_same_peer_add_path_tie_breaks_on_lower_path_id() {
        let nlri = vpn_nlri([10, 0, 11, 0], 24, 100);
        let mut path_7 = make_vpn_route(nlri.clone(), 1, 100);
        path_7.path_id = 7;
        let mut path_9 = make_vpn_route(nlri, 1, 100);
        path_9.path_id = 9;

        assert_eq!(vpn_tiebreak(&path_7, &path_9), Ordering::Less);
        assert_eq!(vpn_tiebreak(&path_9, &path_7), Ordering::Greater);
        assert_eq!(vpn_tiebreak(&path_7, &path_7), Ordering::Equal);
        // Equal or unknown ORR costs fall through to the identifier ...
        assert_eq!(
            vpn_tiebreak_orr(&path_7, &path_9, Some(10), Some(10)),
            Ordering::Less
        );
        assert_eq!(
            vpn_tiebreak_orr(&path_9, &path_7, None, None),
            Ordering::Greater
        );
        // ... and a decisive ORR cost still precedes it.
        assert_eq!(
            vpn_tiebreak_orr(&path_7, &path_9, Some(20), Some(10)),
            Ordering::Greater
        );
    }

    #[test]
    fn labeled_same_peer_add_path_tie_breaks_on_lower_path_id() {
        let nlri = labeled_nlri([10, 0, 11, 0], 24, 100);
        let mut path_7 = make_labeled_route(nlri.clone(), 1, 100);
        path_7.path_id = 7;
        let mut path_9 = make_labeled_route(nlri, 1, 100);
        path_9.path_id = 9;

        assert_eq!(labeled_tiebreak(&path_7, &path_9), Ordering::Less);
        assert_eq!(labeled_tiebreak(&path_9, &path_7), Ordering::Greater);
        assert_eq!(labeled_tiebreak(&path_7, &path_7), Ordering::Equal);
        assert_eq!(
            labeled_tiebreak_orr(&path_7, &path_9, Some(10), Some(10)),
            Ordering::Less
        );
        assert_eq!(
            labeled_tiebreak_orr(&path_9, &path_7, None, None),
            Ordering::Greater
        );
        assert_eq!(
            labeled_tiebreak_orr(&path_7, &path_9, Some(20), Some(10)),
            Ordering::Greater
        );
    }

    #[test]
    fn flowspec_same_peer_tie_breaks_on_lower_path_id() {
        let mut path_7 =
            make_flowspec_route(1, 1, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ebgp);
        path_7.path_id = 7;
        let mut path_9 = path_7.clone();
        path_9.path_id = 9;

        assert_eq!(flowspec_tiebreak(&path_7, &path_9), Ordering::Less);
        assert_eq!(flowspec_tiebreak(&path_9, &path_7), Ordering::Greater);
        assert_eq!(flowspec_tiebreak(&path_7, &path_7), Ordering::Equal);
    }

    /// The Adj-RIB-In yields a peer's Add-Path routes in arrival order, so
    /// a withdraw and re-advertisement of the current best moves it to the
    /// back. The selection must not follow it.
    #[test]
    fn recompute_vpn_add_path_winner_survives_readvertisement() {
        let nlri = vpn_nlri([10, 0, 12, 0], 24, 100);
        let key = nlri.key();
        let mut path_7 = make_vpn_route(nlri.clone(), 1, 100);
        path_7.path_id = 7;
        let mut path_9 = make_vpn_route(nlri, 1, 100);
        path_9.path_id = 9;
        let mut rib = crate::adj_rib_in::AdjRibIn::new(path_7.peer);
        let mut loc = LocRib::new();

        rib.insert_vpn(path_7.clone());
        rib.insert_vpn(path_9);
        assert!(loc.recompute_vpn(key, rib.iter_vpn_for_nlri(&key)));
        assert_eq!(loc.get_vpn(&key).unwrap().path_id, 7);

        assert!(rib.withdraw_vpn(&path_7.key()));
        assert!(loc.recompute_vpn(key, rib.iter_vpn_for_nlri(&key)));
        assert_eq!(loc.get_vpn(&key).unwrap().path_id, 9);

        rib.insert_vpn(path_7);
        let changed = loc.recompute_vpn(key, rib.iter_vpn_for_nlri(&key));
        assert_eq!(
            loc.get_vpn(&key).unwrap().path_id,
            7,
            "re-advertised lower path_id must win again regardless of arrival order"
        );
        assert!(changed);
    }

    #[test]
    fn recompute_labeled_add_path_winner_survives_readvertisement() {
        let nlri = labeled_nlri([10, 0, 12, 0], 24, 100);
        let key = nlri.key();
        let mut path_7 = make_labeled_route(nlri.clone(), 1, 100);
        path_7.path_id = 7;
        let mut path_9 = make_labeled_route(nlri, 1, 100);
        path_9.path_id = 9;
        let mut rib = crate::adj_rib_in::AdjRibIn::new(path_7.peer);
        let mut loc = LocRib::new();

        rib.insert_labeled(path_7.clone());
        rib.insert_labeled(path_9);
        assert!(loc.recompute_labeled(key, rib.iter_labeled_for_prefix(&key)));
        assert_eq!(loc.get_labeled(&key).unwrap().path_id, 7);

        assert!(rib.withdraw_labeled(&path_7.key()));
        assert!(loc.recompute_labeled(key, rib.iter_labeled_for_prefix(&key)));
        assert_eq!(loc.get_labeled(&key).unwrap().path_id, 9);

        rib.insert_labeled(path_7);
        let changed = loc.recompute_labeled(key, rib.iter_labeled_for_prefix(&key));
        assert_eq!(
            loc.get_labeled(&key).unwrap().path_id,
            7,
            "re-advertised lower path_id must win again regardless of arrival order"
        );
        assert!(changed);
    }

    #[test]
    fn recompute_vpn_add_path_selection_is_order_independent() {
        let nlri = vpn_nlri([10, 0, 13, 0], 24, 100);
        let key = nlri.key();
        let routes: Vec<VpnRibRoute> = PATH_ID_TIE_SET
            .iter()
            .map(|&(peer_oct, path_id, local_pref)| {
                let mut route = make_vpn_route(nlri.clone(), peer_oct, local_pref);
                // One BGP Identifier for every peer, so the peer address and
                // path identifier steps both get exercised.
                route.peer_router_id = Ipv4Addr::new(192, 0, 2, 1);
                route.path_id = path_id;
                route
            })
            .collect();

        let decided =
            path_id_decided_pairs(&routes, |r| r.path_id, |r, id| r.path_id = id, vpn_tiebreak);
        // Peer 1 holds three tied paths (6 ordered pairs), peer 2 two (2).
        assert_eq!(decided, 8, "same-peer tied pairs reaching the path_id step");

        assert_selection_order_independent(
            &routes,
            |order| {
                let mut loc = LocRib::new();
                loc.recompute_vpn(key, order.iter());
                let best = loc.get_vpn(&key).unwrap();
                (best.peer, best.path_id)
            },
            |order| {
                order.sort_by(vpn_tiebreak);
                order.iter().map(|r| (r.peer, r.path_id)).collect()
            },
        );
    }

    #[test]
    fn recompute_labeled_add_path_selection_is_order_independent() {
        let nlri = labeled_nlri([10, 0, 13, 0], 24, 100);
        let key = nlri.key();
        let routes: Vec<LabeledRibRoute> = PATH_ID_TIE_SET
            .iter()
            .map(|&(peer_oct, path_id, local_pref)| {
                let mut route = make_labeled_route(nlri.clone(), peer_oct, local_pref);
                route.peer_router_id = Ipv4Addr::new(192, 0, 2, 1);
                route.path_id = path_id;
                route
            })
            .collect();

        let decided = path_id_decided_pairs(
            &routes,
            |r| r.path_id,
            |r, id| r.path_id = id,
            labeled_tiebreak,
        );
        // Peer 1 holds three tied paths (6 ordered pairs), peer 2 two (2).
        assert_eq!(decided, 8, "same-peer tied pairs reaching the path_id step");

        assert_selection_order_independent(
            &routes,
            |order| {
                let mut loc = LocRib::new();
                loc.recompute_labeled(key, order.iter());
                let best = loc.get_labeled(&key).unwrap();
                (best.peer, best.path_id)
            },
            |order| {
                order.sort_by(labeled_tiebreak);
                order.iter().map(|r| (r.peer, r.path_id)).collect()
            },
        );
    }

    fn rtc_test_nlri(local_admin: u32) -> RtcNlri {
        // 2-octet-AS RT:65001:<local_admin>, origin AS 65001, full /96.
        let rt = 0x0002_FDE9_0000_0000_u64 | u64::from(local_admin);
        RtcNlri::new(65001, rt, 96).unwrap()
    }

    fn make_rtc_route(nlri: RtcNlri, peer_oct: u8, local_pref: u32) -> RtcRibRoute {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct)));
        RtcRibRoute {
            nlri,
            next_hop: peer.addr(),
            peer,
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::LocalPref(local_pref),
            ]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, peer_oct),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    #[test]
    fn recompute_rtc_higher_local_pref_wins() {
        let nlri = rtc_test_nlri(100);
        let key = RtcRibRouteKey { nlri, path_id: 0 };
        let r1 = make_rtc_route(nlri, 1, 100);
        let r2 = make_rtc_route(nlri, 2, 200);
        let mut loc = LocRib::new();

        assert!(loc.recompute_rtc(key.clone(), [&r1, &r2].into_iter()));
        assert!(!loc.recompute_rtc(key.clone(), [&r2, &r1].into_iter()));
        assert_eq!(loc.rtc_len(), 1);
        assert_eq!(
            loc.get_rtc(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            "higher LOCAL_PREF candidate must win"
        );
    }

    #[test]
    fn rtc_gr_keeps_higher_local_pref() {
        let nlri = rtc_test_nlri(100);
        let key = RtcRibRouteKey { nlri, path_id: 0 };
        let mut r_stale = make_rtc_route(nlri, 1, 200);
        r_stale.is_stale = true;
        let r_fresh = make_rtc_route(nlri, 2, 100);
        let mut loc = LocRib::new();

        loc.recompute_rtc(key.clone(), [&r_stale, &r_fresh].into_iter());
        assert_eq!(
            loc.get_rtc(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            "ordinary GR preserves LOCAL_PREF"
        );
    }

    #[test]
    fn recompute_rtc_empty_candidates_removes_existing_key() {
        let nlri = rtc_test_nlri(100);
        let key = RtcRibRouteKey { nlri, path_id: 0 };
        let route = make_rtc_route(nlri, 1, 100);
        let mut loc = LocRib::new();

        loc.recompute_rtc(key.clone(), [&route].into_iter());
        assert_eq!(loc.rtc_len(), 1);

        let empty: Vec<&RtcRibRoute> = vec![];
        assert!(
            loc.recompute_rtc(key.clone(), empty.into_iter()),
            "removing an existing key returns true"
        );
        assert_eq!(loc.rtc_len(), 0);
        assert!(loc.get_rtc(&key).is_none());

        let empty: Vec<&RtcRibRoute> = vec![];
        assert!(
            !loc.recompute_rtc(key, empty.into_iter()),
            "removing an absent key returns false"
        );
    }

    #[test]
    fn rtc_loc_rib_is_isolated_from_unicast_and_vpn_best_routes() {
        let mut loc = LocRib::new();
        loc.insert_rtc(make_rtc_route(rtc_test_nlri(100), 1, 100));

        assert_eq!(loc.rtc_len(), 1);
        assert_eq!(loc.len(), 0);
        assert_eq!(loc.vpn_len(), 0);
        assert!(loc.is_empty(), "legacy unicast emptiness is unchanged");
    }

    #[test]
    /// Load-bearing proof: restoring first-match, selecting the maximum,
    /// rejecting either exact type, a different ASN, or finite zero (including
    /// `-0`), or accepting negative/non-finite values breaks an assertion below.
    fn route_link_bandwidth_accessor() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let read = |communities| {
            let mut route = make_route(1, v4, 100);
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::ExtendedCommunities(communities));
            });
            route.link_bandwidth()
        };
        let lb = |type_byte: u8, asn: u16, bw: f32| {
            let asn = asn.to_be_bytes();
            let bw = bw.to_be_bytes();
            ExtendedCommunity::new(u64::from_be_bytes([
                type_byte, 0x04, asn[0], asn[1], bw[0], bw[1], bw[2], bw[3],
            ]))
        };
        let rt = ExtendedCommunity::new(u64::from_be_bytes([0x00, 0x02, 0xFD, 0xE9, 0, 0, 0, 100]));

        assert!(read(vec![]).is_none());
        let mut mixed = vec![
            rt,
            lb(0x00, 64512, 90.0),
            lb(0x40, 65001, 40.0),
            lb(0x40, 65001, 40.0),
            lb(0x00, 65534, 30.0),
        ];
        assert_eq!(read(mixed.clone()), Some(30.0));
        mixed.reverse();
        assert_eq!(read(mixed), Some(30.0));

        assert_eq!(read(vec![lb(0x40, 1, -5.0), lb(0x00, 2, 5.0)]), Some(5.0));
        assert!(read(vec![lb(0x40, 1, -5.0)]).is_none());

        assert_eq!(
            read(vec![lb(0x00, 1, 0.0)]).unwrap().to_bits(),
            0.0_f32.to_bits()
        );
        for zeros in [[0.0, -0.0], [-0.0, 0.0]] {
            assert_eq!(
                read(zeros.map(|bw| lb(0x40, 1, bw)).to_vec())
                    .unwrap()
                    .to_bits(),
                (-0.0_f32).to_bits()
            );
        }

        assert_eq!(
            read(vec![
                lb(0x00, 1, f32::NAN),
                lb(0x40, 2, f32::INFINITY),
                lb(0x00, 3, f32::NEG_INFINITY),
                lb(0x40, 4, 7.0),
            ]),
            Some(7.0)
        );
        assert!(
            read(vec![
                lb(0x00, 1, f32::NAN),
                lb(0x40, 2, f32::INFINITY),
                lb(0x00, 3, f32::NEG_INFINITY),
            ])
            .is_none()
        );
    }

    #[test]
    fn single_candidate_installed() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let prefix = Prefix::V4(v4);
        let route = make_route(1, v4, 100);
        let mut loc = LocRib::new();

        assert!(loc.recompute(prefix, [&route].into_iter()));
        assert_eq!(loc.len(), 1);
        assert_eq!(
            loc.get(&prefix).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn better_route_replaces() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let prefix = Prefix::V4(v4);
        let route_a = make_route(1, v4, 100);
        let route_b = make_route(2, v4, 200);
        let mut loc = LocRib::new();

        loc.recompute(prefix, [&route_a].into_iter());
        assert!(loc.recompute(prefix, [&route_a, &route_b].into_iter()));
        assert_eq!(
            loc.get(&prefix).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
    }

    /// The deferral itself, not just listing correctness: `recompute` must
    /// journal membership changes and leave the ordered index untouched
    /// until a listing syncs it. Restoring eager index maintenance to the
    /// recompute hot path keeps every listing test green but fails this one.
    #[test]
    fn recompute_journals_membership_without_touching_ordered_index() {
        let n = 16usize; // below the 64-entry journal floor: no rebuild flip
        let prefix_at = |octet: u8| Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24);
        let mut loc = LocRib::new();

        for octet in 0..u8::try_from(n).unwrap() {
            let route = make_route(1, prefix_at(octet), 100);
            assert!(loc.recompute(route.prefix, std::iter::once(&route)));
        }
        assert_eq!(
            loc.ordered_index_probe(),
            (0, n),
            "with no listing run, recompute must only journal — an eagerly \
             maintained ordered index is the reverted hot-path regression"
        );

        // One listing replays the journal: index synced, journal drained.
        assert_eq!(loc.iter_ordered_from(None).count(), n);
        assert_eq!(loc.ordered_index_probe(), (n, 0));

        // Post-listing mutations (one insert, one withdraw) go back to the
        // journal; the index stays stale until the next listing.
        let fresh = make_route(1, prefix_at(200), 100);
        assert!(loc.recompute(fresh.prefix, std::iter::once(&fresh)));
        assert!(loc.recompute(Prefix::V4(prefix_at(0)), std::iter::empty()));
        assert_eq!(
            loc.ordered_index_probe(),
            (n, 2),
            "mutations after a sync must journal, not touch the index"
        );

        // The next listing resolves both journal entries (-1 +1 = n rows).
        assert_eq!(loc.iter_ordered_from(None).count(), n);
        assert_eq!(loc.ordered_index_probe(), (n, 0));
    }

    #[test]
    fn release_index_tracks_frozen_winners_until_the_gate_closes() {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 16);
        let route = make_route(1, prefix, 100);
        for dataplane in [false, true] {
            let mut loc = LocRib::new();
            if dataplane {
                assert!(loc.enable_dataplane_prefix_index());
            }
            assert!(loc.recompute(route.prefix, std::iter::once(&route)));
            loc.set_release_index_eager(true);
            assert_eq!(
                loc.release_prefixes_from(None).collect::<Vec<_>>(),
                [route.prefix]
            );
            assert_eq!(loc.dataplane_prefix_index_enabled(), dataplane);

            loc.set_release_index_eager(false);
            assert!(loc.recompute(route.prefix, std::iter::empty()));
            assert_eq!(loc.dataplane_prefix_index_enabled(), dataplane);
            assert_eq!(
                loc.ordered_index_probe(),
                if dataplane { (0, 0) } else { (1, 1) }
            );
        }
    }

    #[test]
    fn eager_dataplane_index_tracks_membership_without_journal_or_rebuild() {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 16);
        let mut route = make_route(1, prefix, 100);
        let mut loc = LocRib::new();
        assert!(loc.enable_dataplane_prefix_index());

        assert!(loc.recompute(route.prefix, std::iter::once(&route)));
        assert_eq!(loc.dataplane_index_probe(), (true, 1, 0, false));

        route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44));
        assert!(loc.recompute(route.prefix, std::iter::once(&route)));
        assert_eq!(
            loc.dataplane_index_probe(),
            (true, 1, 0, false),
            "best-peer/path/payload churn must not mutate prefix membership"
        );

        assert!(loc.recompute(route.prefix, std::iter::empty()));
        assert_eq!(loc.dataplane_index_probe(), (true, 0, 0, false));
    }

    #[test]
    fn eager_dataplane_index_rejects_populated_then_emptied_lazy_state() {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 16);
        let route = make_route(1, prefix, 100);
        let mut loc = LocRib::new();

        assert!(loc.recompute(route.prefix, std::iter::once(&route)));
        assert!(loc.recompute(route.prefix, std::iter::empty()));
        let before = loc.dataplane_index_probe();
        assert!(!loc.enable_dataplane_prefix_index());
        assert_eq!(loc.dataplane_index_probe(), before);
        assert!(!loc.dataplane_prefix_index_enabled());
    }

    #[test]
    fn withdraw_removes() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let prefix = Prefix::V4(v4);
        let route = make_route(1, v4, 100);
        let mut loc = LocRib::new();

        loc.recompute(prefix, [&route].into_iter());
        let empty: Vec<&Route> = vec![];
        assert!(loc.recompute(prefix, empty.into_iter()));
        assert!(loc.is_empty());
    }

    #[test]
    fn bgpls_insert_replace_remove_preserves_opaque_identity() {
        let mut loc = LocRib::new();
        let nlri = bgpls_nlri(11);
        let key = BgpLsRouteKey {
            family: BgpLsFamily::LinkState,
            nlri: nlri.key(),
            path_id: 0,
        };

        let first = make_bgpls_route(BgpLsFamily::LinkState, nlri.clone(), 1);
        loc.insert_bgpls(first.clone());
        assert!(!loc.recompute_bgpls(key.clone(), [&first].into_iter()));
        assert_eq!(loc.bgpls_len(), 1);
        assert_eq!(loc.iter_bgpls().count(), 1);
        assert_eq!(
            loc.get_bgpls(&key).unwrap().nlri.payload.as_ref(),
            &[0xaa, 0xbb, 11]
        );

        loc.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, nlri, 2));
        assert_eq!(loc.bgpls_len(), 1, "same opaque key should replace");
        assert_eq!(
            loc.get_bgpls(&key).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );

        assert!(loc.remove_bgpls(&key));
        assert_eq!(loc.bgpls_len(), 0);
        assert!(!loc.remove_bgpls(&key));
    }

    #[test]
    fn bgpls_loc_rib_is_isolated_from_unicast_best_routes() {
        let mut loc = LocRib::new();
        loc.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(12), 1));

        assert_eq!(loc.bgpls_len(), 1);
        assert_eq!(loc.len(), 0);
        assert!(loc.is_empty(), "legacy unicast emptiness is unchanged");
    }

    /// The BGP-LS, VPN, labeled and RTC chains rank a missing `LOCAL_PREF`
    /// as exactly 100 and a missing MED as exactly 0. Route `a` comes from
    /// peer 2, so it loses every later step to peer 1's route `b`. The
    /// ordering flips only if the defaulted value alone decides.
    #[test]
    fn family_tiebreaks_default_missing_local_pref_and_med() {
        type Attrs = Arc<AttrSet>;
        type Chain = fn(Attrs, Attrs) -> Ordering;
        fn attrs(local_pref: Option<u32>, med: Option<u32>) -> Attrs {
            let mut v = vec![PathAttribute::Origin(Origin::Igp)];
            v.extend(local_pref.map(PathAttribute::LocalPref));
            v.extend(med.map(PathAttribute::Med));
            AttrSet::new(v)
        }
        let chains: [(&str, Chain); 4] = [
            ("bgpls", |a, b| {
                let mut ra = make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(1), 2);
                let mut rb = make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(1), 1);
                (ra.attributes, rb.attributes) = (a, b);
                bgpls_tiebreak(&ra, &rb)
            }),
            ("vpn", |a, b| {
                let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
                let mut ra = make_vpn_route(nlri.clone(), 2, 0);
                let mut rb = make_vpn_route(nlri, 1, 0);
                (ra.attributes, rb.attributes) = (a, b);
                vpn_tiebreak(&ra, &rb)
            }),
            ("labeled", |a, b| {
                let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
                let mut ra = make_labeled_route(nlri.clone(), 2, 0);
                let mut rb = make_labeled_route(nlri, 1, 0);
                (ra.attributes, rb.attributes) = (a, b);
                labeled_tiebreak(&ra, &rb)
            }),
            ("rtc", |a, b| {
                let mut ra = make_rtc_route(rtc_test_nlri(100), 2, 0);
                let mut rb = make_rtc_route(rtc_test_nlri(100), 1, 0);
                (ra.attributes, rb.attributes) = (a, b);
                rtc_tiebreak(&ra, &rb)
            }),
        ];
        for (family, cmp) in chains {
            // Missing LOCAL_PREF is >= 100 (beats 99) and <= 100 (ties 100).
            assert_eq!(
                cmp(attrs(None, None), attrs(Some(99), None)),
                Ordering::Less,
                "{family}: missing LOCAL_PREF must outrank 99"
            );
            assert_eq!(
                cmp(attrs(None, None), attrs(Some(100), None)),
                Ordering::Greater,
                "{family}: missing LOCAL_PREF must tie 100"
            );
            // Missing MED is 0: it beats MED 1.
            assert_eq!(
                cmp(attrs(Some(100), None), attrs(Some(100), Some(1))),
                Ordering::Less,
                "{family}: missing MED must rank as 0"
            );
        }
    }

    #[test]
    fn unchanged_returns_false() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let prefix = Prefix::V4(v4);
        let route = make_route(1, v4, 100);
        let mut loc = LocRib::new();

        loc.recompute(prefix, [&route].into_iter());
        assert!(!loc.recompute(prefix, [&route].into_iter()));
    }

    #[test]
    fn multi_candidate_picks_winner() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let prefix = Prefix::V4(v4);
        let r1 = make_route(1, v4, 100);
        let r2 = make_route(2, v4, 200);
        let r3 = make_route(3, v4, 150);
        let mut loc = LocRib::new();

        loc.recompute(prefix, [&r1, &r2, &r3].into_iter());
        // r2 has highest local_pref (200)
        assert_eq!(
            loc.get(&prefix).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
    }

    // --- FlowSpec best-path tests ---

    fn make_flowspec_rule() -> FlowSpecRule {
        FlowSpecRule {
            components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 6,
            }])],
        }
    }

    fn flowspec_key(rule: &FlowSpecRule) -> FlowSpecKey {
        FlowSpecKey {
            afi: Afi::Ipv4,
            rd: None,
            rule: rule.clone(),
        }
    }

    fn make_flowspec_route(
        peer_oct: u8,
        router_id_oct: u8,
        attrs: Vec<PathAttribute>,
        origin_type: RouteOrigin,
    ) -> FlowSpecRoute {
        FlowSpecRoute {
            rule: make_flowspec_rule(),
            afi: Afi::Ipv4,
            rd: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer_oct))),
            attributes: AttrSet::new(attrs),
            received_at: Instant::now(),
            origin_type,
            peer_router_id: Ipv4Addr::new(1, 1, 1, router_id_oct),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
            received_as_path: None,
        }
    }

    #[test]
    fn flowspec_higher_local_pref_wins() {
        let rule = make_flowspec_rule();
        let r1 = make_flowspec_route(1, 1, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ibgp);
        let r2 = make_flowspec_route(2, 2, vec![PathAttribute::LocalPref(200)], RouteOrigin::Ibgp);
        let mut loc = LocRib::new();

        loc.recompute_flowspec(flowspec_key(&rule), [&r1, &r2].into_iter());
        let best = loc.get_flowspec(&flowspec_key(&rule)).unwrap();
        assert_eq!(
            best.peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
    }

    #[test]
    fn flowspec_shorter_as_path_wins() {
        let rule = make_flowspec_rule();
        let r1 = make_flowspec_route(
            1,
            1,
            vec![
                PathAttribute::LocalPref(100),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001, 65002, 65003])],
                }),
            ],
            RouteOrigin::Ebgp,
        );
        let r2 = make_flowspec_route(
            2,
            2,
            vec![
                PathAttribute::LocalPref(100),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001])],
                }),
            ],
            RouteOrigin::Ebgp,
        );
        let mut loc = LocRib::new();

        loc.recompute_flowspec(flowspec_key(&rule), [&r1, &r2].into_iter());
        let best = loc.get_flowspec(&flowspec_key(&rule)).unwrap();
        assert_eq!(
            best.peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
    }

    #[test]
    fn flowspec_ebgp_over_ibgp() {
        let rule = make_flowspec_rule();
        let internal =
            make_flowspec_route(1, 1, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ibgp);
        let external =
            make_flowspec_route(2, 2, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ebgp);
        let mut loc = LocRib::new();

        loc.recompute_flowspec(flowspec_key(&rule), [&internal, &external].into_iter());
        let best = loc.get_flowspec(&flowspec_key(&rule)).unwrap();
        assert_eq!(
            best.peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
    }

    #[test]
    fn flowspec_gr_keeps_higher_local_pref() {
        let rule = make_flowspec_rule();
        let mut r_stale =
            make_flowspec_route(1, 1, vec![PathAttribute::LocalPref(200)], RouteOrigin::Ebgp);
        r_stale.is_stale = true;
        let r_fresh =
            make_flowspec_route(2, 2, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ebgp);
        let mut loc = LocRib::new();

        loc.recompute_flowspec(flowspec_key(&rule), [&r_stale, &r_fresh].into_iter());
        let best = loc.get_flowspec(&flowspec_key(&rule)).unwrap();
        assert_eq!(
            best.peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    /// Regression: GR-stale outranks LLGR-stale (RFC 9494 §4.4), and
    /// LLGR-stale must not beat fresh — even with higher `LocalPref`.
    /// Mirrors EVPN promotion state: GR-stale carries
    /// `is_stale=true, is_llgr_stale=false`; LLGR-stale carries
    /// `is_stale=false, is_llgr_stale=true`. Two independent boolean
    /// comparisons would invert this; the single rank function
    /// keeps ordinary GR ahead of LLGR.
    #[test]
    fn flowspec_gr_stale_beats_llgr_stale() {
        let rule = make_flowspec_rule();
        // GR-stale at LP=100 vs LLGR-stale at LP=200 → GR-stale must win.
        let mut gr =
            make_flowspec_route(1, 1, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ebgp);
        gr.is_stale = true;
        gr.is_llgr_stale = false;
        let mut llgr =
            make_flowspec_route(2, 2, vec![PathAttribute::LocalPref(200)], RouteOrigin::Ebgp);
        llgr.is_stale = false;
        llgr.is_llgr_stale = true;
        let mut loc = LocRib::new();
        loc.recompute_flowspec(flowspec_key(&rule), [&gr, &llgr].into_iter());
        assert_eq!(
            loc.get_flowspec(&flowspec_key(&rule)).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            "GR-stale must outrank LLGR-stale"
        );
    }

    #[test]
    fn flowspec_fresh_beats_llgr_stale_with_higher_localpref() {
        let rule = make_flowspec_rule();
        let fresh =
            make_flowspec_route(1, 1, vec![PathAttribute::LocalPref(50)], RouteOrigin::Ebgp);
        let mut llgr =
            make_flowspec_route(2, 2, vec![PathAttribute::LocalPref(500)], RouteOrigin::Ebgp);
        llgr.is_stale = false;
        llgr.is_llgr_stale = true;
        let mut loc = LocRib::new();
        loc.recompute_flowspec(flowspec_key(&rule), [&fresh, &llgr].into_iter());
        assert_eq!(
            loc.get_flowspec(&flowspec_key(&rule)).unwrap().peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            "fresh must outrank LLGR-stale even with lower LocalPref"
        );
    }

    #[test]
    fn flowspec_lowest_med_wins() {
        let rule = make_flowspec_rule();
        let r1 = make_flowspec_route(
            1,
            1,
            vec![PathAttribute::LocalPref(100), PathAttribute::Med(500)],
            RouteOrigin::Ebgp,
        );
        let r2 = make_flowspec_route(
            2,
            2,
            vec![PathAttribute::LocalPref(100), PathAttribute::Med(100)],
            RouteOrigin::Ebgp,
        );
        let mut loc = LocRib::new();

        loc.recompute_flowspec(flowspec_key(&rule), [&r1, &r2].into_iter());
        let best = loc.get_flowspec(&flowspec_key(&rule)).unwrap();
        assert_eq!(
            best.peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
    }

    #[test]
    fn flowspec_lowest_peer_tiebreaker() {
        let rule = make_flowspec_rule();
        // All attributes identical, eBGP, same router-id
        let r1 = make_flowspec_route(3, 1, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ebgp);
        let r2 = make_flowspec_route(1, 1, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ebgp);
        let mut loc = LocRib::new();

        loc.recompute_flowspec(flowspec_key(&rule), [&r1, &r2].into_iter());
        let best = loc.get_flowspec(&flowspec_key(&rule)).unwrap();
        // Lowest peer IP wins
        assert_eq!(
            best.peer,
            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    // ---- RFC 4271 §9.1.2.2 step (f) on every non-unicast chain ---------
    //
    // Peer 10.0.0.2 advertises with the lower BGP Identifier; peer
    // 10.0.0.1 has the lower address. The identifier decides first.

    #[test]
    fn flowspec_lower_bgp_identifier_beats_peer_address() {
        let r1 = make_flowspec_route(2, 1, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ibgp);
        let r2 = make_flowspec_route(1, 2, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ibgp);
        assert_eq!(flowspec_tiebreak(&r1, &r2), Ordering::Less);
        assert_eq!(flowspec_tiebreak(&r2, &r1), Ordering::Greater);
    }

    #[test]
    fn bgpls_lower_bgp_identifier_beats_peer_address() {
        let nlri = bgpls_nlri(21);
        let mut r1 = make_bgpls_route(BgpLsFamily::LinkState, nlri.clone(), 2);
        r1.peer_router_id = Ipv4Addr::new(1, 1, 1, 1);
        let mut r2 = make_bgpls_route(BgpLsFamily::LinkState, nlri, 1);
        r2.peer_router_id = Ipv4Addr::new(2, 2, 2, 2);
        assert_eq!(bgpls_tiebreak(&r1, &r2), Ordering::Less);
        assert_eq!(bgpls_tiebreak(&r2, &r1), Ordering::Greater);
    }

    #[test]
    fn vpn_lower_bgp_identifier_beats_peer_address() {
        let nlri = vpn_nlri([10, 0, 9, 0], 24, 100);
        let mut r1 = make_vpn_route(nlri.clone(), 2, 100);
        r1.peer_router_id = Ipv4Addr::new(1, 1, 1, 1);
        let mut r2 = make_vpn_route(nlri, 1, 100);
        r2.peer_router_id = Ipv4Addr::new(2, 2, 2, 2);
        assert_eq!(vpn_tiebreak(&r1, &r2), Ordering::Less);
        assert_eq!(vpn_tiebreak(&r2, &r1), Ordering::Greater);
    }

    #[test]
    fn labeled_lower_bgp_identifier_beats_peer_address() {
        let nlri = labeled_nlri([10, 0, 9, 0], 24, 100);
        let mut r1 = make_labeled_route(nlri.clone(), 2, 100);
        r1.peer_router_id = Ipv4Addr::new(1, 1, 1, 1);
        let mut r2 = make_labeled_route(nlri, 1, 100);
        r2.peer_router_id = Ipv4Addr::new(2, 2, 2, 2);
        assert_eq!(labeled_tiebreak(&r1, &r2), Ordering::Less);
        assert_eq!(labeled_tiebreak(&r2, &r1), Ordering::Greater);
    }

    #[test]
    fn rtc_lower_bgp_identifier_beats_peer_address() {
        let nlri = rtc_test_nlri(900);
        let mut r1 = make_rtc_route(nlri, 2, 100);
        r1.peer_router_id = Ipv4Addr::new(1, 1, 1, 1);
        let mut r2 = make_rtc_route(nlri, 1, 100);
        r2.peer_router_id = Ipv4Addr::new(2, 2, 2, 2);
        assert_eq!(rtc_tiebreak(&r1, &r2), Ordering::Less);
        assert_eq!(rtc_tiebreak(&r2, &r1), Ordering::Greater);
    }

    #[test]
    fn family_tiebreaks_reach_the_peer_only_after_cluster_length() {
        // The better route has the worse address. Tie router IDs so they
        // cannot hide either the cluster comparison or the final tie-break.
        use RouteOrigin::{Ebgp, Ibgp};
        let path = |n| {
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65_000; n])],
            })
        };
        let clusters = |n| PathAttribute::ClusterList(vec![Ipv4Addr::LOCALHOST; n]);
        let igp = PathAttribute::Origin(Origin::Igp);
        for (left, right, origin, expected) in [
            (path(1), path(2), Ibgp, Ordering::Less),
            (
                igp.clone(),
                PathAttribute::Origin(Origin::Egp),
                Ibgp,
                Ordering::Less,
            ),
            (igp.clone(), igp.clone(), Ebgp, Ordering::Less),
            (clusters(1), clusters(2), Ibgp, Ordering::Less),
            (igp.clone(), igp, Ibgp, Ordering::Greater),
        ] {
            let a = make_flowspec_route(2, 1, vec![left], origin);
            let b = make_flowspec_route(1, 1, vec![right], Ibgp);
            assert_eq!(flowspec_tiebreak(&a, &b), expected);

            let mut x = make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(1), 2);
            let mut y = make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(1), 1);
            x.peer_router_id = y.peer_router_id;
            x.origin_type = origin;
            x.attributes = Arc::clone(&a.attributes);
            y.attributes = Arc::clone(&b.attributes);
            assert_eq!(bgpls_tiebreak(&x, &y), expected);

            let mut x = make_rtc_route(rtc_test_nlri(1), 2, 100);
            let mut y = make_rtc_route(rtc_test_nlri(1), 1, 100);
            x.peer_router_id = y.peer_router_id;
            x.origin_type = origin;
            x.attributes = a.attributes;
            y.attributes = b.attributes;
            assert_eq!(rtc_tiebreak(&x, &y), expected);
        }
    }

    // ---- EVPN MAC mobility tie-break tests (RFC 7432 §15.1) ------------

    fn make_evpn_type2(peer_oct: u8, extra_attrs: Vec<PathAttribute>) -> EvpnRibRoute {
        use rustbgpd_wire::{
            EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel, RouteDistinguisher,
        };
        let peer = Ipv4Addr::new(10, 0, 0, peer_oct);
        let mac_ip = EvpnRoute::MacIp(EvpnMacIp {
            rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
            esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(100),
            mac: MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ip: None,
            label1: MplsLabel::new(10_000),
            label2: None,
        });
        // An omitted LOCAL_PREF already defaults to 100. Prepending it
        // would mask the explicit value in the comparison fixtures.
        EvpnRibRoute {
            route: mac_ip,
            next_hop: IpAddr::V4(peer),
            link_local_next_hop: None,
            peer: PeerId::from_addr(IpAddr::V4(peer)),
            attributes: AttrSet::new(extra_attrs),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: peer,
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    fn growth_prefix(i: u32) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + (i << 8)), 24)
    }

    #[test]
    fn health_total_counts_selected_keys_in_each_family() {
        let mut loc = LocRib::new();
        let unicast = registration_route(1);
        loc.recompute(unicast.prefix, std::iter::once(&unicast));
        assert_eq!(loc.total_best_routes(), 1);

        let rule = make_flowspec_route(1, 1, vec![], RouteOrigin::Ibgp);
        loc.recompute_flowspec(rule.selection_key(), std::iter::once(&rule));
        assert_eq!(loc.total_best_routes(), 2);

        let evpn = make_evpn_type2(1, vec![]);
        loc.recompute_evpn(evpn.key(), std::iter::once(&evpn));
        assert_eq!(loc.total_best_routes(), 3);
        loc.insert_bgpls(make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(12), 1));
        assert_eq!(loc.total_best_routes(), 4);
        loc.insert_vpn(make_vpn_route(vpn_nlri([10, 0, 2, 0], 24, 100), 1, 100));
        assert_eq!(loc.total_best_routes(), 5);
        loc.insert_labeled(make_labeled_route(
            labeled_nlri([10, 0, 2, 0], 24, 100),
            1,
            100,
        ));
        assert_eq!(loc.total_best_routes(), 6);
        loc.insert_rtc(make_rtc_route(rtc_test_nlri(100), 1, 100));
        assert_eq!(loc.total_best_routes(), 7);
        loc.insert_rtc(make_rtc_route(rtc_test_nlri(100), 2, 200));
        assert_eq!(loc.total_best_routes(), 7, "a replacement adds no key");
    }

    #[test]
    fn unicast_best_route_map_grows_one_shard_per_insert() {
        crate::fast_hash::assert_growth_bounded(
            "Loc-RIB unicast",
            &mut LocRib::new(),
            |loc, i| {
                let route = make_route(1, growth_prefix(i), 100);
                assert!(loc.recompute(route.prefix, std::iter::once(&route)));
            },
            |loc| loc.routes.capacity(),
        );
    }

    #[test]
    fn labeled_best_route_map_grows_one_shard_per_insert() {
        crate::fast_hash::assert_growth_bounded(
            "Loc-RIB labeled unicast",
            &mut LocRib::new(),
            |loc, i| {
                let nlri = labeled_nlri(growth_prefix(i).addr.octets(), 24, 100);
                loc.insert_labeled(make_labeled_route(nlri, 1, 100));
            },
            |loc| loc.labeled_routes.capacity(),
        );
    }

    #[test]
    fn evpn_best_route_map_grows_one_shard_per_insert() {
        crate::fast_hash::assert_growth_bounded(
            "Loc-RIB EVPN",
            &mut LocRib::new(),
            |loc, i| {
                let mut route = make_evpn_type2(1, vec![]);
                let rustbgpd_wire::EvpnRoute::MacIp(mac_ip) = &mut route.route else {
                    unreachable!("make_evpn_type2 builds a MAC/IP route");
                };
                mac_ip.mac.0[2..].copy_from_slice(&i.to_be_bytes());
                assert!(loc.recompute_evpn(route.key(), std::iter::once(&route)));
            },
            |loc| loc.evpn_routes.capacity(),
        );
    }

    /// ADR-0140: the per-second core-isolation read sees Type 4 rows only
    /// through the ES key index, so a large Type 2 table is never walked.
    /// The index tracks install, replacement and both removal paths.
    #[test]
    fn evpn_es_index_reads_type4_without_walking_type2() {
        use rustbgpd_wire::{EthernetSegmentIdentifier, EvpnEs, EvpnRoute, MacAddress};
        let es = |seed: u8, peer: u8| {
            let mut route = make_evpn_type2(peer, Vec::new());
            route.route = EvpnRoute::Es(EvpnEs {
                rd: rustbgpd_wire::RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
                esi: EthernetSegmentIdentifier::new([0, 0, 0, 0, 0, 0, 0, 0, 0, seed]),
                originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, peer)),
            });
            route
        };
        let mut loc = LocRib::new();
        for i in 0..2_000_u32 {
            let mut route = make_evpn_type2(2, Vec::new());
            if let EvpnRoute::MacIp(mac_ip) = &mut route.route {
                let [_, b, c, d] = i.to_be_bytes();
                mac_ip.mac = MacAddress([0x02, 0, 0, b, c, d]);
            }
            assert!(loc.recompute_evpn(route.key(), [&route].into_iter()));
        }
        let (a, b) = (es(1, 2), es(2, 3));
        assert!(loc.recompute_evpn(a.key(), [&a].into_iter()));
        assert!(loc.recompute_evpn(b.key(), [&b].into_iter()));
        assert_eq!(loc.evpn_len(), 2_002);
        assert_eq!(
            loc.evpn_es_keys.len(),
            2,
            "the index holds Type 4 keys only, whatever the Type 2 count"
        );
        assert_eq!(loc.iter_evpn_es().count(), 2);

        // A replaced best keeps one index entry; both removal paths drop it.
        let mut replaced = a.clone();
        replaced.is_stale = true;
        assert!(loc.recompute_evpn(a.key(), [&replaced].into_iter()));
        assert_eq!(loc.evpn_es_keys.len(), 2);
        assert!(loc.iter_evpn_es().any(|r| r.is_stale));
        assert!(loc.recompute_evpn(a.key(), std::iter::empty()));
        assert!(loc.remove_evpn(&b.key()));
        assert!(loc.evpn_es_keys.is_empty());
        assert_eq!(loc.iter_evpn_es().count(), 0);
        assert_eq!(loc.evpn_len(), 2_000);
    }

    #[test]
    fn family_comparators_order_same_address_neighbors_by_interface_name() {
        use crate::best_path::BestPathReason as R;
        let scoped = |name: &str| {
            PeerId::allocate(crate::PeerEndpoint::new(
                "fe80::1".parse().unwrap(),
                Some(name),
            ))
        };
        // Allocated in reverse, so handle order disagrees with the winner.
        let (eth1, eth0) = (scoped("eth1"), scoped("eth0"));
        let mut evpn = [make_evpn_type2(1, vec![]), make_evpn_type2(1, vec![])];
        evpn[0].peer = eth0;
        evpn[1].peer = eth1;
        assert_eq!(
            evpn_cmp_with_reason(&evpn[0], &evpn[1]),
            (Ordering::Less, R::LowerPeerAddress)
        );
        assert_eq!(evpn_tiebreak_simple(&evpn[1], &evpn[0]), Ordering::Greater);
        let nlri = vpn_nlri([10, 1, 0, 0], 24, 100);
        let mut vpn = [
            make_vpn_route(nlri.clone(), 1, 100),
            make_vpn_route(nlri, 1, 100),
        ];
        vpn[0].peer = eth0;
        vpn[1].peer = eth1;
        assert_eq!(vpn_tiebreak(&vpn[0], &vpn[1]), Ordering::Less);
        assert_eq!(
            vpn_tiebreak_orr(&vpn[1], &vpn[0], Some(5), Some(5)),
            Ordering::Greater
        );
        assert!(eth0.release());
        assert!(eth1.release());
    }

    #[test]
    fn evpn_reason_ladder_matches_live_selection_and_compared_values() {
        use crate::best_path::BestPathReason as R;
        for reason in [
            R::HigherLocalPref,
            R::ShorterAsPath,
            R::LowerOrigin,
            R::LowerMed,
            R::EbgpOverIbgp,
            R::LowerOriginatorId,
            R::LowerBgpIdentifier,
            R::ShorterClusterList,
            R::LowerPeerAddress,
        ] {
            let mut winner = make_evpn_type2(1, vec![]);
            let mut other = make_evpn_type2(2, vec![]);
            // Keep the identifier step tied unless it is the intended discriminator.
            other.peer_router_id = winner.peer_router_id;
            AttrSet::edit(&mut other.attributes, |attributes| match reason {
                R::HigherLocalPref => attributes.push(PathAttribute::LocalPref(50)),
                R::ShorterAsPath => attributes.push(PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001])],
                })),
                R::LowerOrigin => {
                    AttrSet::edit(&mut winner.attributes, |attrs| {
                        attrs.push(PathAttribute::Origin(Origin::Igp));
                    });
                }
                R::LowerMed => attributes.push(PathAttribute::Med(100)),
                R::EbgpOverIbgp => winner.origin_type = RouteOrigin::Ebgp,
                R::LowerOriginatorId => {
                    AttrSet::edit(&mut winner.attributes, |attrs| {
                        attrs.push(PathAttribute::OriginatorId(Ipv4Addr::new(1, 1, 1, 1)));
                    });
                    attributes.push(PathAttribute::OriginatorId(Ipv4Addr::new(2, 2, 2, 2)));
                }
                R::LowerBgpIdentifier => other.peer_router_id = Ipv4Addr::new(10, 0, 0, 2),
                R::ShorterClusterList => {
                    attributes.push(PathAttribute::ClusterList(vec![Ipv4Addr::new(1, 1, 1, 1)]));
                }
                R::LowerPeerAddress => {}
                _ => unreachable!(),
            });
            assert_eq!(
                evpn_cmp_with_reason(&winner, &other),
                (Ordering::Less, reason)
            );
            assert_eq!(
                evpn_cmp_with_reason(&other, &winner),
                (Ordering::Greater, reason)
            );
            let mut loc = LocRib::new();
            loc.recompute_evpn(winner.key(), [&other, &winner].into_iter());
            assert_eq!(loc.get_evpn(&winner.key()).unwrap().peer, winner.peer);
            let detail = evpn_reason_detail(reason, &winner, &other);
            assert!(
                detail.contains("versus"),
                "missing compared values: {detail}"
            );
        }
    }

    /// Two live handles of one EVPN endpoint order by the immutable handle
    /// after the endpoint; MAC Mobility sequence and sticky protection stay
    /// ahead of that step.
    #[test]
    fn evpn_handles_order_by_handle_and_keep_mac_mobility_above_it() {
        use crate::best_path::BestPathReason as R;
        let endpoint = crate::PeerEndpoint::new("192.0.2.7".parse().unwrap(), None);
        let old = PeerId::allocate(endpoint.clone());
        let new = PeerId::allocate(endpoint);
        let (lower, higher) = if old < new { (old, new) } else { (new, old) };
        let mut base = make_evpn_type2(1, vec![]);
        base.peer = lower;
        let mut other = base.clone();
        other.peer = higher;
        assert_eq!(
            evpn_cmp_with_reason(&base, &other),
            (Ordering::Less, R::LowerPeerAddress)
        );
        let (lx, ly) = lower.handle_parts();
        let (hx, hy) = higher.handle_parts();
        assert_eq!(
            evpn_reason_detail(R::LowerPeerAddress, &base, &other),
            format!("peer 192.0.2.7 handle {lx}.{ly} versus {hx}.{hy} (handle tie-break)")
        );

        let sequence = |seq, sticky| {
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::mac_mobility(sticky, seq)])
        };
        let mut moving_higher = other.clone();
        AttrSet::edit(&mut moving_higher.attributes, |attrs| {
            attrs.push(sequence(10, false));
        });
        assert_eq!(
            evpn_cmp_with_reason(&moving_higher, &base),
            (Ordering::Less, R::EvpnMacMobility)
        );
        let mut sticky_lower = base.clone();
        AttrSet::edit(&mut sticky_lower.attributes, |attrs| {
            attrs.push(sequence(1, true));
        });
        let mut nonsticky_higher = other;
        AttrSet::edit(&mut nonsticky_higher.attributes, |attrs| {
            attrs.push(sequence(99, false));
        });
        assert_eq!(
            evpn_cmp_with_reason(&sticky_lower, &nonsticky_higher),
            (Ordering::Less, R::EvpnMacMobility)
        );
        assert!(old.release() && new.release());
    }

    /// Two EVPN neighbors on one link-local address: the detail names each
    /// one's interface; ordinary peers keep the bare-address text.
    #[test]
    fn evpn_peer_tie_detail_names_the_scope_only_for_a_shared_address() {
        let scoped = |name: &str| {
            let mut route = make_evpn_type2(1, vec![]);
            route.peer = PeerId::allocate(crate::PeerEndpoint::new(
                "fe80::1".parse().unwrap(),
                Some(name),
            ));
            route
        };
        let (eth0, eth1) = (scoped("eth0"), scoped("eth1"));
        assert_eq!(
            evpn_cmp_with_reason(&eth0, &eth1),
            (
                Ordering::Less,
                crate::best_path::BestPathReason::LowerPeerAddress
            )
        );
        assert_eq!(
            evpn_reason_detail(
                crate::best_path::BestPathReason::LowerPeerAddress,
                &eth0,
                &eth1
            ),
            "peer fe80::1%eth0 versus fe80::1%eth1 (scope tie-break)"
        );
        assert_eq!(
            evpn_reason_detail(
                crate::best_path::BestPathReason::LowerPeerAddress,
                &make_evpn_type2(1, vec![]),
                &make_evpn_type2(2, vec![])
            ),
            "peer 10.0.0.1 versus 10.0.0.2"
        );
        assert!(eth0.peer.release() && eth1.peer.release());
    }

    #[test]
    fn evpn_mac_mobility_higher_sequence_wins() {
        let mm_low = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 1),
        ]);
        let mm_high = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 10),
        ]);
        let r_low = make_evpn_type2(2, vec![mm_low]);
        let r_high = make_evpn_type2(3, vec![mm_high]);
        assert_eq!(evpn_tiebreak_simple(&r_high, &r_low), Ordering::Less);
        assert_eq!(evpn_tiebreak_simple(&r_low, &r_high), Ordering::Greater);
    }

    #[test]
    fn evpn_mac_mobility_sticky_preserved_against_higher_non_sticky() {
        let sticky = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(true, 1),
        ]);
        let non_sticky_high = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 99),
        ]);
        let r_sticky = make_evpn_type2(2, vec![sticky]);
        let r_non_sticky = make_evpn_type2(3, vec![non_sticky_high]);
        // Sticky wins even with a lower sequence.
        assert_eq!(
            evpn_tiebreak_simple(&r_sticky, &r_non_sticky),
            Ordering::Less
        );
    }

    #[test]
    fn evpn_mac_mobility_missing_treated_as_seq_zero() {
        // No MAC Mobility community = implicit (false, 0).
        let r_no = make_evpn_type2(2, vec![]);
        let mm = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 5),
        ]);
        let r_mm = make_evpn_type2(3, vec![mm]);
        assert_eq!(evpn_tiebreak_simple(&r_mm, &r_no), Ordering::Less);
    }

    /// Regression: `recompute` must report change when the same peer
    /// re-advertises the same prefix with a new next-hop or changed
    /// attributes. Previously the change detector was `best_path_cmp`
    /// alone, which compares only preference-relevant fields and
    /// tiebreaks on the peer address — so same-peer payload churn was
    /// silently swallowed and never redistributed.
    #[test]
    fn unicast_same_peer_payload_churn_triggers_change() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let prefix = Prefix::V4(v4);
        let r1 = make_route(1, v4, 100);

        // Same peer, same preference fields, new next-hop.
        let mut r_nh = r1.clone();
        r_nh.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));

        let mut loc = LocRib::new();
        // First install — always a change.
        assert!(loc.recompute(prefix, [&r1].into_iter()));
        // Identical re-announcement — no change, no event spam.
        assert!(!loc.recompute(prefix, [&r1.clone()].into_iter()));
        // Next-hop moved — must be detected.
        assert!(
            loc.recompute(prefix, [&r_nh].into_iter()),
            "same-peer next-hop change must be detected"
        );
        assert_eq!(
            loc.get(&prefix).unwrap().next_hop,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))
        );
        // Attribute-only replacements must not also change the next-hop.
        // Exercise both families using the same preference-bearing payload.
        let mut v6 = crate::test_support::make_v6_route(
            Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48),
            "2001:db8::1".parse().unwrap(),
        );
        v6.attributes = Arc::clone(&r_nh.attributes);
        for baseline in [r_nh, v6] {
            let mut community = baseline.clone();
            AttrSet::edit(&mut community.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![0x0001_0001]));
            });
            let mut as_path = baseline.clone();
            AttrSet::edit(&mut as_path.attributes, |attrs| {
                for attr in attrs {
                    if let PathAttribute::AsPath(path) = attr {
                        *path = AsPath {
                            segments: vec![AsPathSegment::AsSequence(vec![65002])],
                        };
                    }
                }
            });
            for replacement in [community, as_path] {
                assert_ne!(baseline.attributes, replacement.attributes);
                assert_eq!(baseline.next_hop, replacement.next_hop);
                assert_eq!(
                    best_path_cmp(&baseline, &replacement, ValidationRanking::Off),
                    Ordering::Equal
                );
                let mut loc = LocRib::new();
                assert!(loc.recompute(baseline.prefix, [&baseline].into_iter()));
                assert!(
                    loc.recompute(baseline.prefix, [&replacement].into_iter()),
                    "attribute-only replacement must be detected for {}",
                    baseline.prefix
                );
                let installed = loc.get(&baseline.prefix).unwrap();
                assert_eq!(installed.attributes, replacement.attributes);
                assert_eq!(installed.next_hop, baseline.next_hop);
                // Identical replays must not generate another change.
                assert!(!loc.recompute(baseline.prefix, [&replacement].into_iter()));
            }
        }
    }

    #[test]
    fn same_winner_publishes_aspa_changes_at_equal_preference() {
        use rustbgpd_wire::AspaValidation::{Unknown, Valid};

        let mut route = make_route(1, Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32), 100);
        let mut loc = LocRib::new();
        for verdict in [Unknown, Valid, Unknown] {
            route.aspa_state = verdict;
            assert!(loc.recompute(route.prefix, [&route].into_iter()));
            assert_eq!(loc.get(&route.prefix).unwrap().aspa_state, verdict);
            assert!(!loc.recompute(route.prefix, [&route].into_iter()));
        }
    }

    #[test]
    fn unicast_same_peer_add_path_rank_survives_order_and_replacement() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 7, 0), 24);
        let prefix = Prefix::V4(v4);
        let mut path_7 = make_route(1, v4, 100);
        path_7.path_id = 7;
        path_7.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let mut path_9 = path_7.clone();
        path_9.path_id = 9;
        path_9.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

        let mut loc = LocRib::new();
        assert!(loc.recompute(prefix, [&path_9, &path_7].into_iter()));
        assert_eq!(loc.get(&prefix).unwrap().path_id, 7);
        assert!(
            !loc.recompute(prefix, [&path_7, &path_9].into_iter()),
            "reversing candidate order must not move the winner"
        );

        let mut replacement = path_7.clone();
        replacement.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        assert!(loc.recompute(prefix, [&path_9, &replacement].into_iter()));
        assert_eq!(
            loc.get(&prefix).unwrap().next_hop,
            replacement.next_hop,
            "same-identity payload replacement remains the deterministic winner"
        );

        assert!(loc.recompute(prefix, [&path_9].into_iter()));
        assert_eq!(loc.get(&prefix).unwrap().path_id, 9);
        assert!(loc.recompute(prefix, [&replacement, &path_9].into_iter()));
        assert_eq!(loc.get(&prefix).unwrap().path_id, 7);
    }

    /// Regression: `recompute_flowspec` must report change when the same
    /// peer re-advertises the same rule with a different action (the
    /// action lives in the extended communities — rate-limit, redirect).
    /// Previously only `peer` and `path_id` were compared, so a same-peer
    /// action update was silently swallowed and the old action stayed
    /// advertised (and installed, where enforcement applies).
    #[test]
    fn flowspec_same_peer_action_change_triggers_change() {
        let rule = make_flowspec_rule();
        let limit_1mbps =
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(u64::from_be_bytes([
                0x80, 0x06, 0, 0, 0x49, 0x74, 0x24, 0x00,
            ]))]);
        let limit_drop =
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(u64::from_be_bytes([
                0x80, 0x06, 0, 0, 0, 0, 0, 0,
            ]))]);
        let r1 = make_flowspec_route(1, 1, vec![limit_1mbps], RouteOrigin::Ebgp);
        let r2 = make_flowspec_route(1, 1, vec![limit_drop], RouteOrigin::Ebgp);

        let mut loc = LocRib::new();
        // First install — always a change.
        assert!(loc.recompute_flowspec(flowspec_key(&rule), [&r1].into_iter()));
        // Same peer, action flipped from rate-limit to drop — must be detected.
        assert!(
            loc.recompute_flowspec(flowspec_key(&rule), [&r2].into_iter()),
            "same-peer FlowSpec action change must be detected"
        );
        // Same input again — no change.
        assert!(!loc.recompute_flowspec(flowspec_key(&rule), [&r2.clone()].into_iter()));
        // Equal attributes in a separate allocation (a re-sent UPDATE) are
        // not a change: detection compares content, not `Arc` identity.
        let mut resent = r2.clone();
        resent.attributes = AttrSet::new(r2.attributes.to_vec());
        assert!(!Arc::ptr_eq(&resent.attributes, &r2.attributes));
        assert!(!loc.recompute_flowspec(flowspec_key(&rule), [&resent].into_iter()));
    }

    /// Regression: `recompute_evpn` must report change when the same
    /// originating peer re-advertises the same key with a different
    /// MAC Mobility sequence. Previously only `peer` and stale flags were
    /// compared, so same-peer attribute churn was silently swallowed at
    /// the Loc-RIB layer and never redistributed.
    #[test]
    fn evpn_same_peer_mac_mobility_bump_triggers_change() {
        let mm1 = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 1),
        ]);
        let mm2 = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 2),
        ]);
        let r1 = make_evpn_type2(2, vec![mm1]);
        let r2 = make_evpn_type2(2, vec![mm2]);
        let key = r1.key();

        let mut loc = LocRib::new();
        // First install — that's always a change.
        assert!(loc.recompute_evpn(key, [&r1].into_iter()));
        // Same peer, bumped sequence — must also report a change.
        assert!(
            loc.recompute_evpn(key, [&r2].into_iter()),
            "same-peer MAC Mobility sequence bump must be detected"
        );
        // Same input again — no change.
        assert!(!loc.recompute_evpn(key, [&r2].into_iter()));
    }

    #[test]
    fn evpn_gr_keeps_higher_localpref() {
        let mut fresh = make_evpn_type2(2, vec![PathAttribute::LocalPref(100)]);
        let mut stale = make_evpn_type2(3, vec![PathAttribute::LocalPref(200)]);
        fresh.is_stale = false;
        stale.is_stale = true;
        assert_eq!(evpn_tiebreak_simple(&fresh, &stale), Ordering::Greater);
        assert_eq!(evpn_tiebreak_simple(&stale, &fresh), Ordering::Less);
    }

    /// Regression: GR-stale outranks LLGR-stale (RFC 9494 §4.4).
    ///
    /// Mirrors the production state set by
    /// `AdjRibIn::promote_evpn_to_llgr_stale`: GR-stale routes carry
    /// `is_stale=true, is_llgr_stale=false`; LLGR-stale routes carry
    /// `is_stale=false, is_llgr_stale=true`. Two independent boolean
    /// comparisons would invert this ordering — both routes were
    /// previously checked sequentially and `is_stale` short-circuited
    /// the wrong way for LLGR. The single `evpn_stale_rank` function
    /// keeps ordinary GR ahead of LLGR.
    #[test]
    fn evpn_gr_stale_beats_llgr_stale() {
        // LLGR-stale carries higher LocalPref to prove rank, not LP, decides.
        let mut gr = make_evpn_type2(2, vec![PathAttribute::LocalPref(100)]);
        let mut llgr = make_evpn_type2(3, vec![PathAttribute::LocalPref(200)]);
        gr.is_stale = true;
        gr.is_llgr_stale = false;
        llgr.is_stale = false;
        llgr.is_llgr_stale = true;
        assert_eq!(
            evpn_tiebreak_simple(&gr, &llgr),
            Ordering::Less,
            "GR-stale must outrank LLGR-stale"
        );
        assert_eq!(
            evpn_tiebreak_simple(&llgr, &gr),
            Ordering::Greater,
            "LLGR-stale must rank below GR-stale"
        );
    }

    /// Regression: a fresh route with low `LocalPref` still beats
    /// LLGR-stale with high `LocalPref`. The freshness check must run
    /// before the BGP preference chain.
    #[test]
    fn evpn_fresh_beats_llgr_stale_even_with_lower_localpref() {
        let mut fresh = make_evpn_type2(2, vec![PathAttribute::LocalPref(50)]);
        let mut llgr = make_evpn_type2(3, vec![PathAttribute::LocalPref(500)]);
        fresh.is_stale = false;
        fresh.is_llgr_stale = false;
        llgr.is_stale = false;
        llgr.is_llgr_stale = true;
        assert_eq!(evpn_tiebreak_simple(&fresh, &llgr), Ordering::Less);
    }

    // ---- Received LLGR_STALE is least preferred (RFC 9494 §4.3/§4.4) ----
    //
    // Each pair: `tagged` arrived carrying LLGR_STALE with LOCAL_PREF 200
    // and its local `is_llgr_stale` flag clear; `fresh` is untagged with
    // LOCAL_PREF 100. The fresh route must win in every family.

    fn llgr_stale_community() -> PathAttribute {
        PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_LLGR_STALE])
    }

    fn tag_llgr_stale(attributes: &mut Arc<AttrSet>) {
        AttrSet::edit(attributes, |attrs| attrs.push(llgr_stale_community()));
    }

    #[test]
    fn unicast_received_llgr_stale_loses_to_fresh_v4_and_v6() {
        let v4 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24);
        let v6 = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
        for prefix in [Prefix::V4(v4), Prefix::V6(v6)] {
            let mut tagged = make_route(1, v4, 200);
            let mut fresh = make_route(2, v4, 100);
            for route in [&mut tagged, &mut fresh] {
                route.prefix = prefix;
                route.origin_type = RouteOrigin::Ibgp;
            }
            tag_llgr_stale(&mut tagged.attributes);
            let mut loc = LocRib::new();
            assert!(loc.recompute(prefix, [&tagged, &fresh].into_iter()));
            assert_eq!(
                loc.get(&prefix).unwrap().peer,
                fresh.peer,
                "{prefix}: received LLGR_STALE must be least preferred"
            );
        }
    }

    #[test]
    fn vpn_received_llgr_stale_loses_to_fresh() {
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let mut tagged = make_vpn_route(nlri.clone(), 1, 200);
        tag_llgr_stale(&mut tagged.attributes);
        let fresh = make_vpn_route(nlri, 2, 100);
        let mut loc = LocRib::new();
        assert!(loc.recompute_vpn(key, [&tagged, &fresh].into_iter()));
        assert_eq!(loc.get_vpn(&key).unwrap().peer, fresh.peer);
    }

    /// §4.4 boundary: two received-tagged VPN routes tie-break normally.
    #[test]
    fn vpn_two_received_llgr_stale_tie_break_normally() {
        let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
        let key = nlri.key();
        let mut high = make_vpn_route(nlri.clone(), 1, 200);
        let mut low = make_vpn_route(nlri, 2, 100);
        tag_llgr_stale(&mut high.attributes);
        tag_llgr_stale(&mut low.attributes);
        let mut loc = LocRib::new();
        assert!(loc.recompute_vpn(key, [&low, &high].into_iter()));
        assert_eq!(loc.get_vpn(&key).unwrap().peer, high.peer);
    }

    #[test]
    fn rr_families_received_llgr_stale_loses_to_fresh() {
        let mut results = Vec::new();

        let labeled = labeled_nlri([10, 0, 1, 0], 24, 100);
        let mut tagged = make_labeled_route(labeled.clone(), 1, 200);
        tag_llgr_stale(&mut tagged.attributes);
        let fresh = make_labeled_route(labeled, 2, 100);
        results.push(("labeled", labeled_tiebreak(&fresh, &tagged)));

        let rtc = rtc_test_nlri(100);
        let mut tagged = make_rtc_route(rtc, 1, 200);
        tag_llgr_stale(&mut tagged.attributes);
        let fresh = make_rtc_route(rtc, 2, 100);
        results.push(("rtc", rtc_tiebreak(&fresh, &tagged)));

        let mut tagged = make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(1), 1);
        AttrSet::edit(&mut tagged.attributes, |attrs| {
            attrs.push(PathAttribute::LocalPref(200));
        });
        tag_llgr_stale(&mut tagged.attributes);
        let mut fresh = make_bgpls_route(BgpLsFamily::LinkState, bgpls_nlri(1), 2);
        AttrSet::edit(&mut fresh.attributes, |attrs| {
            attrs.push(PathAttribute::LocalPref(100));
        });
        results.push(("bgp-ls", bgpls_tiebreak(&fresh, &tagged)));

        let tagged = make_flowspec_route(
            1,
            1,
            vec![PathAttribute::LocalPref(200), llgr_stale_community()],
            RouteOrigin::Ibgp,
        );
        let fresh =
            make_flowspec_route(2, 2, vec![PathAttribute::LocalPref(100)], RouteOrigin::Ibgp);
        results.push(("flowspec", flowspec_tiebreak(&fresh, &tagged)));

        // `make_evpn_type2` seeds LOCAL_PREF 100; raise the tagged one.
        let mut tagged = make_evpn_type2(1, vec![llgr_stale_community()]);
        AttrSet::edit(&mut tagged.attributes, |attributes| {
            attributes.retain(|attribute| !matches!(attribute, PathAttribute::LocalPref(_)));
            attributes.push(PathAttribute::LocalPref(200));
        });
        let fresh = make_evpn_type2(2, vec![]);
        results.push(("evpn", evpn_tiebreak_simple(&fresh, &tagged)));
        let losers: Vec<_> = results
            .iter()
            .filter(|(_, ordering)| *ordering != Ordering::Less)
            .collect();
        assert!(
            losers.is_empty(),
            "the fresh route must beat the received LLGR_STALE route: {losers:?}"
        );
        assert_eq!(
            evpn_cmp_with_reason(&tagged, &fresh),
            (
                Ordering::Greater,
                crate::best_path::BestPathReason::LlgrStaleCommunity
            )
        );
    }

    #[test]
    fn evpn_gr_keeps_higher_mac_mobility_sequence() {
        let stale_high = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 100),
        ]);
        let fresh_low = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 5),
        ]);
        let mut stale = make_evpn_type2(2, vec![stale_high]);
        let mut fresh = make_evpn_type2(3, vec![fresh_low]);
        stale.is_stale = true;
        fresh.is_stale = false;
        assert_eq!(evpn_tiebreak_simple(&fresh, &stale), Ordering::Greater);
        assert_eq!(evpn_tiebreak_simple(&stale, &fresh), Ordering::Less);
    }

    #[test]
    fn evpn_gr_keeps_sticky_preference() {
        let stale_sticky = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(true, 1),
        ]);
        let fresh_non_sticky = PathAttribute::ExtendedCommunities(vec![
            rustbgpd_wire::ExtendedCommunity::mac_mobility(false, 1),
        ]);
        let mut stale = make_evpn_type2(2, vec![stale_sticky]);
        let mut fresh = make_evpn_type2(3, vec![fresh_non_sticky]);
        stale.is_stale = true;
        fresh.is_stale = false;
        assert_eq!(evpn_tiebreak_simple(&fresh, &stale), Ordering::Greater);
    }

    /// Regression: among otherwise-equal candidates, shorter `CLUSTER_LIST`
    /// wins (RFC 4456 §9). Previously the chain stopped at eBGP-vs-iBGP
    /// and went straight to peer-address.
    #[test]
    fn evpn_shorter_cluster_list_wins() {
        let short = make_evpn_type2(
            3,
            vec![PathAttribute::ClusterList(vec![Ipv4Addr::new(
                10, 0, 0, 100,
            )])],
        );
        let mut long = make_evpn_type2(
            2,
            vec![PathAttribute::ClusterList(vec![
                Ipv4Addr::new(10, 0, 0, 100),
                Ipv4Addr::new(10, 0, 0, 200),
            ])],
        );
        // Both routes share one BGP Identifier so the identifier step
        // cannot decide, and `long` has the lower peer address
        // (10.0.0.2 < 10.0.0.3) so the final tiebreak would pick it.
        // CLUSTER_LIST length is therefore genuinely what decides.
        long.peer_router_id = short.peer_router_id;
        assert_eq!(evpn_tiebreak_simple(&short, &long), Ordering::Less);
        assert_eq!(evpn_tiebreak_simple(&long, &short), Ordering::Greater);
    }

    /// The effective BGP Identifier decides before `CLUSTER_LIST` length
    /// (RFC 4271 §9.1.2.2 step (f), then RFC 4456 §9), matching every
    /// other family chain: the route from the lower identifier wins even
    /// with the longer `CLUSTER_LIST`.
    #[test]
    fn evpn_lower_bgp_identifier_beats_shorter_cluster_list() {
        let low_id_long_list = make_evpn_type2(
            2,
            vec![PathAttribute::ClusterList(vec![
                Ipv4Addr::new(10, 0, 0, 100),
                Ipv4Addr::new(10, 0, 0, 200),
            ])],
        );
        let high_id_short_list = make_evpn_type2(
            3,
            vec![PathAttribute::ClusterList(vec![Ipv4Addr::new(
                10, 0, 0, 100,
            )])],
        );
        assert_eq!(
            evpn_tiebreak_simple(&low_id_long_list, &high_id_short_list),
            Ordering::Less
        );
        assert_eq!(
            evpn_tiebreak_simple(&high_id_short_list, &low_id_long_list),
            Ordering::Greater
        );
    }

    /// A route without `ORIGINATOR_ID` is compared by its advertising
    /// peer's BGP Identifier against the other route's `ORIGINATOR_ID`
    /// (RFC 4456 §9 substitution on one side only).
    #[test]
    fn evpn_originator_id_falls_back_to_peer_identifier_when_one_side_absent() {
        let with_originator = make_evpn_type2(
            2,
            vec![PathAttribute::OriginatorId(Ipv4Addr::new(3, 3, 3, 3))],
        );
        let mut without = make_evpn_type2(3, vec![]);
        without.peer_router_id = Ipv4Addr::new(1, 1, 1, 1);
        // Peer address alone would pick `with_originator` (10.0.0.2 <
        // 10.0.0.3); the identifier step must decide for `without`.
        assert_eq!(
            evpn_tiebreak_simple(&without, &with_originator),
            Ordering::Less
        );
        assert_eq!(
            evpn_tiebreak_simple(&with_originator, &without),
            Ordering::Greater
        );
    }

    /// A locally originated route has no BGP Identifier (its
    /// `peer_router_id` is an injection placeholder), so the identifier
    /// step ranks it ahead of a received route — here even one with a
    /// shorter `CLUSTER_LIST` and a lower identifier than the placeholder.
    #[test]
    fn evpn_local_route_ranks_first_at_identifier_step() {
        let mut local = make_evpn_type2(
            9,
            vec![PathAttribute::ClusterList(vec![Ipv4Addr::new(
                10, 0, 0, 100,
            )])],
        );
        local.origin_type = RouteOrigin::Local;
        let received = make_evpn_type2(2, vec![]);
        let reason = crate::best_path::BestPathReason::LowerBgpIdentifier;
        assert_eq!(
            evpn_cmp_with_reason(&local, &received),
            (Ordering::Less, reason)
        );
        assert_eq!(
            evpn_cmp_with_reason(&received, &local),
            (Ordering::Greater, reason)
        );
        assert_eq!(
            evpn_reason_detail(reason, &local, &received),
            "effective BGP identifier local versus 10.0.0.2"
        );
    }

    /// Regression: lower `ORIGINATOR_ID` breaks ties before peer address.
    #[test]
    fn evpn_lower_originator_id_wins() {
        let a = make_evpn_type2(
            2,
            vec![PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, 50))],
        );
        let b = make_evpn_type2(
            3,
            vec![PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, 150))],
        );
        assert_eq!(evpn_tiebreak_simple(&a, &b), Ordering::Less);
    }

    /// Regression: same-peer payload change (e.g. VNI / `label1` update)
    /// must trigger redistribution. Previously only peer + stale flags
    /// were compared at the Loc-RIB layer.
    #[test]
    fn evpn_same_peer_label_change_triggers_change() {
        use rustbgpd_wire::{
            EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel, RouteDistinguisher,
        };

        fn make_with_label(vni: u32) -> EvpnRibRoute {
            let peer = Ipv4Addr::new(10, 0, 0, 2);
            let mac_ip = EvpnRoute::MacIp(EvpnMacIp {
                rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
                esi: rustbgpd_wire::EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(100),
                mac: MacAddress([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
                ip: None,
                label1: MplsLabel::new(vni),
                label2: None,
            });
            EvpnRibRoute {
                route: mac_ip,
                next_hop: IpAddr::V4(peer),
                link_local_next_hop: None,
                peer: PeerId::from_addr(IpAddr::V4(peer)),
                attributes: AttrSet::new(vec![PathAttribute::LocalPref(100)]),
                received_at: Instant::now(),
                origin_type: RouteOrigin::Ibgp,
                peer_router_id: peer,
                is_stale: false,
                is_llgr_stale: false,
            }
        }

        let r1 = make_with_label(10_000);
        let r2 = make_with_label(20_000);
        let key = r1.key();
        let mut loc = LocRib::new();
        assert!(loc.recompute_evpn(key, [&r1].into_iter()));
        assert!(
            loc.recompute_evpn(key, [&r2].into_iter()),
            "same-peer VNI change must be detected"
        );
    }

    /// The VPN and labeled chains read the cached selection summary; the
    /// frozen attribute-scanning copies are the reference.
    mod summary_chain {
        use proptest::prelude::*;

        use super::*;

        fn attr() -> impl Strategy<Value = PathAttribute> {
            prop_oneof![
                (99u32..102).prop_map(PathAttribute::LocalPref),
                (0u32..3).prop_map(PathAttribute::Med),
                (0u8..3).prop_map(|origin| PathAttribute::Origin(match origin {
                    0 => Origin::Igp,
                    1 => Origin::Egp,
                    _ => Origin::Incomplete,
                })),
                (0usize..3, any::<bool>()).prop_map(|(len, set)| {
                    let mut segments = vec![AsPathSegment::AsSequence(vec![65_000; len])];
                    if set {
                        segments.push(AsPathSegment::AsSet(vec![1, 2, 3]));
                    }
                    PathAttribute::AsPath(AsPath { segments })
                }),
                (1u8..4).prop_map(|id| PathAttribute::OriginatorId(Ipv4Addr::new(192, 0, 2, id))),
                (0usize..3)
                    .prop_map(|len| PathAttribute::ClusterList(vec![Ipv4Addr::LOCALHOST; len])),
                any::<bool>().prop_map(|stale| PathAttribute::Communities(if stale {
                    vec![rustbgpd_wire::COMMUNITY_LLGR_STALE]
                } else {
                    vec![]
                })),
            ]
        }

        /// (attributes, peer, path id, origin type, router id, stale, LLGR stale)
        type Inputs = (Vec<PathAttribute>, u8, u32, u8, u8, bool, bool);

        fn inputs() -> impl Strategy<Value = Inputs> {
            (
                // Repeats are likely, so first-match semantics are compared.
                proptest::collection::vec(attr(), 0..8),
                1u8..4,
                0u32..3,
                0u8..3,
                1u8..3,
                any::<bool>(),
                any::<bool>(),
            )
        }

        macro_rules! apply {
            ($route:expr, $inputs:expr) => {{
                let (attrs, _, path_id, origin, router_id, stale, llgr_stale) = $inputs;
                let mut route = $route;
                route.attributes = AttrSet::new(attrs);
                route.path_id = path_id;
                route.origin_type = match origin {
                    0 => RouteOrigin::Ebgp,
                    1 => RouteOrigin::Ibgp,
                    _ => RouteOrigin::Local,
                };
                route.peer_router_id = Ipv4Addr::new(192, 0, 2, router_id);
                route.is_stale = stale;
                route.is_llgr_stale = llgr_stale;
                route
            }};
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 2048, ..ProptestConfig::default() })]

            #[test]
            fn vpn_and_labeled_summary_chains_match_the_attribute_scan(
                a in inputs(),
                b in inputs(),
                orr_costs in proptest::option::of((
                    proptest::option::of(0u64..3),
                    proptest::option::of(0u64..3),
                )),
            ) {
                let nlri = vpn_nlri([10, 0, 1, 0], 24, 100);
                let va = apply!(make_vpn_route(nlri.clone(), a.1, 0), a.clone());
                let vb = apply!(make_vpn_route(nlri, b.1, 0), b.clone());
                prop_assert_eq!(
                    vpn_cmp_chain(&va, &vb, orr_costs),
                    vpn_cmp_chain_legacy(&va, &vb, orr_costs)
                );
                let nlri = labeled_nlri([10, 0, 1, 0], 24, 100);
                let la = apply!(make_labeled_route(nlri.clone(), a.1, 0), a);
                let lb = apply!(make_labeled_route(nlri, b.1, 0), b);
                prop_assert_eq!(
                    labeled_cmp_chain(&la, &lb, orr_costs),
                    labeled_cmp_chain_legacy(&la, &lb, orr_costs)
                );
            }
        }
    }
}
